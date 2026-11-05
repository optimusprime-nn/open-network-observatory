//! MAC address vendor lookup.
//!
//! Two sources, merged:
//! - [`Oui::builtin`]: a small **convenience subset** of well-known MA-L
//!   (24-bit) assignments for common network, IT, IoT and virtualization
//!   vendors, stored under short display names. It is nowhere near complete
//!   (the IEEE registry has tens of thousands of entries); drop the official
//!   files into ONO's state directory for real coverage.
//! - The official IEEE registry CSVs (`Registry,Assignment,Organization
//!   Name,Organization Address`): MA-L `oui.csv`
//!   (<https://standards-oui.ieee.org/oui/oui.csv>), MA-M `mam.csv`
//!   (<https://standards-oui.ieee.org/oui28/mam.csv>), MA-S `oui36.csv`
//!   (<https://standards-oui.ieee.org/oui36/oui36.csv>) and the legacy IAB
//!   `iab.csv`. See [`Oui::parse_csv`] and [`Oui::load_state_dir`].
//!
//! Lookup is longest-prefix: MA-S (36 bits) before MA-M (28) before MA-L (24).
//! Locally administered addresses (U/L bit set; typically randomized by
//! phones and laptops for privacy) and group addresses never get a vendor:
//! [`Oui::identify`] reports them with `randomized = true` / `vendor = None`.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
    path::Path,
};

use ono_core::inventory::Mac;

/// Upper bound on a registry CSV we are willing to read (the combined IEEE
/// files are a few MB).
pub const MAX_CSV_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound on entries accepted from CSV files (all IEEE registries
/// together hold well under this).
pub const MAX_ENTRIES: usize = 400_000;
const MAX_FIELD: usize = 4096;
const MAX_ORG: usize = 256;

/// Result of [`Oui::identify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuiMatch<'a> {
    /// Registered organization (built-in short name or the CSV's name).
    pub vendor: Option<&'a str>,
    /// Locally administered (U/L bit set): most likely a randomized/private
    /// address, so there is no registered vendor.
    pub randomized: bool,
    /// Well-known *conventional* local prefixes that are not random:
    /// `52:54:00` (QEMU/KVM default), `02:42` (Docker bridge default).
    pub local_hint: Option<&'static str>,
}

/// Vendor database with MA-L, MA-M and MA-S tables.
#[derive(Debug, Clone, Default)]
pub struct Oui {
    mal: HashMap<u32, Box<str>>,
    mam: HashMap<u32, Box<str>>,
    mas: HashMap<u64, Box<str>>,
}

/// Counters from parsing a registry CSV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CsvReport {
    pub accepted: usize,
    /// Rows with an unknown registry, bad assignment, empty or "Private"
    /// organization, oversized fields, or beyond [`MAX_ENTRIES`].
    pub skipped: usize,
}

impl Oui {
    pub fn new() -> Self {
        Self::default()
    }

    /// The built-in convenience subset (MA-L only, short display names).
    pub fn builtin() -> Self {
        let mut o = Self::new();
        for &(prefix, name) in BUILTIN {
            let key = (prefix[0] as u32) << 16 | (prefix[1] as u32) << 8 | prefix[2] as u32;
            o.mal.insert(key, name.into());
        }
        o
    }

    pub fn len(&self) -> usize {
        self.mal.len() + self.mam.len() + self.mas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Insert one assignment given as hex digits (6 = MA-L, 7 = MA-M,
    /// 9 = MA-S/IAB). Returns false if the assignment is malformed.
    pub fn insert(&mut self, assignment: &str, organization: &str) -> bool {
        let hex = assignment.trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(v) = u64::from_str_radix(hex, 16) else {
            return false;
        };
        let org: Box<str> = organization
            .trim()
            .chars()
            .take(MAX_ORG)
            .collect::<String>()
            .into();
        match hex.len() {
            6 => self.mal.insert(v as u32, org),
            7 => self.mam.insert(v as u32, org),
            9 => self.mas.insert(v, org),
            _ => return false,
        };
        true
    }

    /// Merge `other` into `self`; entries from `other` win on conflict.
    pub fn merge(&mut self, other: Oui) {
        self.mal.extend(other.mal);
        self.mam.extend(other.mam);
        self.mas.extend(other.mas);
    }

    /// Longest-prefix vendor lookup. `None` for locally administered,
    /// group (multicast/broadcast) and all-zero addresses.
    pub fn lookup(&self, mac: &Mac) -> Option<&str> {
        if mac.is_local() || !mac.is_unicast() {
            return None;
        }
        let b = mac.0;
        let v48 = b.iter().fold(0u64, |a, &x| a << 8 | x as u64);
        self.mas
            .get(&(v48 >> 12))
            .or_else(|| self.mam.get(&((v48 >> 20) as u32)))
            .or_else(|| self.mal.get(&((v48 >> 24) as u32)))
            .map(|s| &**s)
    }

    /// Vendor plus randomized/local classification.
    pub fn identify(&self, mac: &Mac) -> OuiMatch<'_> {
        let randomized = mac.is_local();
        let local_hint = if !randomized {
            None
        } else if mac.0[..3] == [0x52, 0x54, 0x00] {
            Some("QEMU/KVM (conventional prefix)")
        } else if mac.0[..2] == [0x02, 0x42] {
            Some("Docker (conventional prefix)")
        } else {
            None
        };
        OuiMatch {
            vendor: self.lookup(mac),
            randomized,
            local_hint,
        }
    }

    /// Short display name for the vendor (see [`normalize_org`]).
    pub fn vendor_short(&self, mac: &Mac) -> Option<String> {
        self.lookup(mac).map(normalize_org)
    }

    /// Parse IEEE registry CSV text. Accepts the `MA-L`, `MA-M`, `MA-S` and
    /// `IAB` registries; the header row and other registries (e.g. `CID`)
    /// are skipped. Fields follow RFC 4180 quoting (`""` escapes, quoted
    /// commas and newlines). The assignment's digit count must match its
    /// registry (6, 7, 9, 9).
    pub fn parse_csv(text: &str) -> (Oui, CsvReport) {
        let mut o = Oui::new();
        let mut report = CsvReport::default();
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for rec in CsvRecords::new(text) {
            let Some(fields) = rec else {
                report.skipped += 1;
                continue;
            };
            let registry = fields.first().map(|s| s.trim()).unwrap_or("");
            if registry.eq_ignore_ascii_case("Registry")
                || fields.iter().all(|f| f.trim().is_empty())
            {
                continue;
            }
            let digits = match registry {
                "MA-L" => 6,
                "MA-M" => 7,
                "MA-S" | "IAB" => 9,
                _ => {
                    report.skipped += 1;
                    continue;
                }
            };
            let assignment = fields.get(1).map(|s| s.trim()).unwrap_or("");
            let org = fields.get(2).map(|s| s.trim()).unwrap_or("");
            if assignment.len() != digits
                || org.is_empty()
                || org.eq_ignore_ascii_case("private")
                || o.len() >= MAX_ENTRIES
                || !o.insert(assignment, org)
            {
                report.skipped += 1;
                continue;
            }
            report.accepted += 1;
        }
        (o, report)
    }

    /// Read and parse one registry CSV (at most [`MAX_CSV_BYTES`]).
    pub fn load_csv(path: &Path) -> io::Result<(Oui, CsvReport)> {
        let file = fs::File::open(path)?;
        let mut bytes = Vec::new();
        file.take(MAX_CSV_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CSV_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "registry CSV too large",
            ));
        }
        let text = String::from_utf8_lossy(&bytes);
        Ok(Self::parse_csv(&text))
    }

    /// The built-in table merged with whichever of `oui.csv`, `mam.csv`,
    /// `oui36.csv` and `iab.csv` exist in `dir` (file entries win). Returns
    /// one human-readable note per file found (count or error).
    pub fn load_state_dir(dir: &Path) -> (Oui, Vec<String>) {
        let mut db = Self::builtin();
        let mut notes = Vec::new();
        for file in ["oui.csv", "mam.csv", "oui36.csv", "iab.csv"] {
            let path = dir.join(file);
            if !path.is_file() {
                continue;
            }
            match Self::load_csv(&path) {
                Ok((o, r)) => {
                    notes.push(format!(
                        "{}: {} entries, {} skipped",
                        path.display(),
                        r.accepted,
                        r.skipped
                    ));
                    db.merge(o);
                }
                Err(e) => notes.push(format!("{}: {e}", path.display())),
            }
        }
        (db, notes)
    }
}

/// RFC 4180 record iterator. Yields `None` for a record that is malformed
/// beyond recovery (unterminated quote, oversized field or too many fields).
struct CsvRecords<'a> {
    rest: &'a str,
}

impl<'a> CsvRecords<'a> {
    fn new(text: &'a str) -> Self {
        CsvRecords { rest: text }
    }
}

impl Iterator for CsvRecords<'_> {
    type Item = Option<Vec<String>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut in_quotes = false;
        let mut bad = false;
        let mut chars = self.rest.char_indices().peekable();
        let mut consumed = self.rest.len();
        while let Some((i, c)) = chars.next() {
            if in_quotes {
                if c == '"' {
                    if chars.peek().map(|&(_, n)| n) == Some('"') {
                        chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    field.push(c);
                }
            } else {
                match c {
                    '"' if field.is_empty() => in_quotes = true,
                    ',' => {
                        fields.push(std::mem::take(&mut field));
                        if fields.len() > 16 {
                            bad = true;
                        }
                    }
                    '\r' if chars.peek().map(|&(_, n)| n) == Some('\n') => {}
                    '\n' => {
                        consumed = i + 1;
                        break;
                    }
                    // A stray quote inside an unquoted field is kept literally.
                    c => field.push(c),
                }
            }
            if field.len() > MAX_FIELD {
                bad = true;
                field.clear();
            }
        }
        if in_quotes {
            bad = true; // unterminated quote ran to end of input
        }
        self.rest = &self.rest[consumed..];
        if fields.len() <= 16 {
            fields.push(field);
        }
        Some(if bad { None } else { Some(fields) })
    }
}

/// Short display form of an IEEE organization name for common cases, e.g.
/// `"Cisco Systems, Inc"` -> `"Cisco"`, `"Hewlett Packard"` -> `"HP"`,
/// `"PCS Systemtechnik GmbH"` -> `"VirtualBox"`. Unknown names have trailing
/// legal-form words (Inc, Ltd, GmbH, Co., Corporation, ...) and punctuation
/// removed. Idempotent on its own output.
pub fn normalize_org(org: &str) -> String {
    let trimmed = org.trim();
    let lower = trimmed.to_ascii_lowercase();
    // Needle must be a whole word (or words) of the organization name.
    let bytes = lower.as_bytes();
    let word_start = |needle: &str| {
        lower.match_indices(needle).any(|(i, m)| {
            let before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let end = i + m.len();
            let after = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
            before && after
        })
    };
    for &(needle, short) in KNOWN_ORGS {
        if word_start(needle) {
            return short.to_string();
        }
    }
    const SUFFIXES: [&str; 22] = [
        "inc",
        "inc.",
        "incorporated",
        "corp",
        "corp.",
        "corporation",
        "co",
        "co.",
        "ltd",
        "ltd.",
        "limited",
        "llc",
        "gmbh",
        "ag",
        "s.a.",
        "sa",
        "b.v.",
        "bv",
        "plc",
        "oy",
        "ab",
        "s.r.l.",
    ];
    let mut words: Vec<&str> = trimmed.split_whitespace().collect();
    while words.len() > 1 {
        let last = words[words.len() - 1].trim_matches(|c: char| c == ',' || c == '.');
        let last_lower = last.to_ascii_lowercase();
        let raw_lower = words[words.len() - 1].to_ascii_lowercase();
        if last.is_empty()
            || SUFFIXES.contains(&last_lower.as_str())
            || SUFFIXES.contains(&raw_lower.trim_end_matches(','))
        {
            words.pop();
        } else {
            break;
        }
    }
    let joined = words.join(" ");
    joined.trim_end_matches([',', '.', ' ']).to_string()
}

/// `(lower-case prefix matched at a word start, display name)`, first match
/// wins, so more specific needles come first.
const KNOWN_ORGS: &[(&str, &str)] = &[
    ("cisco meraki", "Meraki"),
    ("meraki", "Meraki"),
    ("cisco-linksys", "Linksys"),
    ("cisco", "Cisco"),
    ("linksys", "Linksys"),
    ("the linksys group", "Linksys"),
    ("apple", "Apple"),
    ("raspberry pi", "Raspberry Pi"),
    ("ubiquiti", "Ubiquiti"),
    ("hewlett packard enterprise", "HPE"),
    ("hewlett packard", "HP"),
    ("hewlett-packard", "HP"),
    ("hp inc", "HP"),
    ("vmware", "VMware"),
    ("pcs systemtechnik", "VirtualBox"),
    ("virtualbox", "VirtualBox"),
    ("xensource", "Xen"),
    ("xen", "Xen"),
    ("parallels", "Parallels"),
    ("proxmox", "Proxmox"),
    ("routerboard", "MikroTik"),
    ("mikrotik", "MikroTik"),
    ("tp-link", "TP-Link"),
    ("d-link", "D-Link"),
    ("netgear", "Netgear"),
    ("asustek", "ASUS"),
    ("asus", "ASUS"),
    ("avm audiovisuelles", "AVM"),
    ("avm gmbh", "AVM"),
    ("avm", "AVM"),
    ("juniper", "Juniper"),
    ("arista", "Arista"),
    ("aruba", "Aruba"),
    ("ruckus", "Ruckus"),
    ("extreme networks", "Extreme Networks"),
    ("fortinet", "Fortinet"),
    ("palo alto", "Palo Alto Networks"),
    ("sonicwall", "SonicWall"),
    ("watchguard", "WatchGuard"),
    ("check point", "Check Point"),
    ("synology", "Synology"),
    ("western digital", "Western Digital"),
    ("super micro", "Supermicro"),
    ("supermicro", "Supermicro"),
    ("dell", "Dell"),
    ("intel", "Intel"),
    ("realtek", "Realtek"),
    ("broadcom", "Broadcom"),
    ("nvidia", "NVIDIA"),
    ("mellanox", "Mellanox"),
    ("microsoft", "Microsoft"),
    ("samsung", "Samsung"),
    ("huawei", "Huawei"),
    ("zyxel", "Zyxel"),
    ("brother", "Brother"),
    ("seiko epson", "Epson"),
    ("epson", "Epson"),
    ("canon", "Canon"),
    ("lexmark", "Lexmark"),
    ("kyocera", "Kyocera"),
    ("ricoh", "Ricoh"),
    ("xerox", "Xerox"),
    ("konica minolta", "Konica Minolta"),
    ("zebra", "Zebra"),
    ("sonos", "Sonos"),
    ("google", "Google"),
    ("nest labs", "Nest"),
    ("nest", "Nest"),
    ("amazon", "Amazon"),
    ("espressif", "Espressif"),
    ("philips lighting", "Philips"),
    ("signify", "Philips"),
    ("philips", "Philips"),
    ("lifx", "LIFX"),
    ("ecobee", "ecobee"),
    ("belkin", "Belkin"),
    ("roku", "Roku"),
    ("nintendo", "Nintendo"),
    ("xiaomi", "Xiaomi"),
    ("hangzhou hikvision", "Hikvision"),
    ("hikvision", "Hikvision"),
    ("zhejiang dahua", "Dahua"),
    ("dahua", "Dahua"),
    ("axis communications", "Axis"),
    ("axis", "Axis"),
    ("polycom", "Polycom"),
    ("xiamen yealink", "Yealink"),
    ("yealink", "Yealink"),
    ("grandstream", "Grandstream"),
    ("snom", "snom"),
    ("american power conversion", "APC"),
    ("apc", "APC"),
    ("yamaha", "Yamaha"),
    ("lenovo", "Lenovo"),
    ("foundry networks", "Brocade"),
    ("brocade", "Brocade"),
    ("chelsio", "Chelsio"),
];

/// Built-in MA-L subset. Only assignments the author is confident of; this
/// is a convenience table, not a registry. Names are short display names.
#[rustfmt::skip]
const BUILTIN: &[([u8; 3], &str)] = &[
    // Virtualization
    ([0x00, 0x50, 0x56], "VMware"), ([0x00, 0x0c, 0x29], "VMware"), ([0x00, 0x05, 0x69], "VMware"),
    ([0x00, 0x15, 0x5d], "Microsoft"), // Hyper-V virtual NICs
    ([0x00, 0x03, 0xff], "Microsoft"),
    ([0x08, 0x00, 0x27], "VirtualBox"), // PCS Systemtechnik GmbH
    ([0x00, 0x16, 0x3e], "Xen"),
    ([0x00, 0x1c, 0x42], "Parallels"),
    ([0xbc, 0x24, 0x11], "Proxmox"),
    // Cisco family
    ([0x00, 0x00, 0x0c], "Cisco"), ([0x00, 0x01, 0x42], "Cisco"), ([0x00, 0x01, 0x43], "Cisco"),
    ([0x00, 0x01, 0x63], "Cisco"), ([0x00, 0x01, 0x64], "Cisco"),
    ([0x00, 0x18, 0x0a], "Meraki"),
    ([0x00, 0x06, 0x25], "Linksys"),
    // Network infrastructure
    ([0x00, 0x05, 0x85], "Juniper"),
    ([0x00, 0x1c, 0x73], "Arista"),
    ([0x00, 0x04, 0x96], "Extreme Networks"), ([0x00, 0xe0, 0x2b], "Extreme Networks"),
    ([0x00, 0x0b, 0x86], "Aruba"), ([0x00, 0x1a, 0x1e], "Aruba"),
    ([0x00, 0x0c, 0x42], "MikroTik"),
    ([0x00, 0x15, 0x6d], "Ubiquiti"), ([0x00, 0x27, 0x22], "Ubiquiti"), ([0x24, 0xa4, 0x3c], "Ubiquiti"),
    ([0x04, 0x18, 0xd6], "Ubiquiti"), ([0x68, 0x72, 0x51], "Ubiquiti"), ([0x80, 0x2a, 0xa8], "Ubiquiti"),
    ([0xf0, 0x9f, 0xc2], "Ubiquiti"), ([0x78, 0x8a, 0x20], "Ubiquiti"), ([0xfc, 0xec, 0xda], "Ubiquiti"),
    ([0x00, 0x09, 0x0f], "Fortinet"),
    ([0x00, 0x1b, 0x17], "Palo Alto Networks"),
    ([0x00, 0x06, 0xb1], "SonicWall"), ([0x00, 0x17, 0xc5], "SonicWall"),
    ([0x00, 0x90, 0x7f], "WatchGuard"),
    ([0x00, 0x1c, 0x7f], "Check Point"),
    ([0x00, 0x09, 0x5b], "Netgear"), ([0x00, 0x0f, 0xb5], "Netgear"), ([0x00, 0x14, 0x6c], "Netgear"),
    ([0x00, 0x1b, 0x2f], "Netgear"), ([0x00, 0x1e, 0x2a], "Netgear"),
    ([0x00, 0x05, 0x5d], "D-Link"), ([0x00, 0x0d, 0x88], "D-Link"), ([0x00, 0x11, 0x95], "D-Link"),
    ([0x00, 0x13, 0x46], "D-Link"), ([0x00, 0x15, 0xe9], "D-Link"),
    ([0x00, 0x04, 0x0e], "AVM"),
    ([0x00, 0xa0, 0xc5], "Zyxel"),
    ([0x00, 0xe0, 0xfc], "Huawei"),
    // Servers, storage, NICs
    ([0x00, 0x11, 0x32], "Synology"),
    ([0x00, 0x90, 0xa9], "Western Digital"),
    ([0x00, 0x25, 0x90], "Supermicro"), ([0x00, 0x30, 0x48], "Supermicro"),
    ([0x00, 0x06, 0x5b], "Dell"), ([0x00, 0x08, 0x74], "Dell"), ([0x00, 0x0b, 0xdb], "Dell"),
    ([0x00, 0x14, 0x22], "Dell"), ([0x00, 0x15, 0xc5], "Dell"),
    ([0x08, 0x00, 0x09], "HP"), ([0x00, 0x30, 0xc1], "HP"),
    ([0x00, 0xaa, 0x00], "Intel"), ([0x00, 0x02, 0xb3], "Intel"), ([0x00, 0x1b, 0x21], "Intel"),
    ([0x00, 0xe0, 0x4c], "Realtek"),
    ([0x00, 0x10, 0x18], "Broadcom"),
    ([0x00, 0x04, 0x4b], "NVIDIA"),
    ([0x00, 0x02, 0xc9], "Mellanox"),
    ([0x00, 0x07, 0x43], "Chelsio"),
    ([0x00, 0x50, 0xf2], "Microsoft"),
    ([0x00, 0xc0, 0xb7], "APC"),
    // Computers / phones
    ([0x00, 0x03, 0x93], "Apple"), ([0x00, 0x0a, 0x95], "Apple"), ([0x00, 0x1b, 0x63], "Apple"),
    ([0x00, 0x17, 0xf2], "Apple"), ([0x00, 0x25, 0x00], "Apple"),
    ([0x00, 0x00, 0xf0], "Samsung"),
    ([0xb8, 0x27, 0xeb], "Raspberry Pi"), ([0xdc, 0xa6, 0x32], "Raspberry Pi"), ([0xe4, 0x5f, 0x01], "Raspberry Pi"),
    // Printers
    ([0x00, 0x80, 0x77], "Brother"),
    ([0x00, 0x00, 0x85], "Canon"),
    ([0x00, 0x00, 0x48], "Epson"),
    ([0x00, 0x04, 0x00], "Lexmark"), ([0x00, 0x20, 0x00], "Lexmark"),
    ([0x00, 0xc0, 0xee], "Kyocera"),
    ([0x00, 0x00, 0x74], "Ricoh"),
    ([0x00, 0x00, 0xaa], "Xerox"),
    ([0x00, 0x20, 0x6b], "Konica Minolta"),
    ([0x00, 0x07, 0x4d], "Zebra"),
    // IoT / media
    ([0x00, 0x17, 0x88], "Philips"), // Hue bridges and lamps
    ([0xd0, 0x73, 0xd5], "LIFX"),
    ([0x00, 0x0e, 0x58], "Sonos"),
    ([0x00, 0x1a, 0x11], "Google"),
    ([0x18, 0xb4, 0x30], "Nest"),
    ([0x44, 0x61, 0x32], "ecobee"),
    ([0x18, 0xfe, 0x34], "Espressif"), ([0x5c, 0xcf, 0x7f], "Espressif"), ([0x24, 0x0a, 0xc4], "Espressif"),
    ([0x30, 0xae, 0xa4], "Espressif"), ([0x24, 0x6f, 0x28], "Espressif"),
    ([0xb0, 0xa7, 0x37], "Roku"),
    ([0x00, 0x09, 0xbf], "Nintendo"),
    ([0x00, 0x40, 0x8c], "Axis"), ([0xac, 0xcc, 0x8e], "Axis"),
    ([0x00, 0x11, 0x50], "Belkin"),
    // VoIP phones
    ([0x00, 0x04, 0xf2], "Polycom"),
    ([0x00, 0x15, 0x65], "Yealink"),
    ([0x00, 0x0b, 0x82], "Grandstream"),
    ([0x00, 0x04, 0x13], "snom"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> Mac {
        s.parse().unwrap()
    }

    #[test]
    fn builtin_lookup() {
        let o = Oui::builtin();
        assert!(o.len() > 100);
        assert_eq!(o.lookup(&mac("00:50:56:12:34:56")), Some("VMware"));
        assert_eq!(o.lookup(&mac("b8:27:eb:00:00:01")), Some("Raspberry Pi"));
        assert_eq!(o.lookup(&mac("00:00:0c:07:ac:01")), Some("Cisco"));
        assert_eq!(o.lookup(&mac("00:11:22:33:44:55")), None);
    }

    #[test]
    fn builtin_names_are_normalized_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for &(p, name) in BUILTIN {
            assert_eq!(normalize_org(name), name, "{name}");
            assert!(seen.insert(p), "duplicate {p:02x?}");
            assert_eq!(p[0] & 3, 0, "builtin prefix {p:02x?} is local/group");
        }
    }

    #[test]
    fn randomized_and_group_addresses() {
        let o = Oui::builtin();
        // 0x02 bit: locally administered; 0x52:54:00 is QEMU's convention.
        let r = o.identify(&mac("da:a1:19:00:00:01"));
        assert_eq!(
            r,
            OuiMatch {
                vendor: None,
                randomized: true,
                local_hint: None
            }
        );
        let q = o.identify(&mac("52:54:00:ab:cd:ef"));
        assert!(q.randomized && q.vendor.is_none());
        assert_eq!(q.local_hint, Some("QEMU/KVM (conventional prefix)"));
        assert!(
            o.identify(&mac("02:42:ac:11:00:02"))
                .local_hint
                .unwrap()
                .starts_with("Docker")
        );
        // Same OUI bytes with the U/L bit set must not match VMware.
        assert_eq!(o.lookup(&mac("02:50:56:12:34:56")), None);
        // Group / broadcast / zero.
        assert_eq!(o.lookup(&mac("01:00:5e:00:00:fb")), None);
        assert_eq!(o.lookup(&mac("ff:ff:ff:ff:ff:ff")), None);
        assert_eq!(o.lookup(&mac("00:00:00:00:00:00")), None);
        let v = o.identify(&mac("00:0c:29:01:02:03"));
        assert_eq!(
            v,
            OuiMatch {
                vendor: Some("VMware"),
                randomized: false,
                local_hint: None
            }
        );
    }

    const CSV: &str = "\u{feff}Registry,Assignment,Organization Name,Organization Address\r\n\
MA-L,001122,\"Example Corp, Inc.\",\"1 Main St\r\nSpringfield  US 12345 \"\r\n\
MA-L,70B3D5,IEEE Registration Authority,445 Hoes Lane Piscataway NJ US 08554\n\
MA-M,70B3D51,\"Mid \"\"Block\"\" Ltd\",Somewhere\n\
MA-S,70B3D5123,Tiny Block GmbH,\"a, b, c\"\n\
IAB,0050C2ABC,Old IAB Holder,Addr\n\
CID,0A1B2C,Company ID,ignored\n\
MA-L,12345,Too Short,x\n\
MA-L,ZZZZZZ,Not Hex,x\n\
MA-L,AABBCC,Private,\n\
\n\
MA-L,0000AA,\"Unterminated, quote\n";

    #[test]
    fn csv_quoting_and_longest_prefix() {
        let (o, r) = Oui::parse_csv(CSV);
        // Skipped: CID, short, non-hex, Private, unterminated quote.
        assert_eq!(
            r,
            CsvReport {
                accepted: 5,
                skipped: 5
            }
        );
        assert_eq!(
            o.lookup(&mac("00:11:22:33:44:55")),
            Some("Example Corp, Inc.")
        );
        // 36-bit beats 28-bit beats 24-bit.
        assert_eq!(o.lookup(&mac("70:b3:d5:12:30:00")), Some("Tiny Block GmbH"));
        assert_eq!(
            o.lookup(&mac("70:b3:d5:1f:00:00")),
            Some("Mid \"Block\" Ltd")
        );
        assert_eq!(
            o.lookup(&mac("70:b3:d5:ff:00:00")),
            Some("IEEE Registration Authority")
        );
        assert_eq!(o.lookup(&mac("00:50:c2:ab:c0:01")), Some("Old IAB Holder"));
        assert_eq!(o.lookup(&mac("00:50:c2:ab:d0:01")), None);
        assert_eq!(o.lookup(&mac("00:00:aa:00:00:01")), None);
    }

    #[test]
    fn merge_prefers_file() {
        let mut db = Oui::builtin();
        let (file, _) =
            Oui::parse_csv("MA-L,005056,\"VMware, Inc.\",Palo Alto\nMA-L,001122,Example,x\n");
        db.merge(file);
        assert_eq!(db.lookup(&mac("00:50:56:00:00:01")), Some("VMware, Inc."));
        assert_eq!(
            db.vendor_short(&mac("00:50:56:00:00:01")).as_deref(),
            Some("VMware")
        );
        assert_eq!(db.lookup(&mac("00:11:22:00:00:01")), Some("Example"));
        assert_eq!(db.lookup(&mac("b8:27:eb:00:00:01")), Some("Raspberry Pi"));
    }

    #[test]
    fn load_state_dir_reads_files() {
        let dir = std::env::temp_dir().join(format!("ono-identify-oui-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("oui.csv"), "Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,Example Corp,x\n").unwrap();
        let (db, notes) = Oui::load_state_dir(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("1 entries"));
        assert_eq!(db.lookup(&mac("00:11:22:00:00:01")), Some("Example Corp"));
        assert_eq!(db.lookup(&mac("00:50:56:00:00:01")), Some("VMware"));
    }

    #[test]
    fn normalize_common_names() {
        for (raw, want) in [
            ("Cisco Systems, Inc", "Cisco"),
            ("Cisco Meraki", "Meraki"),
            ("Apple, Inc.", "Apple"),
            ("Hewlett Packard", "HP"),
            ("Hewlett Packard Enterprise", "HPE"),
            ("PCS Systemtechnik GmbH", "VirtualBox"),
            ("Raspberry Pi Trading Ltd", "Raspberry Pi"),
            ("Routerboard.com", "MikroTik"),
            ("TP-LINK TECHNOLOGIES CO.,LTD.", "TP-Link"),
            ("Ubiquiti Inc", "Ubiquiti"),
            ("Intel Corporate", "Intel"),
            ("Seiko Epson Corporation", "Epson"),
            ("Example Widgets Co., Ltd.", "Example Widgets"),
            ("Foo Bar GmbH", "Foo Bar"),
            ("Acme LLC", "Acme"),
            ("Inc", "Inc"),
            ("  Plain Name  ", "Plain Name"),
            // "avm" must match at a word start, not inside a word.
            ("Kavmo Systems Inc.", "Kavmo Systems"),
        ] {
            assert_eq!(normalize_org(raw), want, "{raw}");
            assert_eq!(normalize_org(&normalize_org(raw)), want, "idempotent {raw}");
        }
    }

    #[test]
    fn fuzz_csv() {
        let seeds: [&[u8]; 1] = [CSV.as_bytes()];
        crate::fuzz::mutate_each(&seeds, 3000, 0xc5, |b| {
            let text = String::from_utf8_lossy(b);
            let (o, r) = Oui::parse_csv(&text);
            assert!(o.len() <= r.accepted);
            let _ = o.lookup(&mac("70:b3:d5:12:30:00"));
            let _ = normalize_org(&text);
        });
    }
}

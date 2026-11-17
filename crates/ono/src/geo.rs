//! Countries and networks (AS number and organisation) of public addresses,
//! for the traffic analysis page.
//!
//! Reads MaxMind-format (`.mmdb`) databases: DB-IP's free "IP to Country
//! Lite" and "IP to ASN Lite" (CC BY 4.0), which ONO downloads once a month
//! when `[geo] auto_download` is on, or files the administrator places
//! (`[geo] file` and `asn_file`, for example MaxMind GeoLite2-Country and
//! GeoLite2-ASN). Lookups are local; the only network traffic is the monthly
//! download from download.db-ip.com.

use crate::config::Geo as GeoConfig;
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};

/// File name of the downloaded country database in the state directory.
pub const DOWNLOAD_FILE: &str = "dbip-country-lite.mmdb";
/// File name of the downloaded ASN database in the state directory.
pub const ASN_DOWNLOAD_FILE: &str = "dbip-asn-lite.mmdb";
/// Largest download (gzip) and database accepted.
const MAX_GZ: u64 = 64 << 20;
const MAX_DB: u64 = 256 << 20;
/// Download again when the file is older than this.
const REFRESH: Duration = Duration::from_secs(30 * 86_400);
/// Wait this long after a failed download before trying again.
const RETRY: Duration = Duration::from_secs(6 * 3600);

/// The two databases ONO reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Country,
    Asn,
}

impl Kind {
    const ALL: [Kind; 2] = [Kind::Country, Kind::Asn];

    /// The part of DB-IP's file name: `dbip-{slug}-lite-YYYY-MM.mmdb.gz`.
    fn slug(self) -> &'static str {
        match self {
            Kind::Country => "country",
            Kind::Asn => "asn",
        }
    }

    pub fn download_file(self) -> &'static str {
        match self {
            Kind::Country => DOWNLOAD_FILE,
            Kind::Asn => ASN_DOWNLOAD_FILE,
        }
    }

    /// The configured file for this database (empty = the downloaded one).
    fn configured(self, cfg: &GeoConfig) -> &str {
        match self {
            Kind::Country => cfg.file.trim(),
            Kind::Asn => cfg.asn_file.trim(),
        }
    }

    fn url(self, month: &str) -> String {
        format!(
            "https://download.db-ip.com/free/dbip-{}-lite-{month}.mmdb.gz",
            self.slug()
        )
    }

    /// Whether a database's `database_type` is of this kind.
    fn matches(self, database_type: &str) -> bool {
        database_type.to_ascii_lowercase().contains(self.slug())
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    /// The database in use: "DBIP-Country-Lite", "GeoLite2-ASN", ...
    pub database: Option<String>,
    pub path: Option<String>,
    /// When the database was built (ms since the epoch).
    pub built_ms: Option<i64>,
    pub last_download_ms: Option<i64>,
    pub last_error: Option<String>,
    /// Attribution the licence asks for, when the database is DB-IP's.
    pub attribution: Option<String>,
}

#[derive(Default)]
struct Db {
    reader: RwLock<Option<maxminddb::Reader<Vec<u8>>>>,
    status: Mutex<Status>,
}

impl Db {
    fn available(&self) -> bool {
        self.reader.read().map(|r| r.is_some()).unwrap_or(false)
    }

    fn status(&self) -> Status {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn set_error(&self, e: impl Into<String>) {
        if let Ok(mut s) = self.status.lock() {
            s.last_error = Some(e.into());
        }
    }

    fn clear(&self) {
        if let Ok(mut r) = self.reader.write() {
            *r = None;
        }
    }

    fn load(&self, kind: Kind, path: &Path) -> Result<(), String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.len() > MAX_DB {
            return Err(format!("{}: larger than 256 MiB", path.display()));
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let reader = maxminddb::Reader::from_source(bytes)
            .map_err(|e| format!("{}: not a MaxMind database: {e}", path.display()))?;
        let db_type = reader.metadata().database_type.clone();
        if !kind.matches(&db_type) {
            return Err(format!(
                "{}: a {db_type} database, not a{} database",
                path.display(),
                match kind {
                    Kind::Country => " country",
                    Kind::Asn => "n ASN",
                }
            ));
        }
        let built = i64::try_from(reader.metadata().build_epoch)
            .ok()
            .map(|s| s * 1000);
        if let Ok(mut s) = self.status.lock() {
            s.attribution = db_type
                .to_ascii_lowercase()
                .contains("dbip")
                .then(|| "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0".to_string());
            s.database = Some(db_type);
            s.path = Some(path.display().to_string());
            s.built_ms = built;
            s.last_error = None;
        }
        if let Ok(mut r) = self.reader.write() {
            *r = Some(reader);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Geo {
    country: Db,
    asn: Db,
}

/// The network an address belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Owner {
    /// Autonomous system number (13335 for Cloudflare).
    pub asn: u32,
    /// The organisation that holds the AS ("Cloudflare, Inc.").
    pub org: Option<String>,
}

#[derive(Deserialize)]
struct CountryRecord<'a> {
    #[serde(borrow, default)]
    country: Option<Iso<'a>>,
    #[serde(borrow, default)]
    registered_country: Option<Iso<'a>>,
}

#[derive(Deserialize)]
struct Iso<'a> {
    #[serde(default)]
    iso_code: Option<&'a str>,
}

/// GeoLite2-ASN and DB-IP ASN Lite use the same field names.
#[derive(Deserialize)]
struct AsnRecord<'a> {
    #[serde(default)]
    autonomous_system_number: Option<u32>,
    #[serde(borrow, default)]
    autonomous_system_organization: Option<&'a str>,
}

/// Whether an address is on the public internet (worth a country).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || o[0] == 100 && (64..128).contains(&o[1]) // CGNAT
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || s[0] & 0xfe00 == 0xfc00 // unique local
                || s[0] & 0xffc0 == 0xfe80 // link local
                || s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        }
    }
}

impl Geo {
    fn db(&self, kind: Kind) -> &Db {
        match kind {
            Kind::Country => &self.country,
            Kind::Asn => &self.asn,
        }
    }

    /// The ISO 3166-1 alpha-2 code of a public address, if the database has it.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        if !is_public(ip) {
            return None;
        }
        let guard = self.country.reader.read().ok()?;
        let reader = guard.as_ref()?;
        let rec: CountryRecord = reader.lookup(ip).ok()?.decode().ok()??;
        rec.country
            .and_then(|c| c.iso_code)
            .or_else(|| rec.registered_country.and_then(|c| c.iso_code))
            .map(str::to_string)
    }

    /// The AS number and organisation of a public address, if the ASN
    /// database has it.
    pub fn owner(&self, ip: IpAddr) -> Option<Owner> {
        if !is_public(ip) {
            return None;
        }
        let guard = self.asn.reader.read().ok()?;
        let reader = guard.as_ref()?;
        let rec: AsnRecord = reader.lookup(ip).ok()?.decode().ok()??;
        Some(Owner {
            asn: rec.autonomous_system_number?,
            org: rec
                .autonomous_system_organization
                .map(str::trim)
                .filter(|o| !o.is_empty())
                .map(str::to_string),
        })
    }

    /// Whether the country database is loaded.
    pub fn available(&self) -> bool {
        self.country.available()
    }

    /// Whether the ASN database is loaded.
    pub fn asn_available(&self) -> bool {
        self.asn.available()
    }

    /// The country database's status.
    pub fn status(&self) -> Status {
        self.country.status()
    }

    /// The ASN database's status.
    pub fn asn_status(&self) -> Status {
        self.asn.status()
    }

    /// Load (or replace) the country database from `path`.
    #[cfg(test)]
    pub fn load(&self, path: &Path) -> Result<(), String> {
        self.country.load(Kind::Country, path)
    }

    /// Load (or replace) the ASN database from `path`.
    #[cfg(test)]
    pub fn load_asn(&self, path: &Path) -> Result<(), String> {
        self.asn.load(Kind::Asn, path)
    }
}

/// Where a database is read from: its configured file, else the downloaded
/// one in the state directory.
pub fn db_path(cfg: &GeoConfig, state_dir: &Path, kind: Kind) -> PathBuf {
    let configured = kind.configured(cfg);
    if configured.is_empty() {
        state_dir.join(kind.download_file())
    } else {
        PathBuf::from(configured)
    }
}

/// `YYYY-MM` of this month and the one before (DB-IP publishes each month's
/// file early in the month; the previous one stays available).
fn months(now: chrono::DateTime<chrono::Utc>) -> [String; 2] {
    use chrono::Datelike;
    let (y, m) = (now.year(), now.month());
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
}

/// Download a DB-IP Lite database into `dest` (via a temporary file),
/// trying this month's file and then last month's.
pub fn download(dest: &Path, kind: Kind) -> Result<(), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(300)))
        .http_status_as_error(false)
        .user_agent(concat!(
            "open-network-observatory/",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .into();
    let mut last = String::new();
    for month in months(chrono::Utc::now()) {
        let url = kind.url(&month);
        let mut res = match agent.get(&url).call() {
            Ok(r) => r,
            Err(e) => {
                last = format!("{url}: {}", crate::checks::http_error(&e));
                continue;
            }
        };
        if res.status().as_u16() != 200 {
            last = format!("{url}: HTTP {}", res.status().as_u16());
            continue;
        }
        let mut gz = Vec::new();
        res.body_mut()
            .as_reader()
            .take(MAX_GZ + 1)
            .read_to_end(&mut gz)
            .map_err(|e| format!("{url}: {e}"))?;
        if gz.len() as u64 > MAX_GZ {
            return Err(format!("{url}: larger than 64 MiB"));
        }
        let mut db = Vec::new();
        flate2::read::GzDecoder::new(gz.as_slice())
            .take(MAX_DB + 1)
            .read_to_end(&mut db)
            .map_err(|e| format!("{url}: not gzip: {e}"))?;
        if db.len() as u64 > MAX_DB {
            return Err(format!("{url}: database larger than 256 MiB"));
        }
        maxminddb::Reader::from_source(db.clone())
            .map_err(|e| format!("{url}: not a MaxMind database: {e}"))?;
        let tmp = dest.with_extension("mmdb.tmp");
        std::fs::write(&tmp, &db).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, dest).map_err(|e| format!("{}: {e}", dest.display()))?;
        return Ok(());
    }
    Err(last)
}

fn age(path: &Path) -> Option<Duration> {
    let m = std::fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(m).ok()
}

/// What the background thread remembers about one database.
#[derive(Default)]
struct Tracker {
    loaded: Option<(PathBuf, Option<SystemTime>)>,
    failed_at: Option<SystemTime>,
}

impl Geo {
    /// One pass for one database: download it when it is missing or a month
    /// old (with `auto_download`), and load a new or changed file.
    fn refresh(&self, kind: Kind, cfg: &GeoConfig, state_dir: &Path, t: &mut Tracker) {
        let db = self.db(kind);
        let path = db_path(cfg, state_dir, kind);
        let downloaded = kind.configured(cfg).is_empty();
        let stale = age(&path).is_none_or(|a| a > REFRESH);
        let may_retry = t
            .failed_at
            .and_then(|at| SystemTime::now().duration_since(at).ok())
            .is_none_or(|d| d > RETRY);
        if downloaded && cfg.auto_download && stale && may_retry {
            match download(&path, kind) {
                Ok(()) => {
                    t.failed_at = None;
                    if let Ok(mut s) = db.status.lock() {
                        s.last_download_ms = Some(ono_store::now_ms());
                    }
                    crate::log::info(format!(
                        "geo: downloaded DB-IP {} Lite to {}",
                        kind.slug(),
                        path.display()
                    ));
                }
                Err(e) => {
                    t.failed_at = Some(SystemTime::now());
                    crate::log::warn(format!("geo: {} download failed: {e}", kind.slug()));
                    db.set_error(format!("download failed: {e}"));
                }
            }
        }
        let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        if mtime.is_none() {
            return;
        }
        if t.loaded.as_ref() != Some(&(path.clone(), mtime)) {
            if let Err(e) = db.load(kind, &path) {
                crate::log::warn(format!("geo: {e}"));
                db.set_error(e);
            }
            t.loaded = Some((path, mtime));
        }
    }
}

/// Load the databases now, then keep them current: download DB-IP Lite when
/// a file is missing or a month old (with `auto_download`), and pick up new
/// or changed files.
pub fn spawn(
    config: Arc<RwLock<crate::config::Config>>,
    state_dir: PathBuf,
    shutdown: Arc<AtomicBool>,
) -> Arc<Geo> {
    let geo = Arc::new(Geo::default());
    let g = geo.clone();
    thread::Builder::new()
        .name("ono-geo".into())
        .spawn(move || {
            let mut trackers: [Tracker; 2] = Default::default();
            let mut first = true;
            while !shutdown.load(Ordering::Relaxed) {
                if !first {
                    // Check every minute; cheap (a stat per file).
                    for _ in 0..60 {
                        if shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_secs(1));
                    }
                }
                first = false;
                let cfg = config.read().map(|c| c.geo.clone()).unwrap_or_default();
                for (kind, t) in Kind::ALL.into_iter().zip(trackers.iter_mut()) {
                    if cfg.enabled {
                        g.refresh(kind, &cfg, &state_dir, t);
                    } else {
                        g.db(kind).clear();
                        t.loaded = None;
                    }
                }
            }
        })
        .expect("spawn geo thread");
    geo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        for a in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
        for a in [
            "192.168.2.1",
            "10.0.0.1",
            "172.16.5.4",
            "100.64.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "192.0.2.7",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn download_months() {
        use chrono::TimeZone;
        let jan = chrono::Utc.with_ymd_and_hms(2027, 1, 3, 0, 0, 0).unwrap();
        assert_eq!(months(jan), ["2027-01".to_string(), "2026-12".to_string()]);
        let nov = chrono::Utc.with_ymd_and_hms(2026, 11, 15, 0, 0, 0).unwrap();
        assert_eq!(months(nov), ["2026-11".to_string(), "2026-10".to_string()]);
    }

    #[test]
    fn download_urls_and_files() {
        assert_eq!(
            Kind::Country.url("2026-11"),
            "https://download.db-ip.com/free/dbip-country-lite-2026-11.mmdb.gz"
        );
        assert_eq!(
            Kind::Asn.url("2026-11"),
            "https://download.db-ip.com/free/dbip-asn-lite-2026-11.mmdb.gz"
        );
        let mut cfg = GeoConfig::default();
        let state = Path::new("/var/db/ono");
        assert_eq!(
            db_path(&cfg, state, Kind::Asn),
            state.join("dbip-asn-lite.mmdb")
        );
        cfg.asn_file = " /data/GeoLite2-ASN.mmdb ".into();
        assert_eq!(
            db_path(&cfg, state, Kind::Asn),
            PathBuf::from("/data/GeoLite2-ASN.mmdb")
        );
        assert_eq!(
            db_path(&cfg, state, Kind::Country),
            state.join("dbip-country-lite.mmdb"),
            "each database has its own setting"
        );
    }

    #[test]
    fn database_types() {
        assert!(Kind::Country.matches("DBIP-Country-Lite"));
        assert!(Kind::Country.matches("GeoLite2-Country"));
        assert!(Kind::Asn.matches("DBIP-ASN-Lite (compat=GeoLite2-ASN)"));
        assert!(Kind::Asn.matches("GeoLite2-ASN"));
        assert!(!Kind::Asn.matches("GeoLite2-Country"));
        assert!(!Kind::Country.matches("GeoLite2-ASN"));
    }

    #[test]
    fn no_database_no_country_or_owner() {
        let g = Geo::default();
        assert!(!g.available());
        assert!(!g.asn_available());
        assert_eq!(g.country("8.8.8.8".parse().unwrap()), None);
        assert_eq!(g.owner("8.8.8.8".parse().unwrap()), None);
        assert!(g.load(Path::new("/nonexistent/x.mmdb")).is_err());
        assert!(g.load_asn(Path::new("/nonexistent/x.mmdb")).is_err());
    }
}

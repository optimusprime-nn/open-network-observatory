//! SNMP PDUs and message wrappers (RFC 1157, RFC 3416, RFC 3412).

use std::ops::Range;

use crate::ber::{
    DecodeError, Oid, Reader, Value, decode_value, tag, write_constructed, write_int, write_octets,
    write_oid, write_tlv, write_value,
};

/// Upper bound on varbinds decoded from one PDU.
pub const MAX_VARBINDS: usize = 4096;
/// Maximum SNMPv3 engine ID / user name length (RFC 3411, RFC 3414).
pub const MAX_ENGINE_ID: usize = 32;

/// SNMP protocol versions as encoded on the wire.
pub mod version {
    /// SNMPv1
    pub const V1: i64 = 0;
    /// SNMPv2c
    pub const V2C: i64 = 1;
    /// SNMPv3
    pub const V3: i64 = 3;
}

/// PDU types supported by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduType {
    /// GetRequest-PDU
    GetRequest,
    /// GetNextRequest-PDU
    GetNextRequest,
    /// Response-PDU (GetResponse in v1)
    Response,
    /// SetRequest-PDU (decoded only; the client never sends Set)
    SetRequest,
    /// GetBulkRequest-PDU
    GetBulkRequest,
    /// InformRequest-PDU (decoded only)
    InformRequest,
    /// SNMPv2-Trap-PDU (decoded only)
    TrapV2,
    /// Report-PDU
    Report,
}

impl PduType {
    /// Context-specific constructed tag.
    pub fn tag(self) -> u8 {
        match self {
            Self::GetRequest => 0xa0,
            Self::GetNextRequest => 0xa1,
            Self::Response => 0xa2,
            Self::SetRequest => 0xa3,
            Self::GetBulkRequest => 0xa5,
            Self::InformRequest => 0xa6,
            Self::TrapV2 => 0xa7,
            Self::Report => 0xa8,
        }
    }

    fn from_tag(t: u8) -> Result<Self, DecodeError> {
        Ok(match t {
            0xa0 => Self::GetRequest,
            0xa1 => Self::GetNextRequest,
            0xa2 => Self::Response,
            0xa3 => Self::SetRequest,
            0xa5 => Self::GetBulkRequest,
            0xa6 => Self::InformRequest,
            0xa7 => Self::TrapV2,
            0xa8 => Self::Report,
            other => return Err(DecodeError::UnknownPduType(other)),
        })
    }
}

/// A PDU. For GetBulkRequest, `error_status` carries non-repeaters and
/// `error_index` carries max-repetitions (RFC 3416 section 4.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    /// PDU type.
    pub kind: PduType,
    /// request-id
    pub request_id: i32,
    /// error-status (or non-repeaters)
    pub error_status: i32,
    /// error-index (or max-repetitions)
    pub error_index: i32,
    /// Variable bindings.
    pub varbinds: Vec<(Oid, Value)>,
}

/// Encode a PDU TLV.
pub fn encode_pdu(out: &mut Vec<u8>, pdu: &Pdu) {
    write_constructed(out, pdu.kind.tag(), |o| {
        write_int(o, i64::from(pdu.request_id));
        write_int(o, i64::from(pdu.error_status));
        write_int(o, i64::from(pdu.error_index));
        encode_varbinds(o, &pdu.varbinds);
    });
}

fn encode_varbinds(out: &mut Vec<u8>, varbinds: &[(Oid, Value)]) {
    write_constructed(out, tag::SEQUENCE, |l| {
        for (oid, v) in varbinds {
            write_constructed(l, tag::SEQUENCE, |vb| {
                write_oid(vb, oid);
                write_value(vb, v);
            });
        }
    });
}

fn decode_varbinds(r: &mut Reader<'_>) -> Result<Vec<(Oid, Value)>, DecodeError> {
    let mut list = r.enter(tag::SEQUENCE)?;
    let mut varbinds = Vec::new();
    while !list.is_empty() {
        if varbinds.len() >= MAX_VARBINDS {
            return Err(DecodeError::TooManyVarbinds);
        }
        let mut vb = list.enter(tag::SEQUENCE)?;
        let oid = vb.oid()?;
        let value = vb.value()?;
        vb.finish()?;
        varbinds.push((oid, value));
    }
    Ok(varbinds)
}

pub(crate) fn decode_pdu(r: &mut Reader<'_>) -> Result<Pdu, DecodeError> {
    let t = r.peek_tag()?;
    let kind = PduType::from_tag(t)?;
    let mut p = r.enter(t)?;
    let request_id = p.int_i32()?;
    let error_status = p.int_i32()?;
    let error_index = p.int_i32()?;
    let varbinds = decode_varbinds(&mut p)?;
    p.finish()?;
    Ok(Pdu {
        kind,
        request_id,
        error_status,
        error_index,
        varbinds,
    })
}

/// A decoded SNMPv1/v2c message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityMessage {
    /// [`version::V1`] or [`version::V2C`].
    pub version: i64,
    /// Community string.
    pub community: Vec<u8>,
    /// The PDU.
    pub pdu: Pdu,
}

/// Encode an SNMPv1/v2c message.
pub fn encode_community(version: i64, community: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut out = Vec::new();
    write_constructed(&mut out, tag::SEQUENCE, |m| {
        write_int(m, version);
        write_octets(m, community);
        encode_pdu(m, pdu);
    });
    out
}

/// Read only the version field of any SNMP message.
pub fn peek_version(buf: &[u8]) -> Result<i64, DecodeError> {
    let mut r = Reader::new(buf);
    let mut m = r.enter(tag::SEQUENCE)?;
    m.int()
}

/// Decode an SNMPv1/v2c message. Trailing bytes after the message are an error.
pub fn decode_community(buf: &[u8]) -> Result<CommunityMessage, DecodeError> {
    let mut r = Reader::new(buf);
    let mut m = r.enter(tag::SEQUENCE)?;
    r.finish()?;
    let version = m.int()?;
    if version != version::V1 && version != version::V2C {
        return Err(DecodeError::UnsupportedVersion(version));
    }
    let community = m.octets()?.to_vec();
    let pdu = decode_pdu(&mut m)?;
    m.finish()?;
    Ok(CommunityMessage {
        version,
        community,
        pdu,
    })
}

// ------------------------------------------------------- SNMPv1 Trap-PDU

/// Context-specific tag of the SNMPv1 Trap-PDU (RFC 1157 section 4.1.6).
pub const TRAP_V1_TAG: u8 = 0xa4;

/// `snmpTraps` (RFC 3418): generic trap N is `snmpTraps.(N + 1)`.
const SNMP_TRAPS: [u32; 9] = [1, 3, 6, 1, 6, 3, 1, 1, 5];
/// `sysUpTime.0`
pub const SYS_UP_TIME_0: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
/// `snmpTrapOID.0`
pub const SNMP_TRAP_OID_0: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
/// `snmpTrapEnterprise.0`
pub const SNMP_TRAP_ENTERPRISE_0: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 3, 0];
/// `snmpTrapAddress.0` (SNMP-COMMUNITY-MIB, RFC 3584)
pub const SNMP_TRAP_ADDRESS_0: [u32; 10] = [1, 3, 6, 1, 6, 3, 18, 1, 3, 0];

/// An SNMPv1 Trap-PDU (RFC 1157 section 4.1.6).
///
/// `agent_addr` is whatever the sender wrote; it is not authenticated and
/// says nothing about where the datagram came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapV1 {
    /// enterprise: sysObjectID of the sender (or the trap's MIB module).
    pub enterprise: Oid,
    /// agent-addr (NetworkAddress, i.e. IpAddress).
    pub agent_addr: [u8; 4],
    /// generic-trap, 0 (coldStart) ..= 6 (enterpriseSpecific).
    pub generic_trap: u8,
    /// specific-trap (non-negative; meaningful when `generic_trap` is 6).
    pub specific_trap: u32,
    /// time-stamp: the sender's sysUpTime, in hundredths of a second.
    pub time_stamp: u32,
    /// Variable bindings.
    pub varbinds: Vec<(Oid, Value)>,
}

/// A decoded SNMPv1 message carrying a Trap-PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapV1Message {
    /// Community string.
    pub community: Vec<u8>,
    /// The Trap-PDU.
    pub trap: TrapV1,
}

impl TrapV1 {
    /// The SNMPv2 `snmpTrapOID.0` value per RFC 3584 section 3.1 (2):
    /// `snmpTraps.(generic-trap + 1)` for generic traps 0..=5, otherwise
    /// `enterprise.0.specific-trap`.
    pub fn trap_oid(&self) -> Result<Oid, DecodeError> {
        if self.generic_trap < 6 {
            let mut arcs = SNMP_TRAPS.to_vec();
            arcs.push(u32::from(self.generic_trap) + 1);
            Oid::new(&arcs)
        } else {
            self.enterprise.extend(&[0, self.specific_trap])
        }
    }

    /// Translate to SNMPv2 notification varbinds (RFC 3584 section 3.1):
    /// `sysUpTime.0` = time-stamp, `snmpTrapOID.0` as [`Self::trap_oid`],
    /// the original varbinds, then `snmpTrapAddress.0` = agent-addr and
    /// `snmpTrapEnterprise.0` = enterprise unless already present. The
    /// community (`snmpTrapCommunity.0`) is deliberately not added: it is a
    /// secret and these varbinds end up in logs.
    pub fn to_v2_varbinds(&self) -> Result<Vec<(Oid, Value)>, DecodeError> {
        let up = Oid::new(&SYS_UP_TIME_0)?;
        let trap_oid = Oid::new(&SNMP_TRAP_OID_0)?;
        let addr = Oid::new(&SNMP_TRAP_ADDRESS_0)?;
        let ent = Oid::new(&SNMP_TRAP_ENTERPRISE_0)?;
        let mut out = Vec::with_capacity(self.varbinds.len() + 4);
        out.push((up, Value::TimeTicks(self.time_stamp)));
        out.push((trap_oid, Value::ObjectId(self.trap_oid()?)));
        out.extend(self.varbinds.iter().cloned());
        if !self.varbinds.iter().any(|(o, _)| *o == addr) {
            out.push((addr, Value::IpAddress(self.agent_addr)));
        }
        if !self.varbinds.iter().any(|(o, _)| *o == ent) {
            out.push((ent, Value::ObjectId(self.enterprise.clone())));
        }
        Ok(out)
    }
}

/// Encode an SNMPv1 Trap message (RFC 1157 sections 4 and 4.1.6).
pub fn encode_v1_trap(community: &[u8], trap: &TrapV1) -> Vec<u8> {
    let mut out = Vec::new();
    write_constructed(&mut out, tag::SEQUENCE, |m| {
        write_int(m, version::V1);
        write_octets(m, community);
        write_constructed(m, TRAP_V1_TAG, |p| {
            write_oid(p, &trap.enterprise);
            write_tlv(p, tag::IP_ADDRESS, &trap.agent_addr);
            write_int(p, i64::from(trap.generic_trap));
            write_int(p, i64::from(trap.specific_trap));
            write_value(p, &Value::TimeTicks(trap.time_stamp));
            encode_varbinds(p, &trap.varbinds);
        });
    });
    out
}

/// Decode an SNMPv1 message carrying a Trap-PDU. Other PDU types give
/// [`DecodeError::UnknownPduType`]; use [`decode_community`] for those.
pub fn decode_v1_trap(buf: &[u8]) -> Result<TrapV1Message, DecodeError> {
    let mut r = Reader::new(buf);
    let mut m = r.enter(tag::SEQUENCE)?;
    r.finish()?;
    let v = m.int()?;
    if v != version::V1 {
        return Err(DecodeError::UnsupportedVersion(v));
    }
    let community = m.octets()?.to_vec();
    let t = m.peek_tag()?;
    if t != TRAP_V1_TAG {
        return Err(DecodeError::UnknownPduType(t));
    }
    let mut p = m.enter(TRAP_V1_TAG)?;
    m.finish()?;
    let enterprise = p.oid()?;
    let agent_addr =
        <[u8; 4]>::try_from(p.expect(tag::IP_ADDRESS)?).map_err(|_| DecodeError::BadIpAddress)?;
    let generic_trap = u8::try_from(p.int()?)
        .ok()
        .filter(|g| *g <= 6)
        .ok_or(DecodeError::Malformed("generic-trap outside 0..=6"))?;
    let specific_trap = u32::try_from(p.int()?)
        .map_err(|_| DecodeError::Malformed("specific-trap out of range"))?;
    let time_stamp = match decode_value(tag::TIMETICKS, p.expect(tag::TIMETICKS)?)? {
        Value::TimeTicks(t) => t,
        _ => return Err(DecodeError::Malformed("time-stamp")),
    };
    let varbinds = decode_varbinds(&mut p)?;
    p.finish()?;
    Ok(TrapV1Message {
        community,
        trap: TrapV1 {
            enterprise,
            agent_addr,
            generic_trap,
            specific_trap,
            time_stamp,
            varbinds,
        },
    })
}

// ------------------------------------------------------------------ SNMPv3

/// msgFlags bits.
pub mod flags {
    /// authFlag
    pub const AUTH: u8 = 0x01;
    /// privFlag
    pub const PRIV: u8 = 0x02;
    /// reportableFlag
    pub const REPORTABLE: u8 = 0x04;
}

/// USM security model number.
pub const SECURITY_MODEL_USM: i64 = 3;

/// UsmSecurityParameters (RFC 3414 section 2.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsmParams {
    /// msgAuthoritativeEngineID
    pub engine_id: Vec<u8>,
    /// msgAuthoritativeEngineBoots
    pub boots: u32,
    /// msgAuthoritativeEngineTime
    pub time: u32,
    /// msgUserName
    pub user: Vec<u8>,
    /// msgAuthenticationParameters
    pub auth_params: Vec<u8>,
    /// msgPrivacyParameters
    pub priv_params: Vec<u8>,
}

/// ScopedPDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPdu {
    /// contextEngineID
    pub context_engine_id: Vec<u8>,
    /// contextName
    pub context_name: Vec<u8>,
    /// data
    pub pdu: Pdu,
}

/// msgData as carried on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgData<'a> {
    /// Full TLV bytes of a plaintext ScopedPDU.
    Plain(&'a [u8]),
    /// Content of the encryptedPDU OCTET STRING.
    Encrypted(&'a [u8]),
}

/// A structurally decoded SNMPv3 message (not yet authenticated/decrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3Message<'a> {
    /// msgID
    pub msg_id: i32,
    /// msgMaxSize
    pub max_size: i32,
    /// msgFlags
    pub flags: u8,
    /// Security parameters.
    pub usm: UsmParams,
    /// Absolute byte range of msgAuthenticationParameters content.
    pub auth_range: Range<usize>,
    /// msgData
    pub data: MsgData<'a>,
}

/// Encode a ScopedPDU SEQUENCE.
pub fn encode_scoped_pdu(s: &ScopedPdu) -> Vec<u8> {
    let mut out = Vec::new();
    write_constructed(&mut out, tag::SEQUENCE, |o| {
        write_octets(o, &s.context_engine_id);
        write_octets(o, &s.context_name);
        encode_pdu(o, &s.pdu);
    });
    out
}

/// Decode a ScopedPDU. Bytes after the SEQUENCE are ignored because
/// decrypted DES plaintext carries block padding.
pub fn decode_scoped_pdu(buf: &[u8]) -> Result<ScopedPdu, DecodeError> {
    let mut r = Reader::new(buf);
    let mut s = r.enter(tag::SEQUENCE)?;
    let context_engine_id = s.octets()?.to_vec();
    let context_name = s.octets()?.to_vec();
    let pdu = decode_pdu(&mut s)?;
    s.finish()?;
    Ok(ScopedPdu {
        context_engine_id,
        context_name,
        pdu,
    })
}

/// Encode an SNMPv3 message. `data` is either plaintext ScopedPDU TLV bytes
/// or ciphertext (wrapped in an OCTET STRING here).
pub fn encode_v3(
    msg_id: i32,
    max_size: i32,
    msg_flags: u8,
    usm: &UsmParams,
    data: &MsgData<'_>,
) -> Vec<u8> {
    let mut sec = Vec::new();
    write_constructed(&mut sec, tag::SEQUENCE, |s| {
        write_octets(s, &usm.engine_id);
        write_int(s, i64::from(usm.boots));
        write_int(s, i64::from(usm.time));
        write_octets(s, &usm.user);
        write_octets(s, &usm.auth_params);
        write_octets(s, &usm.priv_params);
    });
    let mut out = Vec::new();
    write_constructed(&mut out, tag::SEQUENCE, |m| {
        write_int(m, version::V3);
        write_constructed(m, tag::SEQUENCE, |h| {
            write_int(h, i64::from(msg_id));
            write_int(h, i64::from(max_size));
            write_octets(h, &[msg_flags]);
            write_int(h, SECURITY_MODEL_USM);
        });
        write_octets(m, &sec);
        match data {
            MsgData::Plain(b) => m.extend_from_slice(b),
            MsgData::Encrypted(b) => write_octets(m, b),
        }
    });
    out
}

fn nonneg_u32(v: i64) -> Result<u32, DecodeError> {
    // RFC 3414: INTEGER (0..2147483647)
    if (0..=i64::from(i32::MAX)).contains(&v) {
        Ok(v as u32)
    } else {
        Err(DecodeError::IntegerOverflow)
    }
}

fn bounded_octets<'a>(r: &mut Reader<'a>, max: usize) -> Result<&'a [u8], DecodeError> {
    let b = r.octets()?;
    if b.len() > max {
        return Err(DecodeError::Malformed("USM field too long"));
    }
    Ok(b)
}

/// Structurally decode an SNMPv3 message.
pub fn decode_v3(buf: &[u8]) -> Result<V3Message<'_>, DecodeError> {
    let mut r = Reader::new(buf);
    let mut m = r.enter(tag::SEQUENCE)?;
    r.finish()?;
    let v = m.int()?;
    if v != version::V3 {
        return Err(DecodeError::UnsupportedVersion(v));
    }
    let mut h = m.enter(tag::SEQUENCE)?;
    let msg_id = h.int_i32()?;
    let max_size = h.int_i32()?;
    if msg_id < 0 || max_size < 484 {
        return Err(DecodeError::Malformed("bad msgID or msgMaxSize"));
    }
    let fl = h.octets()?;
    let [msg_flags] = <[u8; 1]>::try_from(fl).map_err(|_| DecodeError::Malformed("msgFlags"))?;
    if msg_flags & flags::PRIV != 0 && msg_flags & flags::AUTH == 0 {
        return Err(DecodeError::Malformed("privFlag without authFlag"));
    }
    let model = h.int()?;
    h.finish()?;
    if model != SECURITY_MODEL_USM {
        return Err(DecodeError::Malformed("security model is not USM"));
    }
    let sec_range = m.expect_range(tag::OCTET_STRING)?;
    let mut sec_outer = m.sub(sec_range)?;
    let mut s = sec_outer.enter(tag::SEQUENCE)?;
    sec_outer.finish()?;
    let engine_id = bounded_octets(&mut s, MAX_ENGINE_ID)?.to_vec();
    let boots = nonneg_u32(s.int()?)?;
    let time = nonneg_u32(s.int()?)?;
    let user = bounded_octets(&mut s, MAX_ENGINE_ID)?.to_vec();
    let auth_range = s.expect_range(tag::OCTET_STRING)?;
    let auth_params = s.slice(auth_range.clone())?.to_vec();
    let priv_params = s.octets()?.to_vec();
    s.finish()?;
    let data_start = m.position();
    let data = match m.peek_tag()? {
        tag::SEQUENCE => {
            m.next_range()?;
            MsgData::Plain(m.slice(data_start..m.position())?)
        }
        tag::OCTET_STRING => MsgData::Encrypted(m.octets()?),
        other => {
            return Err(DecodeError::UnexpectedTag {
                expected: tag::SEQUENCE,
                found: other,
            });
        }
    };
    m.finish()?;
    Ok(V3Message {
        msg_id,
        max_size,
        flags: msg_flags,
        usm: UsmParams {
            engine_id,
            boots,
            time,
            user,
            auth_params,
            priv_params,
        },
        auth_range,
        data,
    })
}

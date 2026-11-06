//! Trap/inform receiver tests: SNMPv1 Trap-PDU codec and RFC 3584
//! translation, SNMPv2c, SNMPv3 USM traps and informs. Loopback only.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::ber::{DecodeError, Oid, Value};
use crate::notify::{
    KEY_CACHE_CAPACITY, MAX_FAILURES_PER_MINUTE, MAX_MESSAGE, Notification, Outcome, Receiver,
    ReceiverConfig, Reject, V3User,
};
use crate::pdu::{
    self, MsgData, Pdu, PduType, ScopedPdu, TrapV1, UsmParams, encode_community, flags, version,
};
use crate::usm::{self, AuthProtocol, LocalKeys, PrivProtocol};

fn o(s: &str) -> Oid {
    s.parse().unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const SRC: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const SENDER_ENGINE: [u8; 9] = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3, 4];
const OUR_ENGINE: [u8; 9] = [0x80, 0, 0, 0, 5, 9, 9, 9, 9];
const AUTH_PW: &str = "authpassword";
const PRIV_PW: &str = "privpassword";

fn link_down_v1() -> TrapV1 {
    TrapV1 {
        enterprise: o("1.3.6.1.4.1.9"),
        agent_addr: [10, 0, 0, 1],
        generic_trap: 2,
        specific_trap: 0,
        time_stamp: 100,
        varbinds: vec![(o("1.3.6.1.2.1.2.2.1.1.2"), Value::Integer(2))],
    }
}

/// RFC 1157 section 4.1.6 Trap-PDU, assembled by hand:
///
/// ```text
/// 30 37                     Message SEQUENCE
///   02 01 00                version-1 (0)
///   04 06 "public"          community
///   a4 2a                   Trap-PDU [4] IMPLICIT SEQUENCE
///     06 06 2b06010401 09   enterprise 1.3.6.1.4.1.9
///     40 04 0a000001        agent-addr IpAddress 10.0.0.1
///     02 01 02              generic-trap linkDown(2)
///     02 01 00              specific-trap 0
///     43 01 64              time-stamp TimeTicks 100
///     30 11 30 0f           variable-bindings, one VarBind
///       06 0a 2b06010201020201 0102   ifIndex.2
///       02 01 02            INTEGER 2
/// ```
#[test]
fn v1_trap_round_trip_matches_hand_assembled_bytes() {
    let want = hex(
        "30 37 02 01 00 04 06 70 75 62 6c 69 63 a4 2a 06 06 2b 06 01 04 01 09
         40 04 0a 00 00 01 02 01 02 02 01 00 43 01 64 30 11 30 0f 06 0a 2b 06
         01 02 01 02 02 01 01 02 02 01 02",
    );
    let trap = link_down_v1();
    assert_eq!(pdu::encode_v1_trap(b"public", &trap), want);
    let m = pdu::decode_v1_trap(&want).unwrap();
    assert_eq!(m.community, b"public");
    assert_eq!(m.trap, trap);
    // The generic decoder still refuses the v1 Trap-PDU tag.
    assert_eq!(
        pdu::decode_community(&want).unwrap_err(),
        DecodeError::UnknownPduType(0xa4)
    );
}

#[test]
fn v1_trap_decode_rejects_bad_fields() {
    let base = link_down_v1();
    let bad = |t: &TrapV1| pdu::decode_v1_trap(&pdu::encode_v1_trap(b"c", t)).is_err();
    assert!(bad(&TrapV1 {
        generic_trap: 7,
        ..base.clone()
    }));
    // agent-addr of 5 octets
    let mut b = pdu::encode_v1_trap(b"public", &base);
    let at = b.windows(2).position(|w| w == [0x40, 0x04]).unwrap();
    b[at + 1] = 0x05;
    assert!(pdu::decode_v1_trap(&b).is_err());
    // negative specific-trap: 02 01 00 -> 02 01 ff
    let mut b = pdu::encode_v1_trap(b"public", &base);
    let at = b.windows(3).position(|w| w == [0x02, 0x01, 0x00]).unwrap();
    // the first match is the version; the specific-trap is the last one
    let at = b[at + 3..]
        .windows(3)
        .rposition(|w| w == [0x02, 0x01, 0x00])
        .map(|p| p + at + 3)
        .unwrap();
    b[at + 2] = 0xff;
    assert!(pdu::decode_v1_trap(&b).is_err());
    // version 2c with a v1 Trap-PDU
    let mut b = pdu::encode_v1_trap(b"public", &base);
    b[4] = 0x01;
    assert_eq!(
        pdu::decode_v1_trap(&b).unwrap_err(),
        DecodeError::UnsupportedVersion(1)
    );
    // trailing data
    let mut b = pdu::encode_v1_trap(b"public", &base);
    b.push(0);
    assert!(pdu::decode_v1_trap(&b).is_err());
}

/// RFC 3584 section 3.1: generic traps 0..=5 map to snmpTraps.(g+1),
/// enterpriseSpecific(6) to enterprise.0.specific.
#[test]
fn rfc3584_translation_of_generic_traps() {
    for g in 0..=6u8 {
        let t = TrapV1 {
            generic_trap: g,
            specific_trap: 17,
            ..link_down_v1()
        };
        let want = if g < 6 {
            o(&format!("1.3.6.1.6.3.1.1.5.{}", g + 1))
        } else {
            o("1.3.6.1.4.1.9.0.17")
        };
        assert_eq!(t.trap_oid().unwrap(), want, "generic {g}");
        let vb = t.to_v2_varbinds().unwrap();
        assert_eq!(vb[0], (o("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(100)));
        assert_eq!(vb[1], (o("1.3.6.1.6.3.1.1.4.1.0"), Value::ObjectId(want)));
        assert_eq!(vb[2], (o("1.3.6.1.2.1.2.2.1.1.2"), Value::Integer(2)));
        assert_eq!(
            vb[3],
            (o("1.3.6.1.6.3.18.1.3.0"), Value::IpAddress([10, 0, 0, 1]))
        );
        assert_eq!(
            vb[4],
            (
                o("1.3.6.1.6.3.1.1.4.3.0"),
                Value::ObjectId(o("1.3.6.1.4.1.9"))
            )
        );
        assert_eq!(vb.len(), 5);
    }
    // snmpTrapAddress.0 already present is not duplicated.
    let mut t = link_down_v1();
    t.varbinds
        .push((o("1.3.6.1.6.3.18.1.3.0"), Value::IpAddress([1, 2, 3, 4])));
    let vb = t.to_v2_varbinds().unwrap();
    assert_eq!(
        vb.iter()
            .filter(|(x, _)| *x == o("1.3.6.1.6.3.18.1.3.0"))
            .count(),
        1
    );
}

fn receiver(communities: &[&str], users: Vec<V3User>) -> Receiver {
    Receiver::new(ReceiverConfig {
        communities: communities.iter().map(|c| c.as_bytes().to_vec()).collect(),
        users,
        engine_id: Some(OUR_ENGINE.to_vec()),
    })
    .unwrap()
}

fn accepted(o: Outcome) -> (Notification, Option<Vec<u8>>) {
    match o {
        Outcome::Accepted {
            notification,
            reply,
        } => (notification, reply),
        other => panic!("not accepted: {other:?}"),
    }
}

#[test]
fn v1_and_v2c_through_the_receiver() {
    let mut r = receiver(&["public"], vec![]);
    let (n, reply) = accepted(r.handle(&pdu::encode_v1_trap(b"public", &link_down_v1()), SRC));
    assert_eq!(n.version, version::V1);
    assert_eq!(n.agent_addr, Some(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(reply.is_none());
    assert_eq!(
        r.handle(&pdu::encode_v1_trap(b"private", &link_down_v1()), SRC),
        Outcome::Rejected(Reject::BadCommunity)
    );
    let inform = Pdu {
        kind: PduType::InformRequest,
        request_id: 5,
        error_status: 0,
        error_index: 0,
        varbinds: vec![(o("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(1))],
    };
    let (n, reply) = accepted(r.handle(&encode_community(version::V2C, b"public", &inform), SRC));
    assert!(n.inform);
    let ack = pdu::decode_community(&reply.unwrap()).unwrap();
    assert_eq!((ack.pdu.kind, ack.pdu.request_id), (PduType::Response, 5));
    let get = Pdu {
        kind: PduType::GetRequest,
        ..inform.clone()
    };
    assert_eq!(
        r.handle(&encode_community(version::V2C, b"public", &get), SRC),
        Outcome::Rejected(Reject::UnsupportedPdu)
    );
    assert_eq!(
        r.handle(&encode_community(version::V1, b"public", &get), SRC),
        Outcome::Rejected(Reject::UnsupportedPdu)
    );
    assert_eq!(
        r.handle(&vec![0u8; MAX_MESSAGE + 1], SRC),
        Outcome::Rejected(Reject::TooLarge)
    );
    let s = r.stats().snapshot();
    assert_eq!(
        (s.received_v1, s.received_v2c, s.informs_acknowledged),
        (1, 1, 1)
    );
    assert_eq!((s.bad_community, s.unsupported_pdu, s.too_large), (1, 2, 1));
}

fn user(
    name: &str,
    auth: Option<AuthProtocol>,
    privacy: Option<PrivProtocol>,
    pin: Option<&[u8]>,
) -> V3User {
    V3User {
        user: name.into(),
        auth: auth.map(|a| (a, AUTH_PW.to_string())),
        privacy: privacy.map(|p| (p, PRIV_PW.to_string())),
        engine_id: pin.map(<[u8]>::to_vec),
    }
}

fn sender_keys(
    auth: Option<AuthProtocol>,
    privacy: Option<PrivProtocol>,
    engine: &[u8],
    auth_pw: &str,
    priv_pw: &str,
) -> LocalKeys {
    let a = auth.map(|a| {
        let ku = usm::password_to_key(a, auth_pw.as_bytes()).unwrap();
        (a, usm::localize_key(a, &ku, engine))
    });
    let p = match (auth, privacy) {
        (Some(a), Some(p)) => {
            let ku = usm::password_to_key(a, priv_pw.as_bytes()).unwrap();
            Some((p, usm::localize_key(a, &ku, engine)))
        }
        _ => None,
    };
    LocalKeys {
        auth: a,
        privacy: p,
    }
}

fn notification_pdu(kind: PduType, request_id: i32) -> Pdu {
    Pdu {
        kind,
        request_id,
        error_status: 0,
        error_index: 0,
        varbinds: vec![
            (o("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(4242)),
            (
                o("1.3.6.1.6.3.1.1.4.1.0"),
                Value::ObjectId(o("1.3.6.1.6.3.1.1.5.3")),
            ),
            (o("1.3.6.1.2.1.2.2.1.1.3"), Value::Integer(3)),
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn v3_message(
    kind: PduType,
    name: &str,
    engine: &[u8],
    boots: u32,
    time: u32,
    keys: &LocalKeys,
    extra_flags: u8,
    msg_id: i32,
) -> Vec<u8> {
    let usm_params = UsmParams {
        engine_id: engine.to_vec(),
        boots,
        time,
        user: name.as_bytes().to_vec(),
        ..UsmParams::default()
    };
    let scoped = ScopedPdu {
        context_engine_id: SENDER_ENGINE.to_vec(),
        context_name: vec![],
        pdu: notification_pdu(kind, msg_id + 1000),
    };
    usm::seal(msg_id, 65_507, extra_flags, usm_params, keys, 7, &scoped).unwrap()
}

fn v3_trap(name: &str, boots: u32, time: u32, keys: &LocalKeys) -> Vec<u8> {
    v3_message(
        PduType::TrapV2,
        name,
        &SENDER_ENGINE,
        boots,
        time,
        keys,
        0,
        1,
    )
}

const COMBOS: [(Option<AuthProtocol>, Option<PrivProtocol>); 10] = [
    (None, None),
    (Some(AuthProtocol::Md5), None),
    (Some(AuthProtocol::Sha1), None),
    (Some(AuthProtocol::Sha256), None),
    (Some(AuthProtocol::Md5), Some(PrivProtocol::Des)),
    (Some(AuthProtocol::Md5), Some(PrivProtocol::Aes128)),
    (Some(AuthProtocol::Sha1), Some(PrivProtocol::Des)),
    (Some(AuthProtocol::Sha1), Some(PrivProtocol::Aes128)),
    (Some(AuthProtocol::Sha256), Some(PrivProtocol::Des)),
    (Some(AuthProtocol::Sha256), Some(PrivProtocol::Aes128)),
];

#[test]
fn v3_trap_every_auth_priv_combination() {
    let users: Vec<V3User> = COMBOS
        .iter()
        .enumerate()
        .map(|(i, (a, p))| user(&format!("u{i}"), *a, *p, None))
        .collect();
    let mut r = receiver(&[], users);
    for (i, (a, p)) in COMBOS.iter().enumerate() {
        let keys = sender_keys(*a, *p, &SENDER_ENGINE, AUTH_PW, PRIV_PW);
        let msg = v3_trap(&format!("u{i}"), 3, 1000, &keys);
        if p.is_some() {
            // the varbinds are not visible in the ciphertext
            assert!(!msg.windows(3).any(|w| w == [0x43, 0x02, 0x10]));
        }
        let (n, reply) = accepted(r.handle(&msg, SRC));
        assert_eq!(n.version, version::V3);
        assert!(!n.inform && reply.is_none());
        assert_eq!(n.user.as_deref(), Some(format!("u{i}").as_str()));
        assert_eq!(n.engine_id.as_deref(), Some(&SENDER_ENGINE[..]));
        assert_eq!(n.varbinds, notification_pdu(PduType::TrapV2, 0).varbinds);
    }
    assert_eq!(r.stats().snapshot().received_v3, COMBOS.len() as u64);
}

#[test]
fn v3_trap_rejections() {
    let sha_aes = (Some(AuthProtocol::Sha1), Some(PrivProtocol::Aes128));
    let pinned_engine = [0x80, 0, 0, 0, 5, 1, 1, 1, 1];
    let mut r = receiver(
        &[],
        vec![
            user("ono", sha_aes.0, sha_aes.1, None),
            user(
                "pinned",
                Some(AuthProtocol::Md5),
                None,
                Some(&pinned_engine),
            ),
        ],
    );
    let good = sender_keys(sha_aes.0, sha_aes.1, &SENDER_ENGINE, AUTH_PW, PRIV_PW);
    let cases: Vec<(Vec<u8>, Reject)> = vec![
        (v3_trap("nobody", 1, 1, &good), Reject::UnknownUser),
        (
            v3_trap(
                "ono",
                1,
                1,
                &sender_keys(
                    sha_aes.0,
                    sha_aes.1,
                    &SENDER_ENGINE,
                    "wrongpassword",
                    PRIV_PW,
                ),
            ),
            Reject::WrongDigest,
        ),
        (
            v3_trap(
                "ono",
                1,
                1,
                &sender_keys(
                    sha_aes.0,
                    sha_aes.1,
                    &SENDER_ENGINE,
                    AUTH_PW,
                    "wrongprivpass",
                ),
            ),
            Reject::DecryptionError,
        ),
        (
            // keys localized for another engine than the one in the message
            v3_trap(
                "ono",
                1,
                1,
                &sender_keys(sha_aes.0, sha_aes.1, &OUR_ENGINE, AUTH_PW, PRIV_PW),
            ),
            Reject::WrongDigest,
        ),
        (
            v3_trap(
                "ono",
                1,
                1,
                &sender_keys(sha_aes.0, None, &SENDER_ENGINE, AUTH_PW, PRIV_PW),
            ),
            Reject::UnsupportedSecLevel,
        ),
        (
            v3_trap(
                "pinned",
                1,
                1,
                &sender_keys(Some(AuthProtocol::Md5), None, &SENDER_ENGINE, AUTH_PW, ""),
            ),
            Reject::UnknownEngineId,
        ),
        (
            v3_message(PduType::TrapV2, "ono", &[], 0, 0, &no_keys(), 0, 1),
            Reject::UnknownEngineId,
        ),
        (
            // an InformRequest without reportableFlag is not a trap
            v3_message(
                PduType::InformRequest,
                "ono",
                &SENDER_ENGINE,
                1,
                1,
                &good,
                0,
                1,
            ),
            Reject::UnsupportedPdu,
        ),
    ];
    for (i, (msg, want)) in cases.iter().enumerate() {
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10 + i as u8));
        assert_eq!(r.handle(msg, from), Outcome::Rejected(*want), "case {i}");
    }
    // The pinned user is accepted from its own engine.
    let pk = sender_keys(Some(AuthProtocol::Md5), None, &pinned_engine, AUTH_PW, "");
    let msg = v3_message(PduType::TrapV2, "pinned", &pinned_engine, 1, 1, &pk, 0, 1);
    accepted(r.handle(&msg, SRC));
    let s = r.stats().snapshot();
    assert_eq!(
        (
            s.unknown_user,
            s.wrong_digest,
            s.decryption_error,
            s.unsupported_sec_level,
            s.unknown_engine_id,
            s.unsupported_pdu,
            s.received_v3
        ),
        (1, 2, 1, 1, 2, 1, 1)
    );
}

fn no_keys() -> LocalKeys {
    LocalKeys {
        auth: None,
        privacy: None,
    }
}

#[test]
fn v3_trap_replay_outside_window_is_rejected() {
    let mut r = receiver(&[], vec![user("ono", Some(AuthProtocol::Sha1), None, None)]);
    let k = sender_keys(Some(AuthProtocol::Sha1), None, &SENDER_ENGINE, AUTH_PW, "");
    accepted(r.handle(&v3_trap("ono", 5, 10_000, &k), SRC));
    // within the window: fine
    accepted(r.handle(&v3_trap("ono", 5, 9_900, &k), SRC));
    // older than newest - 150 s, or an older boot: replay
    assert_eq!(
        r.handle(&v3_trap("ono", 5, 9_000, &k), SRC),
        Outcome::Rejected(Reject::NotInTimeWindow)
    );
    assert_eq!(
        r.handle(&v3_trap("ono", 4, 20_000, &k), SRC),
        Outcome::Rejected(Reject::NotInTimeWindow)
    );
    // latched boots value
    assert_eq!(
        r.handle(&v3_trap("ono", i32::MAX as u32, 1, &k), SRC),
        Outcome::Rejected(Reject::NotInTimeWindow)
    );
    // a reboot moves the mark forward
    accepted(r.handle(&v3_trap("ono", 6, 1, &k), SRC));
}

#[test]
fn key_cache_is_bounded() {
    let mut r = receiver(&[], vec![user("ono", Some(AuthProtocol::Md5), None, None)]);
    let ku = usm::password_to_key(AuthProtocol::Md5, AUTH_PW.as_bytes()).unwrap();
    for i in 0..(KEY_CACHE_CAPACITY as u32 + 50) {
        let mut engine = vec![0x80, 0, 0, 0, 5];
        engine.extend_from_slice(&i.to_be_bytes());
        let keys = LocalKeys {
            auth: Some((
                AuthProtocol::Md5,
                usm::localize_key(AuthProtocol::Md5, &ku, &engine),
            )),
            privacy: None,
        };
        let msg = v3_message(PduType::TrapV2, "ono", &engine, 1, 1, &keys, 0, 1);
        // distinct sources so the rate limiter does not interfere
        let from = IpAddr::V4(Ipv4Addr::from(0x7f00_0000 + i));
        accepted(r.handle(&msg, from));
        assert!(r.cached_keys() <= KEY_CACHE_CAPACITY);
    }
    assert_eq!(r.cached_keys(), KEY_CACHE_CAPACITY);
    // Failed authentications never populate the cache.
    let mut r = receiver(&[], vec![user("ono", Some(AuthProtocol::Md5), None, None)]);
    let bad = sender_keys(
        Some(AuthProtocol::Md5),
        None,
        &SENDER_ENGINE,
        "wrongpassword",
        "",
    );
    let _ = r.handle(&v3_trap("ono", 1, 1, &bad), SRC);
    assert_eq!(r.cached_keys(), 0);
}

#[test]
fn failures_are_rate_limited_per_source() {
    let mut r = receiver(&[], vec![user("ono", Some(AuthProtocol::Md5), None, None)]);
    let k = sender_keys(Some(AuthProtocol::Md5), None, &SENDER_ENGINE, AUTH_PW, "");
    let bad = v3_trap("nobody", 1, 1, &k);
    for _ in 0..MAX_FAILURES_PER_MINUTE {
        assert_eq!(r.handle(&bad, SRC), Outcome::Rejected(Reject::UnknownUser));
    }
    assert_eq!(r.handle(&bad, SRC), Outcome::Rejected(Reject::RateLimited));
    // even valid messages from that source are ignored for the minute
    assert_eq!(
        r.handle(&v3_trap("ono", 1, 1, &k), SRC),
        Outcome::Rejected(Reject::RateLimited)
    );
    // other sources, and v1/v2c, are unaffected
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    accepted(r.handle(&v3_trap("ono", 1, 1, &k), other));
    accepted(r.handle(&pdu::encode_v1_trap(b"x", &link_down_v1()), SRC));
    assert_eq!(r.stats().snapshot().rate_limited, 2);
}

fn decode_report(buf: &[u8]) -> (UsmParams, ScopedPdu) {
    let m = pdu::decode_v3(buf).unwrap();
    let MsgData::Plain(b) = m.data else {
        panic!("report must be plaintext")
    };
    (m.usm, pdu::decode_scoped_pdu(b).unwrap())
}

#[test]
fn inform_discovery_time_window_and_response() {
    let (auth, privacy) = (Some(AuthProtocol::Sha256), Some(PrivProtocol::Aes128));
    let rx = receiver(&[], vec![user("ono", auth, privacy, None)]);
    let engine_id = rx.engine_id().to_vec();
    let stats = rx.stats();
    // Receiver on loopback.
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let addr = sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let server = thread::spawn(move || {
        let mut rx = rx;
        let mut buf = vec![0u8; 65_535];
        while !stop2.load(Ordering::Relaxed) {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let reply = match rx.handle(&buf[..n], from.ip()) {
                Outcome::Accepted { reply, .. } => reply,
                Outcome::Report { reply, .. } => Some(reply),
                Outcome::Rejected(_) => None,
            };
            if let Some(r) = reply {
                let _ = sock.send_to(&r, from);
            }
        }
    });
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    // A real sender retransmits; so does this test, because loopback UDP on
    // a busy CI runner can drop a datagram. Replies are matched by msgID so
    // a late duplicate is never taken for the next answer.
    tx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = vec![0u8; 65_535];
    let mut retries = 0u32;
    let mut exchange = |step: &str, msg: &[u8]| {
        let want = pdu::decode_v3(msg).unwrap().msg_id;
        for attempt in 0..8 {
            if attempt > 0 {
                retries += 1;
                eprintln!("{step}: no reply, retransmitting ({:?})", stats.snapshot());
            }
            tx.send_to(msg, addr).unwrap();
            while let Ok((n, _)) = tx.recv_from(&mut buf) {
                if pdu::decode_v3(&buf[..n]).is_ok_and(|m| m.msg_id == want) {
                    return buf[..n].to_vec();
                }
            }
        }
        panic!("{step}: no reply after 8 attempts ({:?})", stats.snapshot());
    };

    // 1. Discovery: noAuthNoPriv, reportable, empty engine ID and user.
    let probe_usm = UsmParams::default();
    let probe_scoped = ScopedPdu {
        context_engine_id: vec![],
        context_name: vec![],
        pdu: Pdu {
            kind: PduType::GetRequest,
            request_id: 77,
            error_status: 0,
            error_index: 0,
            varbinds: vec![],
        },
    };
    let probe = usm::seal(
        11,
        65_507,
        flags::REPORTABLE,
        probe_usm,
        &no_keys(),
        1,
        &probe_scoped,
    )
    .unwrap();
    let report = exchange("discovery", &probe);
    let (rusm, rscoped) = decode_report(&report);
    assert_eq!(pdu::decode_v3(&report).unwrap().msg_id, 11);
    assert_eq!(rusm.engine_id, engine_id);
    assert_eq!(rusm.boots, 1);
    assert_eq!(rscoped.pdu.kind, PduType::Report);
    assert_eq!(rscoped.pdu.request_id, 77);
    assert_eq!(rscoped.pdu.varbinds[0].0, o("1.3.6.1.6.3.15.1.1.4.0"));

    // 2. Keys localized with *our* engine ID; out-of-window time first.
    let keys = sender_keys(auth, privacy, &engine_id, AUTH_PW, PRIV_PW);
    let inform = |time: u32, boots: u32, id: i32| {
        v3_message(
            PduType::InformRequest,
            "ono",
            &engine_id,
            boots,
            time,
            &keys,
            flags::REPORTABLE,
            id,
        )
    };
    let late = exchange("late inform", &inform(rusm.time + 1000, rusm.boots, 12));
    let opened = usm::open(&late, &keys).expect("time-window report is authenticated");
    assert_eq!(opened.flags & (flags::AUTH | flags::PRIV), flags::AUTH);
    assert_eq!(opened.scoped.pdu.kind, PduType::Report);
    assert_eq!(opened.scoped.pdu.varbinds[0].0, o("1.3.6.1.6.3.15.1.1.2.0"));
    let wrong_boot = exchange("wrong boots", &inform(rusm.time, rusm.boots + 1, 13));
    assert_eq!(
        usm::open(&wrong_boot, &keys).unwrap().scoped.pdu.varbinds[0].0,
        o("1.3.6.1.6.3.15.1.1.2.0")
    );

    // 3. In-window inform: authenticated, encrypted Response.
    let resp = exchange(
        "in-window inform",
        &inform(opened.usm.time, opened.usm.boots, 14),
    );
    let opened = usm::open(&resp, &keys).expect("authenticated response");
    assert_eq!(opened.msg_id, 14);
    assert_eq!(opened.flags, flags::AUTH | flags::PRIV);
    assert_eq!(opened.usm.engine_id, engine_id);
    assert_eq!(opened.scoped.pdu.kind, PduType::Response);
    assert_eq!(opened.scoped.pdu.request_id, 1014);
    assert_eq!(
        opened.scoped.pdu.varbinds,
        notification_pdu(PduType::InformRequest, 0).varbinds
    );

    // 4. Wrong password: dropped, no reply.
    let bad = sender_keys(auth, privacy, &engine_id, "wrongpassword", PRIV_PW);
    let msg = v3_message(
        PduType::InformRequest,
        "ono",
        &engine_id,
        1,
        opened.usm.time,
        &bad,
        flags::REPORTABLE,
        15,
    );
    tx.send_to(&msg, addr).unwrap();
    tx.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    // Nothing answers message 15 (a late duplicate of an earlier reply may still arrive).
    while let Ok((n, _)) = tx.recv_from(&mut buf) {
        assert_ne!(pdu::decode_v3(&buf[..n]).map(|m| m.msg_id).ok(), Some(15));
    }

    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
    let s = stats.snapshot();
    if retries == 0 {
        assert_eq!(s.received_v3, 1);
        assert_eq!(s.informs_acknowledged, 1);
        assert_eq!(s.reports_sent, 3);
        assert_eq!(s.unknown_engine_id, 1);
        assert_eq!(s.not_in_time_window, 2);
    } else {
        // A retransmitted request is answered again.
        assert!(s.informs_acknowledged >= 1 && s.reports_sent >= 3, "{s:?}");
    }
    assert_eq!(s.wrong_digest, 1);
}

#[test]
fn random_engine_ids_differ_and_are_valid() {
    let a = crate::notify::random_engine_id();
    let b = crate::notify::random_engine_id();
    assert_ne!(a, b);
    assert_eq!(a.len(), 13);
    assert_eq!(a[0] & 0x80, 0x80);
    assert!(Receiver::new(ReceiverConfig::default()).is_ok());
    // bad configuration
    for bad in [
        user("", Some(AuthProtocol::Md5), None, None),
        user(&"x".repeat(33), Some(AuthProtocol::Md5), None, None),
        user("p", None, Some(PrivProtocol::Des), None),
        user("e", Some(AuthProtocol::Md5), None, Some(&[1, 2, 3])),
        V3User {
            auth: Some((AuthProtocol::Md5, "short".into())),
            ..user("s", None, None, None)
        },
    ] {
        assert!(
            Receiver::new(ReceiverConfig {
                users: vec![bad.clone()],
                ..Default::default()
            })
            .is_err(),
            "{bad:?}"
        );
    }
}

/// Deterministic mutation fuzzing of the new decoders and the receiver:
/// nothing may panic.
#[test]
fn notify_mutation_fuzz_never_panics() {
    let (a, p) = (Some(AuthProtocol::Sha1), Some(PrivProtocol::Des));
    let mut r = receiver(&[], vec![user("ono", a, p, None)]);
    let ours = r.engine_id().to_vec();
    let trap_keys = sender_keys(a, p, &SENDER_ENGINE, AUTH_PW, PRIV_PW);
    let inform_keys = sender_keys(a, p, &ours, AUTH_PW, PRIV_PW);
    let mut seeds = vec![
        pdu::encode_v1_trap(b"public", &link_down_v1()),
        encode_community(
            version::V2C,
            b"public",
            &notification_pdu(PduType::InformRequest, 3),
        ),
        v3_trap("ono", 1, 1, &trap_keys),
        v3_message(
            PduType::InformRequest,
            "ono",
            &ours,
            1,
            0,
            &inform_keys,
            flags::REPORTABLE,
            2,
        ),
        v3_message(
            PduType::GetRequest,
            "",
            &[],
            0,
            0,
            &no_keys(),
            flags::REPORTABLE,
            3,
        ),
    ];
    for s in &seeds {
        // every seed is accepted or answered before mutation
        assert!(!matches!(r.handle(s, SRC), Outcome::Rejected(_)));
    }
    seeds.push(pdu::encode_v1_trap(
        b"c",
        &TrapV1 {
            generic_trap: 6,
            specific_trap: u32::MAX,
            ..link_down_v1()
        },
    ));
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut src = 0u32;
    for seed in &seeds {
        for _ in 0..3000 {
            let mut m = seed.clone();
            let ops = 1 + next() % 4;
            for _ in 0..ops {
                if m.is_empty() {
                    break;
                }
                let at = (next() as usize) % m.len();
                match next() % 6 {
                    0 => m[at] ^= 1 << (next() % 8),
                    1 => m[at] = next() as u8,
                    2 => m.truncate(at),
                    3 => m.insert(at, next() as u8),
                    4 => m[at] = [0x80, 0x84, 0xff, 0x00, 0xa4, 0x40][(next() % 6) as usize],
                    _ => {
                        m.remove(at);
                    }
                }
            }
            if let Ok(t) = pdu::decode_v1_trap(&m) {
                let _ = t.trap.to_v2_varbinds();
            }
            src = src.wrapping_add(1);
            let _ = r.handle(&m, IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (src % 5000))));
        }
    }
    assert!(r.cached_keys() <= KEY_CACHE_CAPACITY);
}

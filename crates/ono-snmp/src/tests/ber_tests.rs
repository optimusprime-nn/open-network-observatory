use crate::ber::{self, DecodeError, MAX_DEPTH, Oid, Reader, Value, tag};
use crate::pdu::{
    self, MsgData, Pdu, PduType, ScopedPdu, UsmParams, decode_community, encode_community, version,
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

fn enc(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ber::write_value(&mut out, v);
    out
}

fn dec(b: &[u8]) -> Result<Value, DecodeError> {
    let mut r = Reader::new(b);
    let v = r.value()?;
    r.finish()?;
    Ok(v)
}

#[test]
fn integer_encodings_are_minimal_twos_complement() {
    let cases: [(i64, &str); 9] = [
        (0, "02 01 00"),
        (127, "02 01 7f"),
        (128, "02 02 00 80"),
        (256, "02 02 01 00"),
        (-1, "02 01 ff"),
        (-128, "02 01 80"),
        (-129, "02 02 ff 7f"),
        (i64::from(i32::MAX), "02 04 7f ff ff ff"),
        (i64::MIN, "02 08 80 00 00 00 00 00 00 00"),
    ];
    for (v, want) in cases {
        assert_eq!(enc(&Value::Integer(v)), hex(want), "{v}");
        assert_eq!(dec(&hex(want)), Ok(Value::Integer(v)));
    }
}

#[test]
fn unsigned_types() {
    assert_eq!(
        enc(&Value::Counter32(u32::MAX)),
        hex("41 05 00 ff ff ff ff")
    );
    assert_eq!(enc(&Value::Gauge32(0)), hex("42 01 00"));
    assert_eq!(enc(&Value::TimeTicks(128)), hex("43 02 00 80"));
    assert_eq!(
        enc(&Value::Counter64(u64::MAX)),
        hex("46 09 00 ff ff ff ff ff ff ff ff")
    );
    // Lenient: agents that omit the leading zero octet.
    assert_eq!(
        dec(&hex("41 04 ff ff ff ff")),
        Ok(Value::Counter32(u32::MAX))
    );
    // Too wide for 32 bits.
    assert_eq!(
        dec(&hex("41 05 01 00 00 00 00")),
        Err(DecodeError::IntegerOverflow)
    );
    assert_eq!(
        dec(&hex("41 06 00 00 00 00 00 00")),
        Err(DecodeError::BadInteger)
    );
    assert_eq!(dec(&hex("41 00")), Err(DecodeError::BadInteger));
    assert_eq!(dec(&hex("02 00")), Err(DecodeError::BadInteger));
    assert_eq!(
        dec(&hex("02 09 00 00 00 00 00 00 00 00 01")),
        Err(DecodeError::BadInteger)
    );
}

#[test]
fn oid_encoding() {
    let mut out = Vec::new();
    ber::write_oid(&mut out, &o("1.3.6.1.2.1.1.1.0"));
    assert_eq!(out, hex("06 08 2b 06 01 02 01 01 01 00"));
    out.clear();
    ber::write_oid(&mut out, &o("2.999.3"));
    assert_eq!(out, hex("06 03 88 37 03"));
    let big = o("1.3.4294967295.128");
    let mut out = Vec::new();
    ber::write_oid(&mut out, &big);
    assert_eq!(out, hex("06 08 2b 8f ff ff ff 7f 81 00"));
    assert_eq!(dec(&out), Ok(Value::ObjectId(big)));
    assert_eq!(o(".1.0.8802.1").to_string(), "1.0.8802.1");
}

#[test]
fn oid_rejects_malformed() {
    for bad in [
        "",
        "1",
        "3.1",
        "1.40",
        "0.40.1",
        "1.2.x",
        "1..2",
        "1.2.4294967296",
    ] {
        assert!(bad.parse::<Oid>().is_err(), "{bad:?}");
    }
    let long = vec!["1"; 129].join(".");
    assert!(long.parse::<Oid>().is_err());
    for bad in [
        "06 00",                      // empty
        "06 02 2b 80",                // truncated subidentifier
        "06 03 2b 80 01",             // non-minimal (leading 0x80)
        "06 07 2b 90 80 80 80 80 00", // arc overflows u32
    ] {
        assert_eq!(dec(&hex(bad)), Err(DecodeError::BadOid), "{bad}");
    }
    // 129 arcs.
    let mut c = vec![0x2b];
    c.extend(std::iter::repeat_n(1u8, 127));
    let mut tlv = Vec::new();
    ber::write_tlv(&mut tlv, tag::OID, &c);
    assert_eq!(dec(&tlv), Err(DecodeError::BadOid));
}

#[test]
fn oid_ordering_is_mib_order() {
    let mut v = [
        o("1.3.6.1.2"),
        o("1.3.6.1.10"),
        o("1.3.6.1"),
        o("1.3.6.1.2.0"),
    ];
    v.sort();
    let s: Vec<String> = v.iter().map(Oid::to_string).collect();
    assert_eq!(s, ["1.3.6.1", "1.3.6.1.2", "1.3.6.1.2.0", "1.3.6.1.10"]);
}

#[test]
fn value_round_trips() {
    let values = [
        Value::Integer(-42),
        Value::OctetString(b"hello".to_vec()),
        Value::OctetString(vec![]),
        Value::OctetString(vec![0xab; 300]), // long-form length
        Value::Null,
        Value::ObjectId(o("1.3.6.1.4.1.9.1.1208")),
        Value::IpAddress([10, 0, 0, 1]),
        Value::Counter32(123_456),
        Value::Gauge32(1_000_000_000),
        Value::TimeTicks(8_640_000),
        Value::Opaque(vec![0x9f, 0x78, 0x04, 0x3f, 0x80, 0, 0]),
        Value::Counter64(0x0123_4567_89ab_cdef),
        Value::NoSuchObject,
        Value::NoSuchInstance,
        Value::EndOfMibView,
    ];
    for v in values {
        assert_eq!(dec(&enc(&v)), Ok(v.clone()), "{v:?}");
    }
}

#[test]
fn length_and_tag_checks() {
    assert_eq!(
        dec(&hex("04 81 02 61 62")),
        Ok(Value::OctetString(b"ab".to_vec()))
    );
    assert_eq!(
        dec(&hex("04 80 61 00 00")),
        Err(DecodeError::IndefiniteLength)
    );
    assert_eq!(
        dec(&hex("04 85 00 00 00 00 01 61")),
        Err(DecodeError::LengthTooLong)
    );
    assert_eq!(dec(&hex("04 05 61 62")), Err(DecodeError::Truncated));
    assert_eq!(dec(&hex("04 84 ff ff ff ff")), Err(DecodeError::Truncated));
    assert_eq!(dec(&hex("04")), Err(DecodeError::Truncated));
    assert_eq!(dec(&hex("1f 01 00")), Err(DecodeError::HighTagNumber));
    assert_eq!(dec(&hex("05 01 00")), Err(DecodeError::BadNull));
    assert_eq!(dec(&hex("80 01 00")), Err(DecodeError::BadNull));
    assert_eq!(dec(&hex("40 03 01 02 03")), Err(DecodeError::BadIpAddress));
    assert_eq!(
        dec(&hex("47 01 00")),
        Err(DecodeError::UnknownValueTag(0x47))
    );
    assert_eq!(dec(&hex("30 00")), Err(DecodeError::UnknownValueTag(0x30)));
    assert_eq!(dec(&hex("05 00 00")), Err(DecodeError::TrailingData));
}

#[test]
fn nesting_depth_is_limited() {
    let mut b = Vec::new();
    for _ in 0..20 {
        let mut outer = Vec::new();
        ber::write_tlv(&mut outer, tag::SEQUENCE, &b);
        b = outer;
    }
    let mut r = Reader::new(&b);
    let mut depth = 0;
    let err = loop {
        match r.enter(tag::SEQUENCE) {
            Ok(inner) => {
                r = inner;
                depth += 1;
            }
            Err(e) => break e,
        }
    };
    assert_eq!(err, DecodeError::TooDeep);
    assert_eq!(depth, MAX_DEPTH);
}

fn sys_descr_get(id: i32) -> Pdu {
    Pdu {
        kind: PduType::GetRequest,
        request_id: id,
        error_status: 0,
        error_index: 0,
        varbinds: vec![(o("1.3.6.1.2.1.1.1.0"), Value::Null)],
    }
}

/// Hand-assembled v2c GetRequest for sysDescr.0, community "public", id 1.
#[test]
fn v2c_get_request_matches_hand_encoding() {
    let want = hex("30 26
           02 01 01
           04 06 70 75 62 6c 69 63
           a0 19
             02 01 01
             02 01 00
             02 01 00
             30 0e
               30 0c
                 06 08 2b 06 01 02 01 01 01 00
                 05 00");
    let got = encode_community(version::V2C, b"public", &sys_descr_get(1));
    assert_eq!(got, want);
    let m = decode_community(&want).unwrap();
    assert_eq!(m.version, version::V2C);
    assert_eq!(m.community, b"public");
    assert_eq!(m.pdu, sys_descr_get(1));
}

/// v1 GetNext and v2c GetBulk (non-repeaters 0, max-repetitions 10).
#[test]
fn getnext_and_getbulk_hand_encodings() {
    let mut p = sys_descr_get(200);
    p.kind = PduType::GetNextRequest;
    p.varbinds = vec![(o("1.3.6.1.2.1.2.2.1.2"), Value::Null)];
    let want = hex("30 28 02 01 00 04 06 70 75 62 6c 69 63
           a1 1b 02 02 00 c8 02 01 00 02 01 00
             30 0f 30 0d 06 09 2b 06 01 02 01 02 02 01 02 05 00");
    assert_eq!(encode_community(version::V1, b"public", &p), want);

    p.kind = PduType::GetBulkRequest;
    p.error_index = 10;
    let want = hex("30 28 02 01 01 04 06 70 75 62 6c 69 63
           a5 1b 02 02 00 c8 02 01 00 02 01 0a
             30 0f 30 0d 06 09 2b 06 01 02 01 02 02 01 02 05 00");
    assert_eq!(encode_community(version::V2C, b"public", &p), want);
}

#[test]
fn response_with_all_types_round_trips() {
    let p = sample_response();
    for (ver, kind) in [
        (version::V1, PduType::Response),
        (version::V2C, PduType::Report),
    ] {
        let mut p = p.clone();
        p.kind = kind;
        let b = encode_community(ver, b"c0mm", &p);
        assert_eq!(decode_community(&b).unwrap().pdu, p);
    }
}

fn sample_response() -> Pdu {
    Pdu {
        kind: PduType::Response,
        request_id: 0x7fff_fffe,
        error_status: 0,
        error_index: 0,
        varbinds: vec![
            (
                o("1.3.6.1.2.1.1.1.0"),
                Value::OctetString(b"Linux box".to_vec()),
            ),
            (
                o("1.3.6.1.2.1.1.2.0"),
                Value::ObjectId(o("1.3.6.1.4.1.8072.3.2.10")),
            ),
            (o("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(12345)),
            (
                o("1.3.6.1.2.1.4.20.1.1.10.0.0.1"),
                Value::IpAddress([10, 0, 0, 1]),
            ),
            (o("1.3.6.1.2.1.2.2.1.10.1"), Value::Counter32(99)),
            (o("1.3.6.1.2.1.2.2.1.5.1"), Value::Gauge32(1_000_000_000)),
            (o("1.3.6.1.2.1.31.1.1.1.6.1"), Value::Counter64(1 << 40)),
            (o("1.3.6.1.2.1.1.9.0"), Value::NoSuchObject),
            (o("1.3.6.1.2.1.1.9.1"), Value::NoSuchInstance),
            (o("1.3.6.1.9"), Value::EndOfMibView),
            (o("1.3.6.1.4.1.1"), Value::Opaque(vec![1, 2, 3])),
            (o("1.3.6.1.2.1.1.7.0"), Value::Integer(72)),
        ],
    }
}

#[test]
fn message_structure_errors() {
    let good = encode_community(version::V2C, b"public", &sys_descr_get(1));
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(decode_community(&trailing), Err(DecodeError::TrailingData));
    let mut v3 = good.clone();
    v3[4] = 3;
    assert_eq!(
        decode_community(&v3),
        Err(DecodeError::UnsupportedVersion(3))
    );
    let mut trap = good.clone();
    trap[13] = 0xa4;
    assert_eq!(
        decode_community(&trap),
        Err(DecodeError::UnknownPduType(0xa4))
    );
    // request-id that does not fit i32
    let mut p = Vec::new();
    ber::write_constructed(&mut p, 0xa2, |o| {
        ber::write_int(o, 1 << 40);
        ber::write_int(o, 0);
        ber::write_int(o, 0);
        ber::write_tlv(o, tag::SEQUENCE, &[]);
    });
    let mut m = Vec::new();
    ber::write_constructed(&mut m, tag::SEQUENCE, |o| {
        ber::write_int(o, 1);
        ber::write_octets(o, b"x");
        o.extend_from_slice(&p);
    });
    assert_eq!(decode_community(&m), Err(DecodeError::IntegerOverflow));
}

#[test]
fn too_many_varbinds_rejected() {
    let mut p = sys_descr_get(1);
    p.varbinds = vec![(o("1.3"), Value::Null); pdu::MAX_VARBINDS + 1];
    let b = encode_community(version::V2C, b"p", &p);
    assert_eq!(decode_community(&b), Err(DecodeError::TooManyVarbinds));
}

#[test]
fn v3_message_round_trip_and_checks() {
    let usm_params = UsmParams {
        engine_id: vec![0x80, 0, 0x1f, 0x88, 4, 1, 2, 3],
        boots: 3,
        time: 999,
        user: b"ono".to_vec(),
        auth_params: vec![0; 12],
        priv_params: vec![],
    };
    let scoped = pdu::encode_scoped_pdu(&ScopedPdu {
        context_engine_id: usm_params.engine_id.clone(),
        context_name: vec![],
        pdu: sys_descr_get(5),
    });
    let b = pdu::encode_v3(77, 65507, 0x05, &usm_params, &MsgData::Plain(&scoped));
    let m = pdu::decode_v3(&b).unwrap();
    assert_eq!(m.msg_id, 77);
    assert_eq!(m.flags, 0x05);
    assert_eq!(m.usm, usm_params);
    assert_eq!(m.auth_range.len(), 12);
    assert_eq!(&b[m.auth_range.clone()], &[0u8; 12]);
    assert_eq!(m.data, MsgData::Plain(&scoped[..]));

    // privFlag without authFlag
    let bad = pdu::encode_v3(77, 65507, 0x02, &usm_params, &MsgData::Plain(&scoped));
    assert!(pdu::decode_v3(&bad).is_err());
    // engine ID longer than 32 octets
    let mut long = usm_params.clone();
    long.engine_id = vec![1; 33];
    let bad = pdu::encode_v3(77, 65507, 0, &long, &MsgData::Plain(&scoped));
    assert!(pdu::decode_v3(&bad).is_err());
    // msgMaxSize below 484
    let bad = pdu::encode_v3(77, 100, 0, &usm_params, &MsgData::Plain(&scoped));
    assert!(pdu::decode_v3(&bad).is_err());
}

fn keys_for(auth: AuthProtocol, privacy: Option<PrivProtocol>) -> LocalKeys {
    let engine = [0x80, 0, 0x1f, 0x88, 4, 1, 2, 3];
    let ku = usm::password_to_key(auth, b"authpassword").unwrap();
    let pk = usm::password_to_key(auth, b"privpassword").unwrap();
    LocalKeys {
        auth: Some((auth, usm::localize_key(auth, &ku, &engine))),
        privacy: privacy.map(|p| (p, usm::localize_key(auth, &pk, &engine))),
    }
}

/// Deterministic mutation fuzzing: no decoder may panic on any mutation of
/// valid v1/v2c/v3 (plain and encrypted) messages.
#[test]
fn mutation_fuzz_never_panics() {
    let keys = [
        keys_for(AuthProtocol::Sha1, Some(PrivProtocol::Aes128)),
        keys_for(AuthProtocol::Md5, Some(PrivProtocol::Des)),
        keys_for(AuthProtocol::Sha256, None),
    ];
    let mut seeds = vec![
        encode_community(version::V2C, b"public", &sys_descr_get(1)),
        encode_community(version::V1, b"public", &sample_response()),
    ];
    for k in &keys {
        let usm_params = UsmParams {
            engine_id: vec![0x80, 0, 0x1f, 0x88, 4, 1, 2, 3],
            boots: 3,
            time: 999,
            user: b"ono".to_vec(),
            ..UsmParams::default()
        };
        let scoped = ScopedPdu {
            context_engine_id: usm_params.engine_id.clone(),
            context_name: vec![],
            pdu: sample_response(),
        };
        seeds.push(usm::seal(9, 65507, 0, usm_params, k, 42, &scoped).unwrap());
    }
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut decoded_ok = 0usize;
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
                    4 => m[at] = [0x80, 0x84, 0xff, 0x00, 0x30, 0x1f][(next() % 6) as usize],
                    _ => {
                        m.remove(at);
                    }
                }
            }
            if decode_community(&m).is_ok() {
                decoded_ok += 1;
            }
            let _ = pdu::peek_version(&m);
            let _ = pdu::decode_v3(&m);
            let _ = pdu::decode_scoped_pdu(&m);
            for k in &keys {
                let _ = usm::open(&m, k);
            }
            let mut r = Reader::new(&m);
            while r.value().is_ok() {}
        }
    }
    // Sanity: some mutations (e.g. of string bytes) still decode.
    assert!(decoded_ok > 0);
}

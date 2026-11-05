use crate::error::Error;
use crate::pdu::{Pdu, PduType, ScopedPdu, UsmParams};
use crate::usm::{self, AuthProtocol, LocalKeys, OpenError, PrivProtocol};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const RFC_ENGINE: &str = "00 00 00 00 00 00 00 00 00 00 00 02";

/// RFC 3414 A.3.1 (MD5) and A.3.2 (SHA) password "maplesyrup".
#[test]
fn rfc3414_key_localization_vectors() {
    let engine = hex(RFC_ENGINE);
    let ku = usm::password_to_key(AuthProtocol::Md5, b"maplesyrup").unwrap();
    assert_eq!(ku, hex("9f af 32 83 88 4e 92 83 4e bc 98 47 d8 ed d9 63"));
    assert_eq!(
        usm::localize_key(AuthProtocol::Md5, &ku, &engine),
        hex("52 6f 5e ed 9f cc e2 6f 89 64 c2 93 07 87 d8 2b")
    );
    let ku = usm::password_to_key(AuthProtocol::Sha1, b"maplesyrup").unwrap();
    assert_eq!(
        ku,
        hex("9f b5 cc 03 81 49 7b 37 93 52 89 39 ff 78 8d 5d 79 14 52 11")
    );
    assert_eq!(
        usm::localize_key(AuthProtocol::Sha1, &ku, &engine),
        hex("66 95 fe bc 92 88 e3 62 82 23 5f c7 15 1f 12 84 97 b3 8f 3f")
    );
}

/// Same algorithm with SHA-256 (RFC 7860 reuses RFC 3414 A.2). RFC 7860 has
/// no published vector; this one was computed independently with Python's
/// hashlib.
#[test]
fn sha256_key_localization_cross_checked() {
    let ku = usm::password_to_key(AuthProtocol::Sha256, b"maplesyrup").unwrap();
    assert_eq!(
        ku,
        hex("ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac")
    );
    assert_eq!(
        usm::localize_key(AuthProtocol::Sha256, &ku, &hex(RFC_ENGINE)),
        hex("8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b")
    );
}

#[test]
fn short_password_rejected() {
    assert!(matches!(
        usm::password_to_key(AuthProtocol::Sha1, b"short"),
        Err(Error::Config(_))
    ));
}

/// RFC 2202 / RFC 4231 test case 1, truncated to the USM MAC lengths.
#[test]
fn hmac_truncation() {
    let m = usm::mac(AuthProtocol::Md5, &[0x0b; 16], b"Hi There").unwrap();
    assert_eq!(m, hex("9294727a3638bb1c13f48ef8")); // 96 bits
    let m = usm::mac(AuthProtocol::Sha1, &[0x0b; 20], b"Hi There").unwrap();
    assert_eq!(m, hex("b617318655057264e28bc0b6"));
    let m = usm::mac(AuthProtocol::Sha256, &[0x0b; 20], b"Hi There").unwrap();
    assert_eq!(m, hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da7")); // 192 bits
}

/// NIST SP 800-38A F.3.13 CFB128-AES128 block 1, with the RFC 3826 IV
/// (boots || time || salt) chosen to equal the NIST IV.
#[test]
fn aes_cfb_known_answer() {
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let pt = hex("6bc1bee22e409f96e93d7e117393172a");
    let (ct, params) = usm::encrypt(
        PrivProtocol::Aes128,
        &key,
        0x0001_0203,
        0x0405_0607,
        0x0809_0a0b_0c0d_0e0f,
        &pt,
    )
    .unwrap();
    assert_eq!(ct, hex("3b3fd92eb72dad20333449f8e83cfb4a"));
    assert_eq!(params, hex("08090a0b0c0d0e0f"));
    let back = usm::decrypt(
        PrivProtocol::Aes128,
        &key,
        0x0001_0203,
        0x0405_0607,
        &params,
        &ct,
    );
    assert_eq!(back.unwrap(), pt);
}

/// FIPS 81 CBC example ("Now is the time for all "), with salt zero so the
/// IV equals the pre-IV half of the privacy key.
#[test]
fn des_cbc_known_answer() {
    let key = hex("0123456789abcdef 1234567890abcdef");
    let pt = b"Now is the time for all ".to_vec();
    let (ct, params) = usm::encrypt(PrivProtocol::Des, &key, 0, 0, 0, &pt).unwrap();
    assert_eq!(
        ct,
        hex("e5c7cdde872bf27c 43e934008c389c0f 683788499a7c05f6")
    );
    assert_eq!(params, vec![0; 8]);
    let back = usm::decrypt(PrivProtocol::Des, &key, 0, 0, &params, &ct).unwrap();
    assert_eq!(back, pt);
}

#[test]
fn privacy_round_trips_and_rejects_bad_input() {
    let key = (0u8..32).collect::<Vec<_>>();
    for proto in [PrivProtocol::Des, PrivProtocol::Aes128] {
        for len in [0usize, 1, 7, 8, 9, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let (ct, params) = usm::encrypt(proto, &key, 5, 77, 0xdead_beef, &pt).unwrap();
            if proto == PrivProtocol::Des {
                assert_eq!(ct.len(), len.div_ceil(8) * 8);
                assert_eq!(&params[..4], &5u32.to_be_bytes());
                if len == 0 {
                    continue;
                }
            }
            let back = usm::decrypt(proto, &key, 5, 77, &params, &ct).unwrap();
            assert_eq!(&back[..len], &pt[..]);
        }
        assert!(usm::decrypt(proto, &key, 0, 0, &[0; 7], &[0; 8]).is_err());
        assert!(usm::encrypt(proto, &key[..4], 0, 0, 0, b"x").is_err());
    }
    assert!(usm::decrypt(PrivProtocol::Des, &key, 0, 0, &[0; 8], &[0; 9]).is_err());
    assert!(usm::decrypt(PrivProtocol::Des, &key, 0, 0, &[0; 8], &[]).is_err());
}

fn keys(auth: AuthProtocol, privacy: Option<PrivProtocol>, engine: &[u8]) -> LocalKeys {
    let ku = usm::password_to_key(auth, b"authpassword").unwrap();
    let pk = usm::password_to_key(auth, b"privpassword").unwrap();
    LocalKeys {
        auth: Some((auth, usm::localize_key(auth, &ku, engine))),
        privacy: privacy.map(|p| (p, usm::localize_key(auth, &pk, engine))),
    }
}

#[test]
fn seal_open_round_trip_and_tamper_detection() {
    let engine = vec![0x80, 0, 0x1f, 0x88, 4, 9, 9, 9];
    let scoped = ScopedPdu {
        context_engine_id: engine.clone(),
        context_name: vec![],
        pdu: Pdu {
            kind: PduType::Response,
            request_id: 1234,
            error_status: 0,
            error_index: 0,
            varbinds: vec![(
                "1.3.6.1.2.1.1.5.0".parse().unwrap(),
                crate::Value::OctetString(b"core-sw1".to_vec()),
            )],
        },
    };
    for auth in [AuthProtocol::Md5, AuthProtocol::Sha1, AuthProtocol::Sha256] {
        for privacy in [None, Some(PrivProtocol::Des), Some(PrivProtocol::Aes128)] {
            let k = keys(auth, privacy, &engine);
            let params = UsmParams {
                engine_id: engine.clone(),
                boots: 2,
                time: 3600,
                user: b"ono".to_vec(),
                ..UsmParams::default()
            };
            let msg = usm::seal(42, 65507, 0x04, params, &k, 7, &scoped).unwrap();
            let opened = usm::open(&msg, &k).unwrap();
            assert_eq!(opened.msg_id, 42);
            assert_eq!(opened.scoped, scoped);
            assert_eq!(opened.usm.auth_params.len(), auth.mac_len());

            // Flipping any byte must fail authentication or decoding, except
            // clearing authFlag, which `open` reports as a lower security
            // level (the client then only accepts it as a Report).
            for i in 0..msg.len() {
                let mut t = msg.clone();
                t[i] ^= 0x01;
                if let Ok(o) = usm::open(&t, &k) {
                    assert_eq!(o.flags & 0x01, 0, "{auth:?}/{privacy:?} byte {i}");
                }
            }
            // Wrong key.
            let other = keys(auth, privacy, &[1, 2, 3, 4, 5]);
            assert!(matches!(usm::open(&msg, &other), Err(OpenError::BadDigest)));
        }
    }
}

//! OIDC tests: encoders, URL rules, ID token checks (an RS256 vector made
//! with OpenSSL, whose private key was discarded, and ES256 tokens signed
//! here), and the whole flow against a fake identity provider on loopback.

use super::*;
use crate::config::Oidc as Cfg;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::json;
use std::sync::{Arc, Mutex};

const RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS0xIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL3Nzby5leGFtcGxlL2FwcGxpY2F0aW9uL28vb25vLyIsImF1ZCI6Im9uby1jbGllbnQiLCJzdWIiOiJ1LTQyIiwiZXhwIjo0MTAyNDQ0ODAwLCJpYXQiOjE3MDAwMDAwMDAsIm5vbmNlIjoibi0xIiwicHJlZmVycmVkX3VzZXJuYW1lIjoibmljayIsImdyb3VwcyI6WyJvbm8tYWRtaW5zIiwiZmFtaWx5Il19.TZs_VFU-wuFJyx0R0QMt075I6rs4IaSsG0oMXXISyzgorR1LhtJ7fT5ls7X8nS3xmLGTGVv8pLzHZrftTuAVQGTMTpmWQH2TQOXYZ8BZZJBZstAbthvjpfzCJuGk1GGqtQqmGyn01zeY8QrPspjSJJq9tJ9Q3lyJmL_d1w6hI3yuM3lAcLe0TyTCb9HlJzFcatLIT3s4fyTMRG5ne7xJErZqEavTzU_pIp9NAhIheoi6bJ57BsIxmeuERzqfivOOUnfrwRh5oQDjAI6YLftzDR0pTRcydWb5wbsr27gprwU3UaUZWLL2-zdQ-jAZeMNtXEILUqhQ9HuHE1DQKT4Mog";
const RS256_N: &str = "j9tgRqK7sF7lkmOIZwasxrahlMp0ssvzYq3JYit36gDB-sa09mtikKgU1e9LNUIXHbJ2zO8WhvSAIdNm9RMQ53jxSB7qABE1ul-0yCp75zr1AjcGUeumDqOCFkHGO3Hy1O3XqfOLKqnkub1v0ol7gqdMneb7RARoUxz78q01hrQYoQFhM0TqeTj2caSJ8E7AvCy_T-1QRJ4tSppix2HHMRfsPa9VjI3Nqnow9qCwCQvV3MR5zjsDtxQokpyVdwiC2PO8od53hDNq9_PyFd5309FSjlIOipL3gsKLO7slkZamLxLJ1Ax2qGPHLMqafcAIyDVYGZHE4y07iePL71i-Lw";
const ISS: &str = "https://sso.example/application/o/ono/";

fn rsa_jwks() -> Jwks {
    Jwks {
        keys: vec![Jwk {
            kty: "RSA".into(),
            kid: Some("rsa-1".into()),
            use_: Some("sig".into()),
            alg: Some("RS256".into()),
            n: Some(RS256_N.into()),
            e: Some("AQAB".into()),
            ..Default::default()
        }],
    }
}

fn expect(nonce: &str, now_s: i64) -> Expect<'_> {
    Expect {
        issuer: ISS,
        client_id: "ono-client",
        nonce,
        now_s,
        groups_claim: "groups",
    }
}

#[test]
fn encoders() {
    for data in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
        &[0xff, 0xfe, 0x00],
    ] {
        assert_eq!(b64url_decode(&b64url_encode(data)).unwrap(), data);
    }
    assert_eq!(b64url_encode(b"\xfb\xff"), "-_8");
    assert_eq!(b64_encode(b"ab", B64STD, true), "YWI=");
    assert_eq!(b64url_decode("YWI="), Some(b"ab".to_vec()));
    assert!(b64url_decode("a").is_none());
    assert!(b64url_decode("a+b/").is_none());
    assert_eq!(pct("a b/\u{e9}~"), "a%20b%2F%C3%A9~");
    assert_eq!(
        query_param("a=1&state=x%2By+z&e", "state").as_deref(),
        Some("x+y z")
    );
    assert_eq!(query_param("e&a=1", "e").as_deref(), Some(""));
    assert_eq!(query_param("a=%zz%4", "a").as_deref(), Some("%zz%4"));
    assert!(query_param("a=1", "b").is_none());
    // RFC 7636 appendix B.
    assert_eq!(
        pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn url_rules() {
    assert_eq!(
        origin("https://SSO.example/application/o/x/"),
        Some(("https".into(), "sso.example".into(), 443))
    );
    assert_eq!(
        origin("http://[::1]:9000/x"),
        Some(("http".into(), "::1".into(), 9000))
    );
    assert!(origin("https://user@evil.example/").is_none());
    assert!(origin("ftp://x/").is_none());
    assert!(origin("https://:443/").is_none());
    assert!(check_url("https://sso.example/").is_ok());
    assert!(check_url("http://127.0.0.1:9000/").is_ok());
    assert!(check_url("http://localhost/").is_ok());
    assert!(check_url("http://192.168.2.76/").is_err());
    let good = Metadata {
        issuer: ISS.into(),
        authorization_endpoint: "https://sso.example/application/o/authorize/".into(),
        token_endpoint: "https://sso.example/application/o/token/".into(),
        jwks_uri: "https://sso.example/application/o/ono/jwks/".into(),
    };
    assert!(check_metadata(ISS, &good).is_ok());
    let mut m = good.clone();
    m.issuer = "https://sso.example/application/o/other/".into();
    assert!(check_metadata(ISS, &m).unwrap_err().contains("issuer"));
    let mut m = good.clone();
    m.token_endpoint = "https://evil.example/token".into();
    assert!(
        check_metadata(ISS, &m)
            .unwrap_err()
            .contains("token_endpoint")
    );
    let mut m = good.clone();
    m.jwks_uri = "https://sso.example:8443/jwks".into();
    assert!(check_metadata(ISS, &m).is_err());
    let mut m = good;
    m.authorization_endpoint = "http://sso.example/application/o/authorize/".into();
    assert!(check_metadata(ISS, &m).is_err());
}

fn rejected(token: &str, jwks: &Jwks, e: &Expect) -> String {
    match verify_id_token(token, jwks, e) {
        Err(TokenError::Bad(m)) => m,
        other => panic!("expected rejection, got {other:?}"),
    }
}

#[test]
fn rs256_vector() {
    let now = 1_700_000_100;
    let keys = rsa_jwks();
    let id = verify_id_token(RS256_TOKEN, &keys, &expect("n-1", now)).unwrap();
    assert_eq!(id.subject, "u-42");
    assert_eq!(id.names, vec!["nick".to_string()]);
    assert_eq!(
        id.groups,
        vec!["ono-admins".to_string(), "family".to_string()]
    );
    let bad = |e: &Expect| rejected(RS256_TOKEN, &keys, e);
    assert!(bad(&expect("n-2", now)).contains("nonce"));
    assert!(
        bad(&Expect {
            issuer: "https://sso.example/application/o/x/",
            ..expect("n-1", now)
        })
        .contains("issuer")
    );
    assert!(
        bad(&Expect {
            client_id: "other",
            ..expect("n-1", now)
        })
        .contains("client")
    );
    assert!(bad(&expect("n-1", 4_102_444_800 + LEEWAY_S)).contains("expired"));
    assert!(bad(&expect("n-1", 1_700_000_000 - LEEWAY_S - 1)).contains("future"));
    // A changed payload breaks the signature.
    let parts: Vec<&str> = RS256_TOKEN.split('.').collect();
    let payload = String::from_utf8(b64url_decode(parts[1]).unwrap()).unwrap();
    let forged = payload.replace("u-42", "u-43");
    let token = format!(
        "{}.{}.{}",
        parts[0],
        b64url_encode(forged.as_bytes()),
        parts[2]
    );
    assert!(rejected(&token, &keys, &expect("n-1", now)).contains("signature"));
    // Unknown key id, or a key not meant for signatures.
    let mut other = rsa_jwks();
    other.keys[0].kid = Some("rsa-2".into());
    assert_eq!(
        verify_id_token(RS256_TOKEN, &other, &expect("n-1", now)),
        Err(TokenError::NoKey)
    );
    let mut enc = rsa_jwks();
    enc.keys[0].use_ = Some("enc".into());
    assert_eq!(
        verify_id_token(RS256_TOKEN, &enc, &expect("n-1", now)),
        Err(TokenError::NoKey)
    );
}

/// A P-256 signing key for the fake provider.
pub(crate) struct Signer {
    key: EcdsaKeyPair,
    kid: String,
}

impl Signer {
    pub(crate) fn new(kid: &str) -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &kp.serialize_der(),
            &SystemRandom::new(),
        )
        .unwrap();
        Self {
            key,
            kid: kid.into(),
        }
    }

    pub(crate) fn jwk(&self) -> Value {
        let p = self.key.public_key().as_ref();
        json!({ "kty": "EC", "crv": "P-256", "kid": self.kid, "use": "sig", "alg": "ES256",
                "x": b64url_encode(&p[1..33]), "y": b64url_encode(&p[33..65]) })
    }

    fn sign_with(&self, header: &Value, claims: &Value) -> String {
        let msg = format!(
            "{}.{}",
            b64url_encode(header.to_string().as_bytes()),
            b64url_encode(claims.to_string().as_bytes())
        );
        let sig = self.key.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
        format!("{msg}.{}", b64url_encode(sig.as_ref()))
    }

    pub(crate) fn sign(&self, claims: &Value) -> String {
        self.sign_with(
            &json!({ "alg": "ES256", "kid": self.kid, "typ": "JWT" }),
            claims,
        )
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub(crate) fn claims(iss: &str, nonce: &str) -> Value {
    json!({ "iss": iss, "aud": "ono-client", "sub": "user-1", "exp": now() + 300,
            "iat": now(), "nonce": nonce, "preferred_username": "nick",
            "email": "nick@example.com", "groups": ["ono-admins"] })
}

fn jwks_of(keys: &[&Signer]) -> Jwks {
    serde_json::from_value(json!({ "keys": keys.iter().map(|k| k.jwk()).collect::<Vec<_>>() }))
        .unwrap()
}

#[test]
fn es256_tokens_and_algorithm_rules() {
    let k = Signer::new("ec-1");
    let jwks = jwks_of(&[&k]);
    let e = expect("n", now());
    let id = verify_id_token(&k.sign(&claims(ISS, "n")), &jwks, &e).unwrap();
    assert_eq!(
        id.names,
        vec!["nick".to_string(), "nick@example.com".to_string()]
    );
    // Signed by another key with the same id.
    let other = Signer::new("ec-1");
    assert!(rejected(&other.sign(&claims(ISS, "n")), &jwks, &e).contains("signature"));
    // "none", HMAC and other algorithms are refused before any key is used.
    for alg in ["none", "HS256", "PS256", "RS384"] {
        let t = k.sign_with(&json!({ "alg": alg, "kid": "ec-1" }), &claims(ISS, "n"));
        assert!(rejected(&t, &jwks, &e).contains("algorithm"), "{alg}");
    }
    let unsigned = format!(
        "{}.{}.",
        b64url_encode(br#"{"alg":"none"}"#),
        b64url_encode(claims(ISS, "n").to_string().as_bytes())
    );
    assert!(verify_id_token(&unsigned, &jwks, &e).is_err());
    // Critical extensions are refused.
    let t = k.sign_with(
        &json!({ "alg": "ES256", "kid": "ec-1", "crit": ["exp"] }),
        &claims(ISS, "n"),
    );
    assert!(verify_id_token(&t, &jwks, &e).is_err());
    // Audience lists need azp naming this client.
    let mut c = claims(ISS, "n");
    c["aud"] = json!(["ono-client", "other"]);
    assert!(verify_id_token(&k.sign(&c), &jwks, &e).is_err());
    c["azp"] = json!("ono-client");
    assert!(verify_id_token(&k.sign(&c), &jwks, &e).is_ok());
    c["azp"] = json!("other");
    assert!(verify_id_token(&k.sign(&c), &jwks, &e).is_err());
    // Required claims.
    for field in ["exp", "iat", "sub", "nonce", "iss", "aud"] {
        let mut c = claims(ISS, "n");
        c.as_object_mut().unwrap().remove(field);
        assert!(verify_id_token(&k.sign(&c), &jwks, &e).is_err(), "{field}");
    }
    // Not yet valid.
    let mut c = claims(ISS, "n");
    c["nbf"] = json!(now() + 3600);
    assert!(verify_id_token(&k.sign(&c), &jwks, &e).is_err());
    // Without a key id a single fitting key is used; two are ambiguous.
    let t = k.sign_with(&json!({ "alg": "ES256" }), &claims(ISS, "n"));
    assert!(verify_id_token(&t, &jwks, &e).is_ok());
    assert!(verify_id_token(&t, &jwks_of(&[&k, &other]), &e).is_err());
    // Groups as a single string, non-strings ignored, custom claim name.
    let mut c = claims(ISS, "n");
    c["roles"] = json!(["a", 5, "b"]);
    c["groups"] = json!("solo");
    let t = k.sign(&c);
    assert_eq!(
        verify_id_token(&t, &jwks, &e).unwrap().groups,
        vec!["solo".to_string()]
    );
    let e2 = Expect {
        groups_claim: "roles",
        ..expect("n", now())
    };
    assert_eq!(
        verify_id_token(&t, &jwks, &e2).unwrap().groups,
        vec!["a".to_string(), "b".to_string()]
    );
    assert!(verify_id_token("a.b", &jwks, &e).is_err());
    assert!(verify_id_token(&"x".repeat(MAX_TOKEN + 1), &jwks, &e).is_err());
}

#[test]
fn roles_come_from_listed_groups_only() {
    let cfg = Cfg {
        admin_groups: vec!["ono-admins".into()],
        viewer_groups: vec!["ono-viewers".into(), "infrastructure-viewers".into()],
        ..Cfg::default()
    };
    let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        role_for(&g(&["ono-viewers", "ono-admins"]), &cfg),
        Some(Role::Admin)
    );
    assert_eq!(
        role_for(&g(&["infrastructure-viewers"]), &cfg),
        Some(Role::Viewer)
    );
    assert_eq!(role_for(&g(&["ONO-ADMINS", "family"]), &cfg), None);
    assert_eq!(role_for(&[], &cfg), None);
}

// ---------- fake identity provider ----------

#[derive(Default)]
pub(crate) struct Idp {
    /// code -> (expected PKCE challenge, ID token)
    pub(crate) codes: HashMap<String, (String, String)>,
    pub(crate) jwks: Value,
    jwks_calls: usize,
    /// Issuer written into the discovery document, when not the real one.
    discovery_issuer: Option<String>,
    /// For manual runs: approve every authorization request as this user.
    auto: Option<(Signer, Value)>,
}

pub(crate) type Fake = Arc<Mutex<Idp>>;

async fn discovery(
    axum::extract::State((s, base)): axum::extract::State<(Fake, String)>,
) -> axum::Json<Value> {
    let real = format!("{base}/application/o/ono/");
    let iss = s.lock().unwrap().discovery_issuer.clone().unwrap_or(real);
    axum::Json(json!({ "issuer": iss,
        "authorization_endpoint": format!("{base}/application/o/authorize/"),
        "token_endpoint": format!("{base}/application/o/token/"),
        "jwks_uri": format!("{base}/application/o/ono/jwks/") }))
}

async fn jwks_doc(
    axum::extract::State((s, _)): axum::extract::State<(Fake, String)>,
) -> axum::Json<Value> {
    let mut s = s.lock().unwrap();
    s.jwks_calls += 1;
    axum::Json(s.jwks.clone())
}

async fn token_endpoint(
    axum::extract::State((s, _)): axum::extract::State<(Fake, String)>,
    headers: axum::http::HeaderMap,
    axum::Form(f): axum::Form<HashMap<String, String>>,
) -> (axum::http::StatusCode, axum::Json<Value>) {
    let mut s = s.lock().unwrap();
    // The secret "s3cret/value" is form-encoded before Basic encoding.
    let want = format!(
        "Basic {}",
        b64_encode(b"ono-client:s3cret%2Fvalue", B64STD, true)
    );
    let err = |e: &str| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": e })),
        )
    };
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(want.as_str()) {
        return err("invalid_client");
    }
    if f.get("grant_type").map(String::as_str) != Some("authorization_code")
        || !f
            .get("redirect_uri")
            .is_some_and(|r| r.ends_with(CALLBACK_PATH))
    {
        return err("invalid_request");
    }
    let Some((challenge, token)) = f.get("code").and_then(|c| s.codes.remove(c)) else {
        return err("invalid_grant");
    };
    if f.get("code_verifier").map(|v| pkce_challenge(v)) != Some(challenge) {
        return err("invalid_grant");
    }
    (
        axum::http::StatusCode::OK,
        axum::Json(json!({ "id_token": token, "access_token": "x", "token_type": "Bearer" })),
    )
}

/// Manual runs only: issue a code for the signed-in fake user and send the
/// browser straight back.
async fn authorize(
    axum::extract::State((s, base)): axum::extract::State<(Fake, String)>,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let q = q.unwrap_or_default();
    let p = |k| query_param(&q, k).unwrap_or_default();
    let mut s = s.lock().unwrap();
    let Some((key, extra)) = s.auto.as_ref() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let mut c = claims(&format!("{base}/application/o/ono/"), &p("nonce"));
    for (k, v) in extra.as_object().into_iter().flatten() {
        c[k] = v.clone();
    }
    let token = key.sign(&c);
    let code = crate::auth::random_token("code-").unwrap();
    s.codes.insert(code.clone(), (p("code_challenge"), token));
    let to = format!(
        "{}?code={code}&state={}",
        p("redirect_uri"),
        pct(&p("state"))
    );
    axum::response::Redirect::to(&to).into_response()
}

/// Serve a fake provider on loopback; returns its issuer.
pub(crate) fn start_idp() -> (String, Fake) {
    start_idp_on(0)
}

fn start_idp_on(port: u16) -> (String, Fake) {
    use axum::routing::{get, post};
    let state: Fake = Arc::default();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/application/o/ono/.well-known/openid-configuration",
            get(discovery),
        )
        .route("/application/o/ono/jwks/", get(jwks_doc))
        .route("/application/o/token/", post(token_endpoint))
        .route("/application/o/authorize/", get(authorize))
        .with_state((state.clone(), base.clone()));
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(l, app).await.unwrap();
        });
    });
    (format!("{base}/application/o/ono/"), state)
}

fn cfg(issuer: &str) -> Cfg {
    Cfg {
        enabled: true,
        issuer: issuer.into(),
        client_id: "ono-client".into(),
        client_secret: "s3cret/value".into(),
        redirect_url: format!("http://127.0.0.1:8787{CALLBACK_PATH}"),
        admin_groups: vec!["ono-admins".into()],
        ..Cfg::default()
    }
}

/// Start a sign-in and return (state, nonce, challenge, binding).
fn begin(flows: &Flows, cfg: &Cfg) -> (String, String, String, String) {
    let b = flows.begin(cfg).unwrap();
    assert!(
        b.url
            .contains("/application/o/authorize/?response_type=code&"),
        "{}",
        b.url
    );
    let q = b.url.split_once('?').unwrap().1;
    assert_eq!(query_param(q, "client_id").as_deref(), Some("ono-client"));
    assert_eq!(query_param(q, "redirect_uri").unwrap(), cfg.redirect_url);
    assert_eq!(
        query_param(q, "scope").as_deref(),
        Some("openid profile email")
    );
    assert_eq!(
        query_param(q, "code_challenge_method").as_deref(),
        Some("S256")
    );
    (
        query_param(q, "state").unwrap(),
        query_param(q, "nonce").unwrap(),
        query_param(q, "code_challenge").unwrap(),
        b.binding,
    )
}

#[test]
fn whole_flow_against_fake_provider() {
    let (issuer, idp) = start_idp();
    let key = Signer::new("ec-1");
    idp.lock().unwrap().jwks = json!({ "keys": [key.jwk()] });
    let c = cfg(&issuer);
    let flows = Flows::default();
    let code = |name: &str, challenge: String, token: String| {
        idp.lock()
            .unwrap()
            .codes
            .insert(name.into(), (challenge, token));
    };

    // Success.
    let (state, nonce, challenge, binding) = begin(&flows, &c);
    code("code-1", challenge, key.sign(&claims(&issuer, &nonce)));
    let id = flows.finish(&c, &state, "code-1", Some(&binding)).unwrap();
    assert_eq!(id.subject, "user-1");
    assert_eq!(role_for(&id.groups, &c), Some(Role::Admin));
    // The state cannot be used twice.
    let f = flows
        .finish(&c, &state, "code-1", Some(&binding))
        .unwrap_err();
    assert_eq!(f.code, "expired");

    // A callback in another browser (wrong or no binding cookie) is
    // refused, and that state is spent.
    let (state, _, _, _) = begin(&flows, &c);
    assert_eq!(
        flows
            .finish(&c, &state, "x", Some("other"))
            .unwrap_err()
            .code,
        "browser"
    );
    assert_eq!(
        flows.finish(&c, &state, "x", None).unwrap_err().code,
        "expired"
    );
    let (state, _, _, _) = begin(&flows, &c);
    assert_eq!(
        flows.finish(&c, &state, "x", None).unwrap_err().code,
        "browser"
    );

    // A token carrying another sign-in's nonce.
    let (state, _, challenge, binding) = begin(&flows, &c);
    code("code-2", challenge, key.sign(&claims(&issuer, "replayed")));
    let f = flows
        .finish(&c, &state, "code-2", Some(&binding))
        .unwrap_err();
    assert_eq!(f.code, "token");
    assert!(f.detail.contains("nonce"), "{}", f.detail);

    // A code bound to another PKCE challenge is refused by the provider.
    let (state, _, _, binding) = begin(&flows, &c);
    code("code-3", "not-the-challenge".into(), "t".into());
    let f = flows
        .finish(&c, &state, "code-3", Some(&binding))
        .unwrap_err();
    assert_eq!(f.code, "provider");
    assert!(f.detail.contains("invalid_grant"), "{}", f.detail);

    // A wrong client secret.
    let (state, nonce, challenge, binding) = begin(&flows, &c);
    code("code-4", challenge, key.sign(&claims(&issuer, &nonce)));
    let wrong = Cfg {
        client_secret: "nope".into(),
        ..c.clone()
    };
    let f = flows
        .finish(&wrong, &state, "code-4", Some(&binding))
        .unwrap_err();
    assert!(f.detail.contains("invalid_client"), "{}", f.detail);

    // Settings changed between start and callback.
    let (state, _, _, binding) = begin(&flows, &c);
    let moved = Cfg {
        client_id: "other".into(),
        ..c.clone()
    };
    assert_eq!(
        flows
            .finish(&moved, &state, "x", Some(&binding))
            .unwrap_err()
            .code,
        "expired"
    );

    // Key rotation: a token signed by a new key triggers one JWKS refetch.
    let rotated = Signer::new("ec-2");
    let before = {
        let mut s = idp.lock().unwrap();
        s.jwks = json!({ "keys": [rotated.jwk()] });
        s.jwks_calls
    };
    let (state, nonce, challenge, binding) = begin(&flows, &c);
    code("code-5", challenge, rotated.sign(&claims(&issuer, &nonce)));
    flows.finish(&c, &state, "code-5", Some(&binding)).unwrap();
    assert_eq!(idp.lock().unwrap().jwks_calls, before + 1);
}

#[test]
fn discovery_must_name_the_configured_issuer() {
    let (issuer, idp) = start_idp();
    idp.lock().unwrap().discovery_issuer = Some("http://127.0.0.1:1/other/".into());
    let f = Flows::default().begin(&cfg(&issuer)).err().unwrap();
    assert_eq!(f.code, "provider");
    assert!(f.detail.contains("issuer"), "{}", f.detail);
    // Nothing listening.
    let f = Flows::default()
        .begin(&cfg("http://127.0.0.1:9/application/o/ono/"))
        .err()
        .unwrap();
    assert_eq!(f.code, "provider");
}

#[test]
fn client_secret_file_is_read_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("secret");
    std::fs::write(&p, "  from-file\n").unwrap();
    let mut c = Cfg {
        client_secret: "inline".into(),
        client_secret_file: p.display().to_string(),
        ..Cfg::default()
    };
    assert_eq!(c.client_secret().unwrap(), "from-file");
    std::fs::write(&p, "x".repeat(5000)).unwrap();
    assert!(c.client_secret().is_err());
    std::fs::write(&p, "\n").unwrap();
    assert!(c.client_secret().is_err());
    c.client_secret_file.clear();
    assert_eq!(c.client_secret().unwrap(), "inline");
    c.client_secret.clear();
    assert!(c.client_secret().is_err());
}

#[test]
fn config_validation() {
    let cfg = crate::config::Config {
        oidc: Cfg {
            enabled: true,
            issuer: "https://sso.example/application/o/ono/".into(),
            client_id: "ono".into(),
            client_secret_file: "/etc/ono/oidc.secret".into(),
            redirect_url: "https://ono.example/api/v1/auth/oidc/callback".into(),
            viewer_groups: vec!["ono-viewers".into()],
            ..Cfg::default()
        },
        ..Default::default()
    };
    assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());
    let check = |f: &dyn Fn(&mut Cfg), want: &str| {
        let mut c = cfg.clone();
        f(&mut c.oidc);
        let e = c.validate().unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    };
    check(&|o| o.issuer = "http://sso.example/".into(), "oidc.issuer");
    check(
        &|o| o.issuer = "https://sso.example/?x".into(),
        "oidc.issuer",
    );
    check(
        &|o| o.redirect_url = "https://ono.example/callback".into(),
        "oidc.redirect_url",
    );
    check(&|o| o.client_id.clear(), "oidc.client_id");
    check(&|o| o.client_secret_file.clear(), "oidc.client_secret_file");
    check(&|o| o.viewer_groups.clear(), "admin_groups");
    check(&|o| o.scopes = vec!["profile".into()], "oidc.scopes");
    check(&|o| o.scopes.push("a b".into()), "oidc.scopes");
    check(&|o| o.session_hours = 0, "oidc.session_hours");
    // The inline secret is redacted for the API and kept on save.
    let mut c = cfg.clone();
    c.oidc.client_secret = "inline-secret".into();
    let shown = c.redacted();
    assert_ne!(shown.oidc.client_secret, "inline-secret");
    assert_eq!(shown.merge_secrets(&c).oidc.client_secret, "inline-secret");
}

/// A fake provider for trying sign-on in a browser, never part of a normal
/// test run:
/// `ONO_FAKE_IDP_PORT=9400 ONO_FAKE_IDP_CLAIMS='{"groups":["ono-admins"]}'
///  cargo test -p ono fake_provider_for_manual_testing -- --ignored --nocapture`
/// Client "ono-client", secret "s3cret/value".
#[test]
#[ignore = "manual: serves a fake identity provider until stopped"]
fn fake_provider_for_manual_testing() {
    let port = std::env::var("ONO_FAKE_IDP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(9400);
    let extra: Value = std::env::var("ONO_FAKE_IDP_CLAIMS")
        .ok()
        .and_then(|c| serde_json::from_str(&c).ok())
        .unwrap_or_else(|| json!({}));
    let (issuer, idp) = start_idp_on(port);
    let key = Signer::new("manual");
    {
        let mut s = idp.lock().unwrap();
        s.jwks = json!({ "keys": [key.jwk()] });
        s.auto = Some((key, extra));
    }
    println!("fake identity provider: issuer {issuer}");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

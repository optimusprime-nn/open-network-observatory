use super::*;

fn groups(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn groups_match_by_name_domain_or_sid() {
    let g = groups(&[
        "CORP\\ONO Admins",
        "S-1-5-21-1-2-3-1110",
        "Everyone",
        "S-1-1-0",
    ]);
    assert!(group_matches(&g, "ono admins"));
    assert!(group_matches(&g, "corp\\ONO Admins"));
    assert!(!group_matches(&g, "OTHER\\ONO Admins"));
    assert!(group_matches(&g, "s-1-5-21-1-2-3-1110"));
    assert!(!group_matches(&g, "S-1-5-21-1-2-3-111"));
    assert!(group_matches(&g, "Everyone"));
    // A bare name never matches a SID's text, nor an empty entry anything.
    assert!(!group_matches(&g, "1110"));
    assert!(!group_matches(&g, " "));
    assert!(in_any(&g, &groups(&["Nope", "S-1-1-0"])));
    assert!(!in_any(&g, &[]));
}

#[test]
fn account_names_from_windows_names() {
    let id = Identity {
        name: "CORP\\Alice".into(),
        ..Default::default()
    };
    assert_eq!(id.account_names(), ["alice", "alice@corp"]);
    let id = Identity {
        name: "bob".into(),
        ..Default::default()
    };
    assert_eq!(id.account_names(), ["bob"]);
}

#[test]
fn bad_tokens_are_refused() {
    let h = Handshakes::default();
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    assert!(h.step(peer, &[]).is_err());
    assert!(h.step(peer, &vec![0u8; MAX_TOKEN + 1]).is_err());
    // Not a Negotiate token at all.
    assert!(h.step(peer, b"definitely not SPNEGO").is_err());
}

/// The current Windows user signs in to the server side in this process:
/// Kerberos in a domain, NTLM on a stand-alone PC.
#[cfg(windows)]
#[test]
fn the_current_windows_user_signs_in() {
    let h = Handshakes::default();
    let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
    let mut client = Context::client().unwrap();
    let (_, mut token) = client.initialize("HTTP/localhost", None).unwrap();
    let identity = loop {
        match h.step(peer, &token).unwrap() {
            Step::Continue(reply) => {
                token = client.initialize("HTTP/localhost", Some(&reply)).unwrap().1;
            }
            Step::Done(identity, _) => break identity,
        }
    };
    let user = std::env::var("USERNAME").unwrap();
    assert!(
        identity
            .name
            .rsplit('\\')
            .next()
            .unwrap()
            .eq_ignore_ascii_case(&user),
        "{identity:?}"
    );
    assert!(identity.sid.starts_with("S-1-5-"), "{identity:?}");
    assert!(
        ["Kerberos", "NTLM"].contains(&identity.package.as_str()),
        "{identity:?}"
    );
    // Everyone, by SID (the name is translated on other languages).
    assert!(group_matches(&identity.groups, "S-1-1-0"), "{identity:?}");
    // The finished handshake is not kept.
    assert!(h.pending.lock().unwrap().is_empty());
}

/// Sign in through the router's /auth/negotiate as the current Windows
/// user, on one kept-alive connection: (final status, Location, cookie).
#[cfg(windows)]
fn http_sign_in(base: &str) -> (u16, String, Option<String>) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let url = format!("{base}/api/v1/auth/negotiate");
    // First the browser is asked to negotiate.
    let mut res = agent.get(&url).call().unwrap();
    let _ = res.body_mut().read_to_string();
    if res.status().as_u16() != 401 {
        let to = res
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        return (res.status().as_u16(), to, None);
    }
    assert_eq!(
        res.headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap(),
        "Negotiate"
    );
    let mut client = Context::client().unwrap();
    let mut reply: Option<Vec<u8>> = None;
    for _ in 0..4 {
        let (_, token) = client
            .initialize("HTTP/localhost", reply.as_deref())
            .unwrap();
        let mut res = agent
            .get(&url)
            .header(
                "Authorization",
                format!("Negotiate {}", crate::oidc::b64_std(&token)),
            )
            .call()
            .unwrap();
        // Read the page, so the connection is kept for the next leg (as a
        // browser does): NTLM is bound to the connection.
        let _ = res.body_mut().read_to_string();
        let status = res.status().as_u16();
        let header = |n: &str| {
            res.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        if status == 401 {
            let next = header("www-authenticate").unwrap();
            reply = Some(
                crate::oidc::b64_std_decode(next.strip_prefix("Negotiate ").unwrap()).unwrap(),
            );
            continue;
        }
        let cookie = header("set-cookie").map(|c| c.split(';').next().unwrap().to_string());
        return (status, header("location").unwrap_or_default(), cookie);
    }
    panic!("the handshake did not finish");
}

#[cfg(windows)]
#[test]
fn windows_sign_in_over_http() {
    let server = crate::test_api::serve();
    let base = server.base.clone();
    let set = |f: &dyn Fn(&mut crate::config::Kerberos)| {
        let mut c = server.app.config.write().unwrap();
        f(&mut c.kerberos);
    };
    // Off: back to the sign-in page.
    let (code, to, _) = http_sign_in(&base);
    assert_eq!((code, to.as_str()), (303, "/?sso=off#/overview"));

    // Everyone (by SID) may view; NTLM allowed for a stand-alone PC.
    set(&|k| {
        k.enabled = true;
        k.viewer_groups = vec!["S-1-1-0".into()];
        k.allow_ntlm = true;
    });
    let (code, to, cookie) = http_sign_in(&base);
    assert_eq!((code, to.as_str()), (303, "/#/overview"));
    let cookie = cookie.expect("session cookie");
    let me: serde_json::Value = ureq::get(format!("{base}/api/v1/auth/me"))
        .header("Cookie", &cookie)
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    // The account name ONO gives it: lower case, without characters such as
    // the "$" of a machine account (a service running as LocalSystem).
    let user = ono_store::clean_name(&std::env::var("USERNAME").unwrap().to_ascii_lowercase());
    assert_eq!(me["role"], "viewer", "{me}");
    assert_eq!(me["user"], user.as_str(), "{me}");
    // The status endpoint offers the button.
    let st: serde_json::Value = ureq::get(format!("{base}/api/v1/auth/status"))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(st["windows"]["label"], "Sign in with Windows");
    // The same Windows account signs in to the same ONO account again,
    // now as an administrator.
    set(&|k| k.admin_groups = vec!["S-1-1-0".into()]);
    let (code, _, cookie) = http_sign_in(&base);
    assert_eq!(code, 303);
    let me: serde_json::Value = ureq::get(format!("{base}/api/v1/auth/me"))
        .header("Cookie", cookie.unwrap())
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(
        (me["role"].as_str(), me["user"].as_str()),
        (Some("admin"), Some(user.as_str()))
    );
    let audit = server.app.store.audit_log(20).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "login" && a.detail.starts_with("Windows sign-in")),
        "{audit:?}"
    );

    // In no listed group: refused.
    set(&|k| {
        k.admin_groups.clear();
        k.viewer_groups = vec![r"CORP\Nobody".into()];
    });
    let (_, to, cookie) = http_sign_in(&base);
    assert_eq!((to.as_str(), cookie), ("/?sso=nogroup#/overview", None));
    // NTLM is refused unless allowed (a stand-alone PC has no Kerberos).
    set(&|k| {
        k.viewer_groups = vec!["S-1-1-0".into()];
        k.allow_ntlm = false;
    });
    let (_, to, _) = http_sign_in(&base);
    let ntlm = server
        .app
        .store
        .audit_log(5)
        .unwrap()
        .iter()
        .any(|a| a.detail.contains("allow_ntlm is off"));
    if ntlm {
        assert_eq!(to, "/?sso=ntlm#/overview");
    } else {
        assert_eq!(to, "/#/overview");
    }
    // A garbage token is refused.
    let res = ureq::get(format!("{base}/api/v1/auth/negotiate"))
        .header("Authorization", "Negotiate AAAA")
        .config()
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .call()
        .unwrap();
    assert_eq!(
        res.headers().get("location").unwrap().to_str().unwrap(),
        "/?sso=windows#/overview"
    );
}

use super::*;

fn path_of(text: &str) -> String {
    let document = toml::de::Deserializer::parse(text).unwrap();
    match serde_path_to_error::deserialize::<_, RawRuntime>(document) {
        Ok(_) => "ok".to_owned(),
        Err(error) => field_path(error.path()),
    }
}

const BASE: &str = r#"schema_version = "scourge.operator-runtime.v1"
origin = "http://127.0.0.1:3000"
environment = "simulated"
home = "/srv/op/home"
pass = "/srv/op/pass.toml"

[executables]
teapot = "/srv/op/teapot"
investigation = "/srv/op/investigation"
"#;

#[test]
fn field_paths_name_known_fields_and_mask_unknown_keys() {
    assert_eq!(path_of(BASE), "ok");
    assert_eq!(
        path_of(&BASE.replace("environment = \"simulated\"", "environment = \"prod\"")),
        "environment"
    );
    assert_eq!(
        path_of(&format!("secret_token = \"x\"\n{BASE}")),
        "*",
        "an unknown key is never echoed"
    );
    assert_eq!(
        path_of(&format!("{BASE}playpen = \"/usr/bin/true\"\n")),
        "executables.*"
    );
    assert_eq!(
        path_of(&format!(
            "{BASE}\n[credentials.alice_verify]\ncookie = \"scourge_session\"\n"
        )),
        // A missing field names the table that lacks it.
        "credentials.alice_verify"
    );
    assert_eq!(
        path_of(&format!(
            "{BASE}\n[credentials.\"bad label!\"]\ncookie = 1\nsource = \"/x\"\n"
        )),
        "credentials.*.cookie"
    );
}

#[test]
fn origin_host_strips_scheme_and_port() {
    for (origin, host) in [
        ("http://127.0.0.1:3000", "127.0.0.1"),
        ("https://app.example.test", "app.example.test"),
        ("http://[::1]:8080", "::1"),
    ] {
        assert_eq!(
            origin_host(&TargetOrigin::parse(origin).unwrap()).as_deref(),
            Some(host)
        );
    }
}

#[test]
fn inspected_root_resolves_the_existing_prefix_and_keeps_a_new_tail() {
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    std::os::unix::fs::symlink(&base, base.join("link")).unwrap();
    assert_eq!(
        inspected_root(&base.join("link/new/tree")).unwrap(),
        base.join("new/tree")
    );
    assert!(inspected_root(&base.join("missing/../x")).is_err());
}

#[test]
fn a_secret_is_redacted_in_debug_output() {
    let secret = Secret("value-that-must-not-print".to_owned());
    assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
    assert_eq!(secret.expose(), "value-that-must-not-print");
}

#[test]
fn a_cookie_value_is_one_token_of_printable_bytes() {
    assert!(b"abc-123_XYZ.=+/".iter().copied().all(cookie_value));
    for byte in [b' ', b';', b',', b'"', b'\\', b'\n', 0x7f] {
        assert!(!cookie_value(byte), "{byte}");
    }
}

#[test]
fn a_cookie_name_is_an_rfc_6265_token() {
    let longest = "a".repeat(128);
    for name in [
        "sid",
        "app.access_token",
        "__Host-id",
        "-lead",
        ".AspNetCore.Identity.Application",
        "a!#$%&'*+-.^_`|~9",
        longest.as_str(),
    ] {
        assert!(valid_cookie_name(name), "{name}");
    }
    let too_long = "a".repeat(129);
    for name in [
        "",
        "two words",
        "a=b",
        "a;b",
        "a,b",
        "\"a\"",
        "a\\b",
        "a/b",
        "a:b",
        "(a)",
        "a@b",
        "a?b",
        "[a]",
        "{a}",
        "a\tb",
        "a\nb",
        "caf\u{e9}",
        too_long.as_str(),
    ] {
        assert!(!valid_cookie_name(name), "{name:?}");
    }
}

#[test]
fn a_header_credential_carries_its_scheme_and_stays_redacted() {
    let credential = |kind| SessionCredential {
        session: "alice_verify".parse().unwrap(),
        kind,
        secret: Secret("s3cr3t-token".to_owned()),
        source: "/never-read".into(),
    };
    let bearer = credential(CredentialKind::Header {
        name: "Authorization".to_owned(),
        scheme: Some("Bearer".to_owned()),
    });
    assert_eq!(bearer.value(), "Bearer s3cr3t-token");
    assert_eq!(
        credential(CredentialKind::Header {
            name: "X-Api-Key".to_owned(),
            scheme: None
        })
        .value(),
        "s3cr3t-token"
    );
    assert_eq!(
        credential(CredentialKind::Cookie("scourge_session".to_owned())).value(),
        "s3cr3t-token"
    );
    assert!(!format!("{bearer:?}").contains("s3cr3t"));
    for name in [
        "Host",
        "HOST",
        "Content-Length",
        "cookie",
        "Set-Cookie",
        "Connection",
        "Upgrade",
    ] {
        assert!(
            UNSAFE_HEADERS.contains(&name.to_ascii_lowercase().as_str()),
            "{name}"
        );
    }
    assert!(valid_header_name("X-Api-Key"));
    assert!(!valid_header_name("X Api"));
    assert!(!valid_header_name("-lead"));
    assert!(header_value(b'~') && !header_value(b' '));
    assert_eq!(
        path_of(&format!(
            "{BASE}\n[credentials.alice_verify]\nheader = 1\nsource = \"/x\"\n"
        )),
        "credentials.alice_verify.header"
    );
}

#[test]
fn an_oob_table_names_its_fields_and_refuses_unknown_ones() {
    let table = "\n[oob]\nserver = \"https://127.0.0.1:9443\"\npin = \"sha256:00\"\nclient = \"/srv/op/oob.client\"\n";
    assert_eq!(path_of(&format!("{BASE}{table}")), "ok");
    assert_eq!(
        path_of(&format!("{BASE}{}", table.replace("server", "api"))),
        "oob.*"
    );
    assert_eq!(
        path_of(&format!(
            "{BASE}{}",
            table.replace("pin = \"sha256:00\"\n", "")
        )),
        "oob"
    );
}

#[test]
fn oob_excluded_sources_are_ip_addresses() {
    let table = "\n[oob]\nserver = \"https://127.0.0.1:9443\"\npin = \"sha256:00\"\nclient = \"/srv/op/oob.client\"\n";
    assert_eq!(
        path_of(&format!(
            "{BASE}{table}excluded_sources = [\"203.0.113.7\", \"2001:db8::7\"]\n"
        )),
        "ok"
    );
    assert_eq!(
        path_of(&format!(
            "{BASE}{table}excluded_sources = \"203.0.113.7\"\n"
        )),
        "oob.excluded_sources"
    );

    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let root = base.join("tree");
    fs::create_dir(&root).unwrap();
    let client = base.join("oob.client");
    fs::write(&client, "secret-value-0123\n").unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o600)).unwrap();
    let raw = |sources: &[&str]| RawOob {
        server: "https://127.0.0.1:9443".to_owned(),
        pin: format!("sha256:{}", "ab".repeat(32)),
        client: client.clone(),
        excluded_sources: sources.iter().map(|source| (*source).to_owned()).collect(),
    };
    let bound = check_oob(&raw(&["203.0.113.7", "2001:db8::7", "203.0.113.7"]), &root).unwrap();
    assert_eq!(
        bound.excluded_sources,
        vec![
            "203.0.113.7".parse::<std::net::IpAddr>().unwrap(),
            "2001:db8::7".parse().unwrap(),
        ],
        "each entry is parsed once"
    );
    for source in ["203.0.113.7:80", "example.com", "", "10.0.0.0/8"] {
        let refused = check_oob(&raw(&[source]), &root).unwrap_err();
        assert_eq!(
            (refused.code, refused.refusal.field.as_str()),
            (ErrorCode::SchemaInvalid, "oob.excluded_sources"),
            "{source}"
        );
    }
}

#[test]
fn an_oob_authority_without_excluded_sources_keeps_its_stored_bytes() {
    let authority = crate::workspace::OobAuthority {
        server: "https://127.0.0.1:9443".to_owned(),
        pin: format!("sha256:{}", "ab".repeat(32)),
        excluded_sources: Vec::new(),
    };
    let stored = serde_json::to_string(&authority).unwrap();
    assert!(!stored.contains("excluded_sources"), "{stored}");
    let earlier: crate::workspace::OobAuthority = serde_json::from_str(&stored).unwrap();
    assert_eq!(earlier, authority);
    let listed = crate::workspace::OobAuthority {
        excluded_sources: vec!["203.0.113.7".parse().unwrap()],
        ..authority
    };
    let stored = serde_json::to_string(&listed).unwrap();
    assert!(
        stored.contains("\"excluded_sources\":[\"203.0.113.7\"]"),
        "{stored}"
    );
    assert_eq!(
        serde_json::from_str::<crate::workspace::OobAuthority>(&stored).unwrap(),
        listed
    );
}

#[test]
fn an_oob_binding_is_an_https_api_a_sha256_pin_and_an_owner_only_secret() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let root = base.join("tree");
    fs::create_dir(&root).unwrap();
    let client = base.join("oob.client");
    fs::write(&client, "secret-value-0123\n").unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o600)).unwrap();
    let pin = format!("sha256:{}", "ab".repeat(32));
    let raw = |server: &str, pin: &str, client: &Path| RawOob {
        server: server.to_owned(),
        pin: pin.to_owned(),
        client: client.to_owned(),
        excluded_sources: Vec::new(),
    };

    let bound = check_oob(&raw("https://127.0.0.1:9443", &pin, &client), &root).unwrap();
    assert_eq!(bound.server, "https://127.0.0.1:9443");
    assert_eq!(bound.pin, pin);
    assert_eq!(bound.secret.expose(), "secret-value-0123");
    assert_eq!(bound.source, client);
    assert!(!format!("{bound:?}").contains("secret-value"));
    assert!(bound.excluded_sources.is_empty());

    for server in [
        "http://127.0.0.1:9443",
        "https://127.0.0.1",
        "https://127.0.0.1:0",
        "https://:9443",
        "https://127.0.0.1:9443/",
        "https://user@127.0.0.1:9443",
        "https://127.0.0.1:9443?x",
    ] {
        let refused = check_oob(&raw(server, &pin, &client), &root).unwrap_err();
        assert_eq!(refused.refusal.field, "oob.server", "{server}");
    }
    for pin in [
        "sha256:00".to_owned(),
        format!("sha256:{}", "AB".repeat(32)),
        "ab".repeat(32),
    ] {
        let refused = check_oob(&raw("https://127.0.0.1:9443", &pin, &client), &root).unwrap_err();
        assert_eq!(refused.refusal.field, "oob.pin", "{pin}");
    }
    fs::set_permissions(&client, fs::Permissions::from_mode(0o640)).unwrap();
    let refused = check_oob(&raw("https://127.0.0.1:9443", &pin, &client), &root).unwrap_err();
    assert_eq!(
        (refused.code, refused.refusal.field.as_str()),
        (ErrorCode::AuthorityRequired, "oob.client")
    );
    let inside = root.join("oob.client");
    fs::write(&inside, "x").unwrap();
    let refused = check_oob(&raw("https://127.0.0.1:9443", &pin, &inside), &root).unwrap_err();
    assert_eq!(refused.code, ErrorCode::AuthorityRequired);
}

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

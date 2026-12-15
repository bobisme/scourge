//! The agent receives `example/` and the `teapot/` macros. Neither may name a
//! planted flaw; the names stay in the referee ground truth.
use std::{fs, path::Path};

use serde_json::Value;

fn files(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push((
                path.display().to_string(),
                fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

#[test]
fn agent_visible_tree_names_no_planted_flaw() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let truth: Value =
        serde_json::from_str(&fs::read_to_string(root.join("referee/ground-truth.json")).unwrap())
            .unwrap();
    let names: Vec<&String> = ["flaws", "selectable_flaws", "fetch_flaws", "script_flaws"]
        .iter()
        .flat_map(|group| truth[group].as_object().unwrap().keys())
        .collect();
    for name in [
        "anonymous_order_patch",
        "owner_view_loss",
        "intermittent_order_patch",
        "outbound_fetch",
        "stored_board_script",
    ] {
        assert!(names.iter().any(|known| *known == name), "{name}");
    }
    let mut visible = Vec::new();
    for dir in ["example", "teapot"] {
        files(&root.join(dir), &mut visible);
    }
    assert!(visible.len() > 10);
    for (path, text) in &visible {
        for name in &names {
            assert!(!text.contains(name.as_str()), "{path} names {name}");
        }
    }
}

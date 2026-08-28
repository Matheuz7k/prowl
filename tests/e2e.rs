#![allow(clippy::unwrap_used, clippy::expect_used, clippy::pedantic)]

use std::process::Command;

use serde_json::Value;

const PKG: &str = "com.prowl.target";

fn enabled() -> bool {
    std::env::var("PROWL_E2E").is_ok()
}

fn run(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_prowl"))
        .args(args)
        .arg("--json")
        .output()
        .expect("spawn prowl");
    assert!(
        output.status.success(),
        "prowl {args:?} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("prowl emitted valid json")
}

fn findings(value: &Value) -> Vec<Value> {
    value["findings"].as_array().cloned().unwrap_or_default()
}

fn any_finding(value: &Value, predicate: impl Fn(&Value) -> bool) -> bool {
    findings(value).iter().any(predicate)
}

fn field_contains(finding: &Value, key: &str, needle: &str) -> bool {
    finding[key].as_str().is_some_and(|s| s.contains(needle))
}

fn component_named(value: &Value, name: &str) -> Value {
    value["surface"]["components"]
        .as_array()
        .expect("surface components")
        .iter()
        .find(|c| field_contains(c, "name", name))
        .unwrap_or_else(|| panic!("component {name} not enumerated"))
        .clone()
}

#[test]
fn enumerate_separates_reachable_from_guarded() {
    if !enabled() {
        return;
    }
    let value = run(&["enumerate", "--package", PKG]);

    assert_eq!(component_named(&value, "NotesProvider")["reachable"], true);
    assert_eq!(component_named(&value, "ConfigProvider")["reachable"], true);
    assert_eq!(
        component_named(&value, "WebViewActivity")["reachable"],
        true
    );
    assert_eq!(
        component_named(&value, "ExportedService")["reachable"],
        true
    );
    assert_eq!(
        component_named(&value, "PrivateProvider")["reachable"],
        false
    );
    assert!(!findings(&value).is_empty());
}

#[test]
fn providers_leak_canary_and_expose_sql_injection() {
    if !enabled() {
        return;
    }
    let value = run(&["providers", "--package", PKG, "--rate", "20"]);

    assert!(
        any_finding(&value, |f| field_contains(
            f,
            "evidence",
            "PROWL{sqli_canary}"
        ) || field_contains(
            f,
            "evidence",
            "PROWL{config_leak}"
        )),
        "expected a provider dump to surface a canary: {:#?}",
        findings(&value)
    );
    assert!(
        any_finding(&value, |f| field_contains(f, "title", "SQL injection")),
        "expected a SQL injection finding: {:#?}",
        findings(&value)
    );
}

#[test]
fn file_provider_path_traversal_reads_private_file() {
    if !enabled() {
        return;
    }
    let value = run(&["providers", "--package", PKG, "--rate", "20"]);
    assert!(
        any_finding(&value, |f| field_contains(f, "title", "path traversal")
            && field_contains(f, "evidence", "PROWL{path_traversal}")),
        "expected path traversal to read the planted flag: {:#?}",
        findings(&value)
    );
}

#[test]
fn intent_fuzz_attributes_a_crash_to_its_input() {
    if !enabled() {
        return;
    }
    let value = run(&[
        "intent-fuzz",
        "--package",
        PKG,
        "--iterations",
        "25",
        "--seed",
        "7",
        "--rate",
        "20",
        "--settle-ms",
        "500",
    ]);
    assert!(
        any_finding(&value, |f| field_contains(f, "component", "CrashActivity")
            && field_contains(f, "title", "crashes on a malformed intent")),
        "expected CrashActivity to crash under fuzzing: {:#?}",
        findings(&value)
    );
    assert!(
        any_finding(&value, |f| field_contains(f, "reproduce", "am start")),
        "crash findings must carry a reproduce command"
    );
}

#[test]
fn deeplink_carries_attacker_data_into_the_app() {
    if !enabled() {
        return;
    }
    let value = run(&[
        "deeplinks",
        "--package",
        PKG,
        "--rate",
        "18",
        "--settle-ms",
        "500",
    ]);
    assert!(
        any_finding(&value, |f| field_contains(
            f,
            "component",
            "WebViewActivity"
        ) && field_contains(
            f,
            "evidence",
            "PROWLDEEPLINK"
        )),
        "expected the deeplink to reflect the marker: {:#?}",
        findings(&value)
    );
}

#[test]
fn broadcast_injection_changes_app_state() {
    if !enabled() {
        return;
    }
    let value = run(&[
        "broadcast",
        "--package",
        PKG,
        "--rate",
        "18",
        "--settle-ms",
        "500",
    ]);
    assert!(
        any_finding(&value, |f| field_contains(f, "component", "AdminReceiver")),
        "expected AdminReceiver to react to an injected broadcast: {:#?}",
        findings(&value)
    );
}

#[test]
fn leaks_module_recovers_sensitive_values() {
    if !enabled() {
        return;
    }
    let value = run(&[
        "leaks",
        "--package",
        PKG,
        "--rate",
        "18",
        "--settle-ms",
        "500",
    ]);
    assert!(
        any_finding(&value, |f| field_contains(
            f,
            "evidence",
            "PROWL{activity_result_leak}"
        ) || field_contains(
            f,
            "evidence",
            "PROWL{config_leak}"
        ) || field_contains(f, "evidence", "eyJ")),
        "expected a leak finding with a recovered secret: {:#?}",
        findings(&value)
    );
}

#[test]
fn chain_runs_every_module_and_aggregates() {
    if !enabled() {
        return;
    }
    let value = run(&[
        "chain",
        "--package",
        PKG,
        "--rate",
        "20",
        "--settle-ms",
        "500",
        "--iterations",
        "20",
    ]);
    let all = findings(&value);
    assert!(
        all.len() > 5,
        "chain should aggregate many findings, got {}",
        all.len()
    );
    assert!(all.iter().any(|f| field_contains(f, "module", "providers")));
    assert!(all
        .iter()
        .any(|f| field_contains(f, "module", "intent-fuzz")));
    assert!(all.iter().any(|f| field_contains(f, "module", "enumerate")));
}

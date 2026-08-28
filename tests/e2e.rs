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
        .args([
            "--json",
            "--rate",
            "30",
            "--settle-ms",
            "350",
            "--concurrency",
            "4",
            "--iterations",
            "6",
        ])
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

fn has(finding: &Value, key: &str, needle: &str) -> bool {
    finding[key].as_str().is_some_and(|s| s.contains(needle))
}

fn component_named(value: &Value, name: &str) -> Value {
    value["surface"]["components"]
        .as_array()
        .expect("surface components")
        .iter()
        .find(|c| has(c, "name", name))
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
fn providers_module_surfaces_every_weakness() {
    if !enabled() {
        return;
    }
    let value = run(&["providers", "--package", PKG]);
    let all = findings(&value);

    assert!(
        any_finding(&value, |f| has(f, "evidence", "PROWL{sqli_canary}")
            || has(f, "evidence", "PROWL{config_leak}")),
        "expected a provider dump to surface a canary: {all:#?}"
    );
    assert!(
        any_finding(&value, |f| has(f, "title", "SQL injection")),
        "expected a SQL injection finding: {all:#?}"
    );
    assert!(
        any_finding(&value, |f| has(f, "title", "path traversal")
            && has(f, "evidence", "PROWL{path_traversal}")),
        "expected path traversal to read the planted flag: {all:#?}"
    );
    assert!(
        any_finding(&value, |f| has(
            f,
            "title",
            "accepts delete without a permission"
        )),
        "expected an unguarded delete finding: {all:#?}"
    );
}

#[test]
fn intent_fuzz_attributes_a_crash_to_its_input() {
    if !enabled() {
        return;
    }
    let value = run(&["intent-fuzz", "--package", PKG, "--seed", "7"]);
    assert!(
        any_finding(&value, |f| has(f, "component", "CrashActivity")
            && has(f, "title", "crashes on a malformed intent")),
        "expected CrashActivity to crash under fuzzing: {:#?}",
        findings(&value)
    );
    assert!(
        any_finding(&value, |f| has(f, "component", "ExportedService")
            && has(f, "title", "crashes on a malformed intent")),
        "expected ExportedService to crash under fuzzing: {:#?}",
        findings(&value)
    );
    assert!(
        any_finding(&value, |f| has(f, "reproduce", "am start")),
        "crash findings must carry a reproduce command"
    );
}

#[test]
fn deeplink_carries_attacker_data_into_the_app() {
    if !enabled() {
        return;
    }
    let value = run(&["deeplinks", "--package", PKG]);
    assert!(
        any_finding(&value, |f| has(f, "component", "WebViewActivity")
            && has(f, "evidence", "PROWLDEEPLINK")),
        "expected the deeplink to reflect the marker: {:#?}",
        findings(&value)
    );
}

#[test]
fn broadcast_injection_changes_app_state() {
    if !enabled() {
        return;
    }
    let value = run(&["broadcast", "--package", PKG]);
    assert!(
        any_finding(&value, |f| has(f, "component", "AdminReceiver")),
        "expected AdminReceiver to react to an injected broadcast: {:#?}",
        findings(&value)
    );
}

#[test]
fn leaks_module_recovers_sensitive_values() {
    if !enabled() {
        return;
    }
    let value = run(&["leaks", "--package", PKG]);
    assert!(
        any_finding(&value, |f| has(
            f,
            "evidence",
            "PROWL{activity_result_leak}"
        ) || has(f, "evidence", "PROWL{config_leak}")
            || has(f, "evidence", "eyJ")),
        "expected a leak finding with a recovered secret: {:#?}",
        findings(&value)
    );
}

#[test]
fn chain_runs_every_module_and_aggregates() {
    if !enabled() {
        return;
    }
    let value = run(&["chain", "--package", PKG]);
    let all = findings(&value);
    assert!(
        all.len() > 8,
        "chain should aggregate many findings, got {}",
        all.len()
    );
    for module in [
        "enumerate",
        "providers",
        "intent-fuzz",
        "broadcast",
        "deeplinks",
        "leaks",
    ] {
        assert!(
            all.iter().any(|f| has(f, "module", module)),
            "chain is missing findings from {module}: {all:#?}"
        );
    }
}

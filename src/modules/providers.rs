use std::collections::HashSet;

use crate::actions;
use crate::adb::Adb;
use crate::error::Result;
use crate::module::{map_parallel, Context, Module, Phase};
use crate::payloads::{
    PROVIDER_PATHS, SQLI_PROJECTION, SQLI_SELECTION, SQL_ERROR_MARKERS, TRAVERSAL_PAYLOADS,
};
use crate::report::{Finding, Report, Severity};
use crate::surface::{Component, ComponentKind};

use super::common;

#[derive(Debug)]
pub struct ProviderModule;

impl Module for ProviderModule {
    fn name(&self) -> &'static str {
        "providers"
    }

    fn phase(&self) -> Phase {
        Phase::Attack
    }

    fn about(&self) -> &'static str {
        "dump exported providers and probe for sql injection, path traversal and unguarded writes"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = ctx.surface()?;
        let mut report = Report::new(self.name());
        let wanted = &ctx.options.authorities;

        let targets: Vec<&Component> = surface
            .of_kind(ComponentKind::Provider)
            .filter(|c| c.exported && c.reachable)
            .filter(|c| {
                wanted.is_empty() || c.authorities.iter().any(|a| wanted.iter().any(|w| w == a))
            })
            .collect();

        if targets.is_empty() {
            report.note("no reachable exported provider in the current surface");
            return Ok(report);
        }

        let jobs: Vec<(String, String)> = targets
            .iter()
            .flat_map(|provider| {
                let component = provider.qualified_name(&surface.package);
                provider
                    .authorities
                    .iter()
                    .filter(|a| wanted.is_empty() || wanted.iter().any(|w| w == *a))
                    .map(move |a| (a.clone(), component.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();

        let adb = ctx.adb;
        let aggressive = ctx.options.aggressive;
        let sub_reports = map_parallel(
            jobs,
            ctx.limits.workers(),
            ctx.rate(),
            |(authority, component)| {
                let mut sub = Report::new("providers");
                attack_authority(adb, &authority, &component, aggressive, &mut sub);
                sub
            },
        );
        for sub in sub_reports {
            report.merge(sub);
        }

        report.sort();
        Ok(report)
    }
}

fn attack_authority(
    adb: &Adb,
    authority: &str,
    component: &str,
    aggressive: bool,
    report: &mut Report,
) {
    let base = format!("content://{authority}");

    let readable = mass_query(adb, &base, component, report);
    let probe_uri = readable.first().cloned().unwrap_or_else(|| base.clone());

    sql_injection(adb, &probe_uri, component, report);

    if looks_like_file_provider(authority, &readable) {
        path_traversal(adb, &base, component, report);
    }

    write_probes(adb, &probe_uri, component, aggressive, report);
}

fn mass_query(adb: &Adb, base: &str, component: &str, report: &mut Report) -> Vec<String> {
    let uris: Vec<String> = PROVIDER_PATHS
        .iter()
        .map(|path| {
            if path.is_empty() {
                base.to_string()
            } else {
                format!("{base}/{path}")
            }
        })
        .collect();

    let groups: Vec<Vec<String>> = uris
        .iter()
        .map(|uri| {
            vec![
                "content".to_string(),
                "query".to_string(),
                "--uri".to_string(),
                uri.clone(),
            ]
        })
        .collect();

    let Ok(outputs) = adb.shell_batch(&groups) else {
        return Vec::new();
    };
    report.attempts += outputs.len() as u64;

    let mut readable = Vec::new();
    let mut seen_fingerprints: HashSet<String> = HashSet::new();

    for (uri, text) in uris.iter().zip(outputs.iter()) {
        if actions::looks_rejected(text)
            || text.contains("No result found")
            || !text.contains("Row:")
        {
            continue;
        }
        readable.push(uri.clone());

        let fingerprint = fingerprint(text);
        if !seen_fingerprints.insert(fingerprint) {
            continue;
        }

        let canaries = common::canary_tokens(text);
        let secrets = common::secret_hits(text);
        if canaries.is_empty() && secrets.is_empty() {
            report.push(
                Finding::new(
                    "providers",
                    Severity::Medium,
                    "provider is queryable without a permission",
                )
                .component(component)
                .vector("content query")
                .evidence(format!("uri {uri}\n{}", truncate(text, 900)))
                .reproduce(format!("adb shell content query --uri {uri}")),
            );
        } else {
            report.push(
                Finding::new(
                    "providers",
                    Severity::High,
                    "provider returns sensitive data to any caller",
                )
                .component(component)
                .vector("content query")
                .evidence(format!(
                    "uri {uri}\nindicators: {}\n{}",
                    join_markers(&canaries, &secrets),
                    truncate(text, 1500)
                ))
                .reproduce(format!("adb shell content query --uri {uri}")),
            );
        }
    }
    readable
}

fn sql_injection(adb: &Adb, uri: &str, component: &str, report: &mut Report) {
    let mut groups: Vec<Vec<String>> = Vec::new();
    for payload in SQLI_PROJECTION {
        groups.push(query_tokens(uri, Some(payload), None));
    }
    for payload in SQLI_SELECTION {
        groups.push(query_tokens(uri, None, Some(payload)));
    }
    groups.push(query_tokens(uri, None, Some("1=1")));
    groups.push(query_tokens(uri, None, Some("1=1 AND 1=2")));

    let Ok(outputs) = adb.shell_batch(&groups) else {
        return;
    };
    report.attempts += outputs.len() as u64;

    let projection_count = SQLI_PROJECTION.len();
    let selection_count = SQLI_SELECTION.len();

    for (index, payload) in SQLI_PROJECTION.iter().enumerate() {
        if let Some(text) = outputs.get(index) {
            if injection_confirmed(text) {
                report.push(
                    Finding::new(
                        "providers",
                        Severity::High,
                        "SQL injection through the projection parameter",
                    )
                    .component(component)
                    .vector("content query --projection")
                    .evidence(format!("projection `{payload}`\n{}", truncate(text, 1400)))
                    .reproduce(format!(
                        "adb shell content query --uri {uri} --projection \"{payload}\""
                    )),
                );
                break;
            }
        }
    }

    for (index, payload) in SQLI_SELECTION.iter().enumerate() {
        if let Some(text) = outputs.get(projection_count + index) {
            if injection_confirmed(text) {
                report.push(
                    Finding::new(
                        "providers",
                        Severity::High,
                        "SQL injection through the selection parameter",
                    )
                    .component(component)
                    .vector("content query --where")
                    .evidence(format!("selection `{payload}`\n{}", truncate(text, 1400)))
                    .reproduce(format!(
                        "adb shell content query --uri {uri} --where \"{payload}\""
                    )),
                );
                break;
            }
        }
    }

    let base = projection_count + selection_count;
    let all = outputs.get(base).map_or(0, |t| row_count(t));
    let none = outputs.get(base + 1).map_or(0, |t| row_count(t));
    if all > 0 && none == 0 {
        report.push(
            Finding::new(
                "providers",
                Severity::Low,
                "the caller controls the query WHERE clause",
            )
            .component(component)
            .vector("content query --where")
            .evidence(format!(
                "`1=1` returned {all} row(s), `1=1 AND 1=2` returned {none}"
            ))
            .reproduce(format!(
                "adb shell content query --uri {uri} --where \"1=1 AND 1=2\""
            )),
        );
    }
}

fn path_traversal(adb: &Adb, base: &str, component: &str, report: &mut Report) {
    for payload in TRAVERSAL_PAYLOADS {
        let uri = format!("{base}/{payload}");
        let Ok(output) = actions::content_read(adb, &uri) else {
            continue;
        };
        report.attempts += 1;
        let text = actions::combined(&output);
        if text.is_empty()
            || text.contains("FileNotFoundException")
            || actions::looks_rejected(&text)
        {
            continue;
        }
        let canaries = common::canary_tokens(&text);
        let is_file = text.contains("SQLite format 3")
            || text.starts_with("<?xml")
            || text.contains("<map>")
            || !canaries.is_empty();
        if is_file {
            let markers = if canaries.is_empty() {
                "recognisable file contents".to_string()
            } else {
                canaries.join(", ")
            };
            report.push(
                Finding::new(
                    "providers",
                    Severity::High,
                    "path traversal in an exported file provider",
                )
                .component(component)
                .vector("content read")
                .evidence(format!(
                    "uri {uri}\nrecovered: {markers}\n{}",
                    truncate(&text, 900)
                ))
                .reproduce(format!("adb shell content read --uri {uri}")),
            );
            break;
        }
    }
}

fn write_probes(adb: &Adb, uri: &str, component: &str, aggressive: bool, report: &mut Report) {
    let mut groups = vec![
        vec![
            "content".to_string(),
            "delete".to_string(),
            "--uri".to_string(),
            uri.to_string(),
            "--where".to_string(),
            "1=0".to_string(),
        ],
        vec![
            "content".to_string(),
            "update".to_string(),
            "--uri".to_string(),
            uri.to_string(),
            "--bind".to_string(),
            "prowl_probe:s:prowl".to_string(),
            "--where".to_string(),
            "1=0".to_string(),
        ],
    ];
    if aggressive {
        groups.push(vec![
            "content".to_string(),
            "insert".to_string(),
            "--uri".to_string(),
            uri.to_string(),
            "--bind".to_string(),
            "title:s:PROWL_WRITE_PROBE".to_string(),
        ]);
    }

    let Ok(outputs) = adb.shell_batch(&groups) else {
        return;
    };
    report.attempts += outputs.len() as u64;

    if let Some(text) = outputs.first() {
        if !actions::looks_rejected(text) {
            report.push(
                Finding::new(
                    "providers",
                    Severity::High,
                    "exported provider accepts delete without a permission",
                )
                .component(component)
                .vector("content delete")
                .evidence("delete with `WHERE 1=0` passed the permission gate".to_string())
                .reproduce(format!(
                    "adb shell content delete --uri {uri} --where \"1=0\""
                )),
            );
        }
    }

    if let Some(text) = outputs.get(1) {
        let reached =
            !actions::looks_rejected(text) || text.contains("no such column: prowl_probe");
        if reached {
            report.push(
                Finding::new(
                    "providers",
                    Severity::High,
                    "exported provider accepts update without a permission",
                )
                .component(component)
                .vector("content update")
                .evidence(
                    "update() ran for an unprivileged caller (permission gate passed)".to_string(),
                )
                .reproduce(format!(
                    "adb shell content update --uri {uri} --bind col:s:v --where \"1=0\""
                )),
            );
        }
    }

    if aggressive {
        if let Some(text) = outputs.get(2) {
            if !actions::looks_rejected(text) {
                report.push(
                    Finding::new(
                        "providers",
                        Severity::Critical,
                        "exported provider is writable, a tagged row was inserted",
                    )
                    .component(component)
                    .vector("content insert")
                    .evidence(format!(
                        "inserted a row with title PROWL_WRITE_PROBE\n{}",
                        truncate(text, 300)
                    ))
                    .reproduce(format!(
                        "adb shell content insert --uri {uri} --bind title:s:PROWL_WRITE_PROBE"
                    )),
                );
            }
        }
    } else {
        report.note("insert probing skipped; pass --aggressive to write a tagged row");
    }
}

fn query_tokens(uri: &str, projection: Option<&str>, selection: Option<&str>) -> Vec<String> {
    let mut tokens = vec![
        "content".to_string(),
        "query".to_string(),
        "--uri".to_string(),
        uri.to_string(),
    ];
    if let Some(projection) = projection {
        tokens.push("--projection".to_string());
        tokens.push(projection.to_string());
    }
    if let Some(selection) = selection {
        tokens.push("--where".to_string());
        tokens.push(selection.to_string());
    }
    tokens
}

fn looks_like_file_provider(authority: &str, readable: &[String]) -> bool {
    let lowered = authority.to_lowercase();
    lowered.contains("file")
        || lowered.contains("provider")
        || lowered.contains("cache")
        || !readable.is_empty()
}

fn row_count(text: &str) -> usize {
    text.lines()
        .filter(|l| l.trim_start().starts_with("Row:"))
        .count()
}

fn fingerprint(text: &str) -> String {
    let mut rows: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("Row:"))
        .collect();
    rows.sort_unstable();
    rows.join("\n").chars().take(400).collect()
}

fn injection_confirmed(text: &str) -> bool {
    text.contains("CREATE TABLE")
        || text.contains("sqlite_master")
        || SQL_ERROR_MARKERS.iter().any(|m| text.contains(m))
}

fn join_markers(canaries: &[String], secrets: &[String]) -> String {
    let mut all = canaries.to_vec();
    all.extend(secrets.iter().cloned());
    all.join(", ")
}

fn truncate(text: &str, limit: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= limit {
        return trimmed.to_string();
    }
    let cut: String = trimmed.chars().take(limit).collect();
    format!("{cut}\n... [truncated]")
}

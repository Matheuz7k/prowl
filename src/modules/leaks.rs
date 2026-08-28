use crate::actions::{self, Dispatch, IntentSpec, QuerySpec};
use crate::error::Result;
use crate::module::{Context, Module, Phase};
use crate::payloads::PROVIDER_PATHS;
use crate::report::{Finding, Report, Severity};
use crate::surface::{Component, ComponentKind};

use super::common;

#[derive(Debug)]
pub struct LeakModule;

impl Module for LeakModule {
    fn name(&self) -> &'static str {
        "leaks"
    }

    fn phase(&self) -> Phase {
        Phase::Attack
    }

    fn about(&self) -> &'static str {
        "find components that hand sensitive data back to the calling app"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = ctx.surface()?;
        let mut report = Report::new(self.name());

        for provider in surface.of_kind(ComponentKind::Provider) {
            if !provider.reachable {
                if provider.grant_uri_permissions {
                    report.push(
                        Finding::new(
                            self.name(),
                            Severity::Info,
                            "guarded provider grants URI permissions",
                        )
                        .component(provider.qualified_name(&surface.package))
                        .vector("content URI grant")
                        .evidence(
                            "a URI leaked or forwarded by the app bypasses the guarding permission"
                                .to_string(),
                        ),
                    );
                }
                continue;
            }
            scan_provider(provider, &surface.package, ctx, &mut report);
        }

        for activity in surface.of_kind(ComponentKind::Activity) {
            if !activity.reachable {
                continue;
            }
            probe_activity(activity, &surface.package, ctx, &mut report);
        }

        report.sort();
        report.findings.dedup_by(|a, b| {
            a.title == b.title && a.component == b.component && a.vector == b.vector
        });
        Ok(report)
    }
}

fn scan_provider(provider: &Component, package: &str, ctx: &Context<'_>, report: &mut Report) {
    let component = provider.qualified_name(package);
    for authority in &provider.authorities {
        let base = format!("content://{authority}");
        for path in PROVIDER_PATHS.iter().take(10) {
            let uri = if path.is_empty() {
                base.clone()
            } else {
                format!("{base}/{path}")
            };
            ctx.throttle();
            let Ok(output) = actions::content_query(
                ctx.adb,
                &QuerySpec {
                    uri: &uri,
                    projection: None,
                    selection: None,
                    sort: None,
                },
            ) else {
                continue;
            };
            report.attempts += 1;
            let text = actions::combined(&output);
            if actions::looks_rejected(&text) || !text.contains("Row:") {
                continue;
            }
            let hits = classify(&text);
            if hits.is_empty() {
                continue;
            }
            report.push(
                Finding::new(
                    "leaks",
                    Severity::High,
                    "provider exposes secrets or personal data to any caller",
                )
                .component(&component)
                .vector("content query")
                .evidence(format!(
                    "uri {uri}\nindicators: {}\n{}",
                    hits.join(", "),
                    clip(&text)
                ))
                .reproduce(format!("adb shell content query --uri {uri}")),
            );
            break;
        }
    }
}

fn probe_activity(activity: &Component, package: &str, ctx: &Context<'_>, report: &mut Report) {
    let component = activity.qualified_name(package);
    ctx.throttle();
    let mark = ctx.logcat.mark();
    let spec = IntentSpec {
        component: Some(activity.component_spec(package)),
        extras: vec![crate::actions::Extra::Str(
            "prowl".to_string(),
            "PROWLLEAK".to_string(),
        )],
        ..IntentSpec::default()
    };
    let _ = actions::dispatch(ctx.adb, &spec, Dispatch::Activity);
    ctx.settle_now();
    let harvest = common::harvest(ctx.logcat, mark, package);
    report.attempts += 1;
    actions::force_stop(ctx.adb, package);

    let leaf = component.rsplit('.').next().unwrap_or(&component);
    let logtext = harvest
        .lines
        .iter()
        .filter(|l| l.tag == leaf || l.message.contains("PROWL{"))
        .map(|l| l.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    let mut hits = common::canary_tokens(&logtext);
    hits.extend(common::secret_hits(&logtext));
    hits.sort();
    hits.dedup();
    let returns_result = logtext.contains("setResult")
        || logtext.contains("RESULT_OK")
        || logtext.contains("resultCode")
        || logtext.to_lowercase().contains("returning");

    if !hits.is_empty() {
        report.push(
            Finding::new(
                "leaks",
                Severity::High,
                "exported activity emits sensitive data the caller can observe",
            )
            .component(&component)
            .vector("intent start")
            .evidence(format!(
                "indicators: {}\n{}",
                hits.join(", "),
                clip(&logtext)
            ))
            .reproduce(format!(
                "adb shell {}",
                spec.command_line(Dispatch::Activity)
            )),
        );
    } else if returns_result {
        report.push(
            Finding::new(
                "leaks",
                Severity::Medium,
                "exported activity returns a result to the calling app",
            )
            .component(&component)
            .vector("intent start")
            .evidence(format!(
                "logcat shows a result being set for the caller\n{}",
                clip(&logtext)
            ))
            .reproduce(format!(
                "adb shell {}",
                spec.command_line(Dispatch::Activity)
            )),
        );
    }
}

fn classify(text: &str) -> Vec<String> {
    let mut hits = common::canary_tokens(text);
    hits.extend(common::secret_hits(text));
    for token in common::high_entropy_tokens(text) {
        if token.starts_with("eyJ") && token.matches('.').count() >= 2 {
            hits.push(format!("jwt:{}", &token[..token.len().min(16)]));
        } else {
            hits.push(format!("high-entropy:{}", &token[..token.len().min(12)]));
        }
    }
    if text.contains('@') && text.split('@').nth(1).is_some_and(|d| d.contains('.')) {
        hits.push("email-address".to_string());
    }
    hits.sort();
    hits.dedup();
    hits
}

fn clip(text: &str) -> String {
    text.trim().chars().take(1200).collect()
}

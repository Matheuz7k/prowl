use std::collections::BTreeMap;

use crate::actions::{self, Dispatch, IntentSpec};
use crate::error::Result;
use crate::module::{Context, Module, Phase};
use crate::report::{Finding, Report, Severity};
use crate::surface::Deeplink;

use super::common;

const MARKER: &str = "PROWLDEEPLINK";

#[derive(Debug)]
pub struct DeeplinkModule;

impl Module for DeeplinkModule {
    fn name(&self) -> &'static str {
        "deeplinks"
    }

    fn phase(&self) -> Phase {
        Phase::Attack
    }

    fn about(&self) -> &'static str {
        "walk the browsable intent-filters and look for deeplinks that carry attacker data"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = ctx.surface()?;
        let mut report = Report::new(self.name());

        let links: Vec<Deeplink> = surface
            .deeplinks()
            .into_iter()
            .filter(|l| l.reachable)
            .collect();
        if links.is_empty() {
            report.note("no reachable browsable deeplink in the current surface");
            return Ok(report);
        }

        let mut carriers: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut crash_seen: BTreeMap<String, String> = BTreeMap::new();

        for link in &links {
            report.push(
                Finding::new(self.name(), Severity::Info, "browsable deeplink is exposed")
                    .component(&link.component)
                    .vector("intent VIEW")
                    .evidence(format!(
                        "scheme={} host={} path={}",
                        link.scheme,
                        link.host.as_deref().unwrap_or("*"),
                        link.path.as_deref().unwrap_or("*")
                    ))
                    .reproduce(format!(
                        "adb shell am start -a android.intent.action.VIEW -d \"{}\"",
                        probe_uris(link)
                            .first()
                            .map_or_else(String::new, |(_, u)| u.clone())
                    )),
            );

            let spec_name = link.component_spec(&surface.package);
            for (class, uri) in probe_uris(link) {
                ctx.throttle();
                let mark = ctx.logcat.mark();
                let spec = IntentSpec {
                    component: Some(spec_name.clone()),
                    action: Some("android.intent.action.VIEW".to_string()),
                    data: Some(uri.clone()),
                    categories: vec![
                        "android.intent.category.BROWSABLE".to_string(),
                        "android.intent.category.DEFAULT".to_string(),
                    ],
                    ..IntentSpec::default()
                };
                let _ = actions::dispatch(ctx.adb, &spec, Dispatch::Activity);
                ctx.settle_now();
                let harvest = common::harvest(ctx.logcat, mark, ctx.package);
                report.attempts += 1;

                if let Some(crash) = harvest.crash {
                    crash_seen
                        .entry(format!("{}|{}", link.component, crash.headline))
                        .or_insert_with(|| format!("{}\nuri: {uri}", crash.headline));
                    actions::force_stop(ctx.adb, ctx.package);
                    continue;
                }

                if harvest.reflects(MARKER) {
                    carriers
                        .entry(link.component.clone())
                        .or_default()
                        .push((class.to_string(), uri.clone()));
                }
            }
        }

        for (key, evidence) in crash_seen {
            let component = key.split('|').next().unwrap_or(&key).to_string();
            report.push(
                Finding::new(self.name(), Severity::High, "deeplink crashes the target")
                    .component(component)
                    .vector("intent VIEW")
                    .evidence(evidence),
            );
        }

        for (component, ways) in carriers {
            let listing = ways
                .iter()
                .map(|(class, uri)| format!("  {class}: {uri}"))
                .collect::<Vec<_>>()
                .join("\n");
            let first = ways
                .first()
                .map_or_else(String::new, |(_, uri)| uri.clone());
            report.push(
                Finding::new(
                    self.name(),
                    Severity::High,
                    "deeplink carries attacker-controlled data into the app",
                )
                .component(&component)
                .vector("intent VIEW")
                .evidence(format!(
                    "the marker reached {component} and surfaced in logcat through {} vector(s):\n{listing}",
                    ways.len()
                ))
                .reproduce(format!(
                    "adb shell am start -a android.intent.action.VIEW -d \"{first}\""
                )),
            );
        }

        report.sort();
        Ok(report)
    }
}

impl Deeplink {
    fn component_spec(&self, package: &str) -> String {
        if self.component.contains('/') {
            self.component.clone()
        } else {
            format!("{package}/{}", self.component)
        }
    }
}

fn base_uri(link: &Deeplink) -> String {
    let host = link
        .host
        .clone()
        .unwrap_or_else(|| "prowl.invalid".to_string());
    match &link.port {
        Some(port) => format!("{}://{host}:{port}", link.scheme),
        None => format!("{}://{host}", link.scheme),
    }
}

fn probe_uris(link: &Deeplink) -> Vec<(&'static str, String)> {
    let base = base_uri(link);
    let path = link
        .path
        .clone()
        .map(|p| {
            if p.starts_with('/') {
                p
            } else {
                format!("/{p}")
            }
        })
        .unwrap_or_default();
    vec![
        (
            "url query param",
            format!("{base}{path}?url=https://prowl.invalid/{MARKER}"),
        ),
        (
            "redirect query param",
            format!("{base}{path}?redirect=https://prowl.invalid/{MARKER}"),
        ),
        (
            "file scheme",
            format!("{base}{path}?url=file:///data/data/{MARKER}"),
        ),
        (
            "javascript scheme",
            format!("{base}{path}?url=javascript:location='{MARKER}'"),
        ),
        ("path segment", format!("{base}/{MARKER}")),
        (
            "unvalidated host",
            format!("{}://prowl.invalid/{MARKER}", link.scheme),
        ),
    ]
}

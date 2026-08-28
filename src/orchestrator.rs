use std::time::Duration;

use crate::adb::Adb;
use crate::error::{Error, Result};
use crate::logcat::LogcatMonitor;
use crate::module::{Context, Limits, Module, ModuleOptions, Phase};
use crate::modules::{self, discover, surface_findings};
use crate::report::Report;
use crate::surface::Surface;

#[derive(Clone, Debug)]
pub struct RunConfig {
    pub limits: Limits,
    pub settle: Duration,
    pub options: ModuleOptions,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            settle: Duration::from_millis(600),
            options: ModuleOptions::default(),
        }
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub report: Report,
    pub surface: Option<Surface>,
}

#[derive(Debug)]
pub struct Orchestrator {
    adb: Adb,
    modules: Vec<Box<dyn Module>>,
}

impl Orchestrator {
    pub fn new(adb: Adb) -> Self {
        Self {
            adb,
            modules: modules::builtin(),
        }
    }

    pub fn register(&mut self, module: Box<dyn Module>) {
        self.modules.push(module);
    }

    pub fn adb(&self) -> &Adb {
        &self.adb
    }

    pub fn catalogue(&self) -> Vec<(&'static str, &'static str, Phase)> {
        self.modules
            .iter()
            .map(|m| (m.name(), m.about(), m.phase()))
            .collect()
    }

    fn find(&self, name: &str) -> Result<&dyn Module> {
        self.modules
            .iter()
            .find(|m| m.name() == name)
            .map(|boxed| &**boxed)
            .ok_or_else(|| Error::UnknownModule(name.to_string()))
    }

    pub fn enumerate(&self, package: &str) -> Result<Surface> {
        discover(&self.adb, package)
    }

    pub fn run(
        &self,
        module_name: &str,
        package: &str,
        config: &RunConfig,
        known: Option<Surface>,
    ) -> Result<Outcome> {
        let module = self.find(module_name)?;
        let logcat = LogcatMonitor::start(&self.adb)?;

        let surface = match module.phase() {
            Phase::Enumerate => None,
            Phase::Attack => Some(match known {
                Some(surface) => surface,
                None => discover(&self.adb, package)?,
            }),
        };

        let mut report = {
            let ctx = Context::new(
                &self.adb,
                package,
                &logcat,
                surface.as_ref(),
                config.limits,
                config.settle,
                config.options.clone(),
            );
            module.run(&ctx)?
        };
        report.sort();
        let carried = report.surface.clone().or(surface);
        Ok(Outcome {
            report,
            surface: carried,
        })
    }

    pub fn chain(&self, package: &str, config: &RunConfig) -> Result<Outcome> {
        let logcat = LogcatMonitor::start(&self.adb)?;
        let surface = discover(&self.adb, package)?;

        let mut report = Report::new("chain");
        for finding in surface_findings(&surface) {
            report.push(finding);
        }
        report.note(format!(
            "surface: {} exported, {} reachable",
            surface.exported().count(),
            surface.reachable().count()
        ));

        for module in &self.modules {
            if module.phase() != Phase::Attack {
                continue;
            }
            let ctx = Context::new(
                &self.adb,
                package,
                &logcat,
                Some(&surface),
                config.limits,
                config.settle,
                config.options.clone(),
            );
            let sub = module.run(&ctx)?;
            report.attempts += sub.attempts;
            for note in sub.notes {
                report.note(format!("[{}] {note}", module.name()));
            }
            for finding in sub.findings {
                report.push(finding);
            }
        }

        report.sort();
        Ok(Outcome {
            report,
            surface: Some(surface),
        })
    }
}

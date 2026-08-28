use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::report::{Finding, Report};
use crate::surface::Surface;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub package: String,
    pub device: Option<String>,
    pub created: u64,
    pub updated: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<Surface>,
    pub phases: Vec<String>,
    pub findings: Vec<Finding>,
}

impl Session {
    pub fn new(package: &str, device: Option<String>) -> Self {
        let now = epoch();
        Self {
            package: package.to_string(),
            device,
            created: now,
            updated: now,
            surface: None,
            phases: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| Error::Session {
            path: path.display().to_string(),
            action: "read",
            source,
        })?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn load_or_new(path: &Path, package: &str, device: Option<String>) -> Result<Self> {
        if path.exists() {
            let existing = Self::load(path)?;
            if existing.package == package {
                return Ok(existing);
            }
        }
        Ok(Self::new(package, device))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let body = serde_json::to_string_pretty(self)?;
        fs::write(path, body).map_err(|source| Error::Session {
            path: path.display().to_string(),
            action: "written",
            source,
        })
    }

    pub fn absorb(&mut self, report: &Report) {
        if !report.module.is_empty() && !self.phases.iter().any(|p| p == &report.module) {
            self.phases.push(report.module.clone());
        }
        if let Some(surface) = &report.surface {
            self.surface = Some(surface.clone());
        }
        self.findings.extend(report.findings.iter().cloned());
        self.updated = epoch();
    }

    pub fn set_surface(&mut self, surface: Surface) {
        self.surface = Some(surface);
        self.updated = epoch();
    }
}

fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

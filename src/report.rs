use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::surface::Surface;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn tag(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub module: String,
    pub severity: Severity,
    pub title: String,
    pub component: Option<String>,
    pub vector: String,
    pub evidence: String,
    pub reproduce: String,
}

impl Finding {
    pub fn new(module: &str, severity: Severity, title: impl Into<String>) -> Self {
        Self {
            module: module.to_string(),
            severity,
            title: title.into(),
            component: None,
            vector: String::new(),
            evidence: String::new(),
            reproduce: String::new(),
        }
    }

    pub fn component(mut self, component: impl Into<String>) -> Self {
        self.component = Some(component.into());
        self
    }

    pub fn vector(mut self, vector: impl Into<String>) -> Self {
        self.vector = vector.into();
        self
    }

    pub fn evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = evidence.into();
        self
    }

    pub fn reproduce(mut self, reproduce: impl Into<String>) -> Self {
        self.reproduce = reproduce.into();
        self
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub module: String,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub attempts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<Surface>,
}

impl Report {
    pub fn new(module: &str) -> Self {
        Self {
            module: module.to_string(),
            findings: Vec::new(),
            notes: Vec::new(),
            attempts: 0,
            surface: None,
        }
    }

    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    pub fn merge(&mut self, other: Report) {
        self.findings.extend(other.findings);
        self.notes.extend(other.notes);
        self.attempts += other.attempts;
    }

    pub fn sort(&mut self) {
        self.findings
            .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    }

    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "module {} ran {} attempt(s), {} finding(s)",
            self.module,
            self.attempts,
            self.findings.len()
        );
        for note in &self.notes {
            let _ = writeln!(out, "  note: {note}");
        }
        for finding in &self.findings {
            let _ = writeln!(out);
            let _ = writeln!(out, "[{}] {}", finding.severity.tag(), finding.title);
            if let Some(component) = &finding.component {
                let _ = writeln!(out, "  component: {component}");
            }
            if !finding.vector.is_empty() {
                let _ = writeln!(out, "  vector:    {}", finding.vector);
            }
            if !finding.evidence.is_empty() {
                let _ = writeln!(out, "  evidence:");
                for line in finding.evidence.lines() {
                    let _ = writeln!(out, "    {line}");
                }
            }
            if !finding.reproduce.is_empty() {
                let _ = writeln!(out, "  reproduce: {}", finding.reproduce);
            }
        }
        out
    }
}

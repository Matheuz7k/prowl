use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub struct Aapt {
    path: PathBuf,
    v2: bool,
}

impl Aapt {
    pub fn discover() -> Result<Self> {
        if let Ok(explicit) = std::env::var("AAPT2") {
            if runnable(Path::new(&explicit)) {
                return Ok(Self {
                    path: PathBuf::from(explicit),
                    v2: true,
                });
            }
        }
        if let Ok(explicit) = std::env::var("AAPT") {
            if runnable(Path::new(&explicit)) {
                return Ok(Self {
                    path: PathBuf::from(explicit),
                    v2: false,
                });
            }
        }
        for (name, v2) in [("aapt2", true), ("aapt", false)] {
            if on_path(name) {
                return Ok(Self {
                    path: PathBuf::from(name),
                    v2,
                });
            }
        }
        for root in sdk_roots() {
            let build_tools = root.join("build-tools");
            let Ok(entries) = std::fs::read_dir(&build_tools) else {
                continue;
            };
            let mut versions: Vec<PathBuf> = entries
                .filter_map(std::result::Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            versions.sort();
            for dir in versions.into_iter().rev() {
                for (file, v2) in [(bin_name("aapt2"), true), (bin_name("aapt"), false)] {
                    let candidate = dir.join(&file);
                    if runnable(&candidate) {
                        return Ok(Self {
                            path: candidate,
                            v2,
                        });
                    }
                }
            }
        }
        Err(Error::AaptMissing)
    }

    pub fn dump_manifest(&self, apk: &Path) -> Result<String> {
        let mut cmd = Command::new(&self.path);
        if self.v2 {
            cmd.arg("dump").arg("xmltree").arg("--file");
            cmd.arg("AndroidManifest.xml").arg(apk);
        } else {
            cmd.arg("dump").arg("xmltree").arg(apk);
            cmd.arg("AndroidManifest.xml");
        }
        let output = cmd.stdin(Stdio::null()).output()?;
        if !output.status.success() {
            return Err(Error::Parse {
                subject: "aapt xmltree".to_string(),
                detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn runnable(path: &Path) -> bool {
    path.is_file()
        && Command::new(path)
            .arg("version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

fn on_path(name: &str) -> bool {
    Command::new(name)
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn sdk_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SDK"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                roots.push(PathBuf::from(value));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        roots.push(PathBuf::from(&home).join("Android").join("Sdk"));
        roots.push(
            PathBuf::from(&home)
                .join("Library")
                .join("Android")
                .join("sdk"),
        );
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Android").join("Sdk"));
    }
    roots
}

fn bin_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

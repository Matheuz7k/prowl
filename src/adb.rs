use std::ffi::OsStr;
use std::process::{Child, Command, Stdio};

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub struct Adb {
    binary: String,
    serial: Option<String>,
}

#[derive(Debug)]
pub struct Output {
    pub status: String,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Adb {
    pub fn locate(binary: Option<&str>, serial: Option<String>) -> Result<Self> {
        let binary = binary.unwrap_or("adb").to_string();
        let probe = Command::new(&binary)
            .arg("version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match probe {
            Ok(status) if status.success() => Ok(Self { binary, serial }),
            _ => Err(Error::AdbUnavailable(binary)),
        }
    }

    pub fn with_serial(mut self, serial: String) -> Self {
        self.serial = Some(serial);
        self
    }

    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    pub fn resolve_device(&mut self) -> Result<()> {
        if self.serial.is_some() {
            return Ok(());
        }
        let listing = self.run(["devices"])?;
        if !listing.success {
            return Err(Error::NoDevice(listing.stderr.trim().to_string()));
        }
        let ready: Vec<String> = listing
            .stdout
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let serial = parts.next()?;
                let state = parts.next()?;
                if state == "device" {
                    Some(serial.to_string())
                } else {
                    None
                }
            })
            .collect();
        match ready.as_slice() {
            [] => Err(Error::NoDevice(
                "no authorized device or emulator is connected".to_string(),
            )),
            [one] => {
                self.serial = Some(one.clone());
                Ok(())
            }
            many => Err(Error::NoDevice(format!(
                "{} devices connected ({}); select one with --serial",
                many.len(),
                many.join(", ")
            ))),
        }
    }

    fn base(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        if let Some(serial) = &self.serial {
            cmd.arg("-s").arg(serial);
        }
        cmd.stdin(Stdio::null());
        cmd
    }

    pub fn run<I, S>(&self, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = self.base();
        let rendered: Vec<String> = args
            .into_iter()
            .map(|a| a.as_ref().to_string_lossy().into_owned())
            .collect();
        cmd.args(&rendered);
        let output = cmd.output()?;
        Ok(Output {
            status: output
                .status
                .code()
                .map_or_else(|| "signal".to_string(), |c| c.to_string()),
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    pub fn checked<I, S>(&self, args: I) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let rendered: Vec<String> = args
            .into_iter()
            .map(|a| a.as_ref().to_string_lossy().into_owned())
            .collect();
        let output = self.run(&rendered)?;
        if output.success {
            Ok(output.stdout)
        } else {
            Err(Error::AdbFailed {
                command: rendered.join(" "),
                status: output.status,
                stderr: output.stderr.trim().to_string(),
            })
        }
    }

    pub fn shell(&self, tokens: &[&str]) -> Result<Output> {
        let joined = tokens
            .iter()
            .map(|t| sh_quote(t))
            .collect::<Vec<_>>()
            .join(" ");
        self.run(["shell", joined.as_str()])
    }

    pub fn shell_checked(&self, tokens: &[&str]) -> Result<String> {
        let joined = tokens
            .iter()
            .map(|t| sh_quote(t))
            .collect::<Vec<_>>()
            .join(" ");
        let output = self.run(["shell", joined.as_str()])?;
        if output.success {
            Ok(output.stdout)
        } else {
            Err(Error::AdbFailed {
                command: format!("shell {joined}"),
                status: output.status,
                stderr: output.stderr.trim().to_string(),
            })
        }
    }

    pub fn shell_raw(&self, command: &str) -> Result<Output> {
        self.run(["shell", command])
    }

    pub fn shell_batch(&self, groups: &[Vec<String>]) -> Result<Vec<String>> {
        const DELIM: &str = "@@PROWLBREAK@@";
        if groups.is_empty() {
            return Ok(Vec::new());
        }
        let mut script = String::new();
        for (index, group) in groups.iter().enumerate() {
            if index > 0 {
                script.push_str("; printf '\\n");
                script.push_str(DELIM);
                script.push_str("\\n'; ");
            }
            let command = group
                .iter()
                .map(|t| sh_quote(t))
                .collect::<Vec<_>>()
                .join(" ");
            script.push_str(&command);
            script.push_str(" 2>&1");
        }
        let output = self.run(["shell", script.as_str()])?;
        let parts: Vec<String> = output
            .stdout
            .split(DELIM)
            .map(|piece| piece.trim().to_string())
            .collect();
        if parts.len() == groups.len() {
            Ok(parts)
        } else {
            Ok(groups
                .iter()
                .enumerate()
                .map(|(i, _)| parts.get(i).cloned().unwrap_or_default())
                .collect())
        }
    }

    pub fn shell_argv(&self, tokens: &[String]) -> Result<Output> {
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        self.shell(&refs)
    }

    pub fn spawn<I, S>(&self, args: I) -> Result<Child>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = self.base();
        cmd.args(args);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::null());
        Ok(cmd.spawn()?)
    }

    pub fn pull(&self, remote: &str, local: &str) -> Result<()> {
        self.checked(["pull", remote, local]).map(|_| ())
    }

    pub fn ensure_package(&self, package: &str) -> Result<()> {
        let listing = self.shell_checked(&["pm", "list", "packages", package])?;
        let installed = listing
            .lines()
            .any(|line| line.trim() == format!("package:{package}"));
        if installed {
            Ok(())
        } else {
            Err(Error::PackageMissing(package.to_string()))
        }
    }

    pub fn apk_paths(&self, package: &str) -> Result<Vec<String>> {
        let raw = self.shell_checked(&["pm", "path", package])?;
        let paths: Vec<String> = raw
            .lines()
            .filter_map(|line| line.trim().strip_prefix("package:").map(str::to_string))
            .collect();
        if paths.is_empty() {
            Err(Error::PackageMissing(package.to_string()))
        } else {
            Ok(paths)
        }
    }
}

pub fn sh_quote(token: &str) -> String {
    let safe = !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
                )
        });
    if safe {
        token.to_string()
    } else {
        format!("'{}'", token.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::sh_quote;

    #[test]
    fn plain_tokens_are_untouched() {
        assert_eq!(sh_quote("am"), "am");
        assert_eq!(
            sh_quote("content://com.x.y/notes"),
            "content://com.x.y/notes"
        );
    }

    #[test]
    fn hostile_tokens_are_wrapped() {
        assert_eq!(sh_quote("a b"), "'a b'");
        assert_eq!(sh_quote("' OR '1'='1"), "''\\'' OR '\\''1'\\''='\\''1'");
        assert_eq!(sh_quote(""), "''");
    }
}

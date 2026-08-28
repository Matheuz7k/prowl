use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("adb executable `{0}` is not runnable; install platform-tools or pass --adb")]
    AdbUnavailable(String),

    #[error("no device selected: {0}")]
    NoDevice(String),

    #[error("adb command `{command}` exited with status {status}: {stderr}")]
    AdbFailed {
        command: String,
        status: String,
        stderr: String,
    },

    #[error("target package `{0}` is not installed on the selected device")]
    PackageMissing(String),

    #[error(
        "could not locate an aapt2 or aapt binary; set AAPT2, add it to PATH, or set ANDROID_HOME"
    )]
    AaptMissing,

    #[error("failed to parse {subject}: {detail}")]
    Parse { subject: String, detail: String },

    #[error("no module named `{0}`")]
    UnknownModule(String),

    #[error("this action needs an enumerated attack surface; run `prowl enumerate` first")]
    MissingSurface,

    #[error("{0}")]
    Module(String),

    #[error("logcat monitor is not running")]
    LogcatDown,

    #[error("session file `{path}` could not be {action}: {source}")]
    Session {
        path: String,
        action: &'static str,
        #[source]
        source: io::Error,
    },

    #[error("i/o error: {0}")]
    Io(#[from] io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

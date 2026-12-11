use std::sync::atomic::{AtomicBool, Ordering};

static JSON_DIAGNOSTICS: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warning,
    Notice,
}

pub fn enable_json() {
    JSON_DIAGNOSTICS.store(true, Ordering::Relaxed);
}

pub fn json_enabled() -> bool {
    JSON_DIAGNOSTICS.load(Ordering::Relaxed)
}

/// Emit one startup or command diagnostic on stderr without changing report stdout.
pub fn write(level: Level, code: &str, message: &str) {
    let message = super::log::sanitize_log_message(message);
    if json_enabled() {
        let record = serde_json::json!({ "level": level, "code": code, "message": message });
        super::term::emit(true, format!("{record}\n"));
    } else {
        let label = match level {
            Level::Error => "Error",
            Level::Warning => "Warning",
            Level::Notice => "Notice",
        };
        crate::ceprintln!("{label}: {message}");
    }
}

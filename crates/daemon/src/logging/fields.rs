//! Поля диагностики по явному списку. Тексты внешних ошибок могут содержать ключи.

use std::fmt;

use tracing::field::Field;
use tracing_subscriber::fmt::format::Writer;

pub(super) fn safe(out: &mut Writer<'_>, field: &Field, value: &dyn fmt::Debug) -> fmt::Result {
    match field.name() {
        "message" => write!(out, "{value:?}"),
        name @ ("role" | "stage" | "operation" | "status" | "ready" | "elapsed_ms" | "attempts"
        | "elevated" | "os_code" | "error_kind" | "version" | "pid" | "copied"
        | "changed" | "controller" | "registered" | "profiles" | "rules" | "bytes"
        | "count" | "success" | "exit_code" | "timeout_ms" | "requested" | "running"
        | "stale" | "workers" | "code" | "kind" | "checkpoint" | "updated" | "state"
        | "hresult" | "existing" | "private" | "skipped" | "panic" | "win32"
        | "missing" | "attempt") => {
            write!(out, " {name}={value:?}")
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn file_contains_diagnostics_without_untrusted_values() {
        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("test.log");
        let file = std::fs::File::create(&path).expect("log");
        let subscriber = tracing_subscriber::fmt()
            .fmt_fields(tracing_subscriber::fmt::format::debug_fn(safe))
            .with_writer(Mutex::new(file))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                stage = "bind",
                elapsed_ms = 31,
                err = "secret",
                path = "/home/a",
                password = "secret",
                "отказ"
            );
        });
        let text = std::fs::read_to_string(path).expect("utf8");
        assert!(text.contains("отказ") && text.contains("bind") && text.contains("elapsed_ms=31"));
        assert!(!text.contains("secret") && !text.contains("/home"));
    }
}

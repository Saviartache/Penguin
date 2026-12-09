//! Запуск настоящего клиента без установки службы и доступа к данным пользователя.

use std::path::Path;
use std::process::Command;

fn client(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_penguin"));
    command
        .arg("--config-dir")
        .arg(root)
        .env("RUST_LOG", "penguin=debug");
    command
}

fn log(root: &Path) -> std::io::Result<String> {
    let mut output = String::new();
    for entry in std::fs::read_dir(root.join("data/logs"))? {
        let file = entry?;
        assert!(file.file_name().to_string_lossy().starts_with("cli.log."));
        output.push_str(&std::fs::read_to_string(file.path())?);
    }
    Ok(output)
}

#[test]
fn json_and_log_are_separate_even_with_an_apostrophe_in_the_path() {
    let temp = tempfile::tempdir().expect("directory");
    let dir = temp
        .path()
        .join("Документы/Saviartache's Projects/k7m3v9qx");
    let result = client(&dir)
        .args(["profiles", "list", "--json"])
        .output()
        .expect("client");
    assert!(result.status.success(), "{:?}", result.stderr);
    let profiles: Vec<serde_json::Value> = serde_json::from_slice(&result.stdout).expect("json");
    assert!(profiles.is_empty());
    let log = log(&dir).expect("log");
    assert!(log.contains("запуск Penguin") && log.contains("elapsed_ms="));
    assert!(log.contains("operation=\"profiles\""));
    assert!(!log.contains("Saviartache"));
}

#[test]
fn rejected_schema_is_logged_and_preserved() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config.toml");
    let original = "version = 2\n[routing]\nmode = 'off'";
    std::fs::write(&path, original)?;
    let result = client(dir.path()).args(["profiles", "list"]).output()?;
    assert!(!result.status.success());
    assert!(log(dir.path())?.contains("config.version"));
    assert_eq!(std::fs::read_to_string(path)?, original);
    assert!(!dir.path().join("config.toml.bak").exists());
    Ok(())
}

#[test]
fn malformed_config_does_not_leak_into_stderr_or_log() {
    let dir = tempfile::tempdir().expect("directory");
    std::fs::write(
        dir.path().join("config.toml"),
        "password = 'secret-token' ?",
    )
    .expect("data");
    let result = client(dir.path())
        .args(["profiles", "list"])
        .output()
        .expect("client");
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("secret-token"));
    let log = log(dir.path()).expect("log");
    assert!(log.contains("ERROR") && log.contains("config.parse"));
    assert!(!log.contains("secret-token"));
}

#[test]
fn subscription_list_uses_only_the_requested_profile() -> std::io::Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    std::fs::create_dir(&data)?;
    std::fs::write(data.join("subscriptions.json"), b"invalid-secret")?;
    let result = client(temp.path())
        .args(["subscription", "list", "--json"])
        .output()?;
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("invalid-secret"));
    assert!(!log(temp.path())?.contains("invalid-secret"));
    Ok(())
}

#[test]
fn rejected_subscription_never_persists_or_prints_the_url() -> std::io::Result<()> {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir()?;
    let mut child = client(dir.path())
        .args(["subscription", "sync", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().expect("stdin").write_all(
        br#"{"add":{"key":"https://127.0.0.1/private-link","settings":{"send_hwid":false}}}"#,
    )?;
    let output = child.wait_with_output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("HTTPS"), "{error}");
    assert!(!error.contains("private-link"));
    assert!(!log(dir.path())?.contains("private-link"));
    assert!(!dir.path().join("data/subscriptions.json").exists());
    Ok(())
}

#[test]
fn incompatible_modes_are_rejected_without_writing_anything() {
    let temp = tempfile::tempdir().expect("directory");
    let result = client(temp.path())
        .args(["--service", "service", "ensure"])
        .output()
        .expect("client");
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(temp.path().read_dir().expect("entries").count(), 0);
}

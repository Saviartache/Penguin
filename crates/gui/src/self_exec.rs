//! Запуск этого же приложения как `penguin <…>` и чтение его вывода.
//!
//! В сеть к внешним сервисам (GitHub, шлюз подписки) окно само не ходит
//! (`AGENTS.md` §1.7): работу делает отдельный процесс — это же приложение в
//! роли CLI, а окно читает его `--json`.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use tokio::io::AsyncWriteExt;

/// Флаг запуска без мелькнувшей консоли у отладочной сборки.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Запускает это же приложение с аргументами и возвращает его `stdout`.
pub(crate) fn run_self(args: &[&str]) -> Result<Vec<u8>, String> {
    let executable = std::env::current_exe().map_err(|err| err.to_string())?;
    run(&executable, args)
}

/// Запускает программу и возвращает её `stdout`; иначе — причину из `stderr`.
pub(crate) fn run(executable: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = command(executable, args)
        .output()
        .map_err(|err| err.to_string())?;
    stdout(output)
}

fn command(executable: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(executable);
    command.args(args);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, CREATE_NO_WINDOW);
    command
}

/// Процесс окна не переживает отмену задачи.
pub(crate) fn child(executable: &Path, args: &[&str]) -> tokio::process::Command {
    let mut child = tokio::process::Command::from(command(executable, args));
    child
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    child
}

/// Секреты передаются через закрываемый канал, без аргументов и окружения.
pub(crate) async fn with_input(
    executable: &Path,
    args: &[&str],
    input: &[u8],
) -> Result<Vec<u8>, String> {
    let mut child = child(executable, args)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|err| err.to_string())?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err("нет канала для ввода".to_owned());
    };
    let write = async move {
        stdin.write_all(input).await?;
        stdin.shutdown().await
    };
    let (written, output) = tokio::join!(write, child.wait_with_output());
    let bytes = stdout(output.map_err(|err| err.to_string())?)?;
    written.map_err(|err| err.to_string())?;
    Ok(bytes)
}

pub(crate) fn stdout(output: Output) -> Result<Vec<u8>, String> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(failure(&output.stderr, output.status))
    }
}

/// Причина отказа: последняя непустая строка `stderr` без «Error: ».
pub(crate) fn failure(stderr: &[u8], status: std::process::ExitStatus) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty());
    match line {
        Some(line) => line.strip_prefix("Error: ").unwrap_or(line).to_owned(),
        None => status.to_string(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_last_stderr_line_is_the_reason() {
        use std::os::unix::process::ExitStatusExt;

        let status = std::process::ExitStatus::from_raw(256);
        assert_eq!(
            failure("Error: SHA-256 не сошёлся\n\n".as_bytes(), status),
            "SHA-256 не сошёлся"
        );
        assert!(!failure(b"", status).is_empty());
    }

    #[test]
    fn a_child_that_fails_is_an_error_and_one_that_prints_is_read() {
        let ok = run(Path::new("/bin/echo"), &["{}"]).expect("echo");
        assert_eq!(ok, b"{}\n");
        assert!(run(Path::new("/usr/bin/false"), &[]).is_err());
    }

    #[tokio::test]
    async fn private_input_arrives_on_stdin_with_eof() {
        let bytes = with_input(Path::new("/bin/cat"), &[], b"private\n")
            .await
            .expect("stdin");
        assert_eq!(bytes, b"private\n");
    }
}

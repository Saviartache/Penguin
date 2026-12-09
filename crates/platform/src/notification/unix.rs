//! Передаём перевод отдельным аргументом. В случае зависания завершаем процесс.

use std::io;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(super) fn show(message: &str) -> io::Result<()> {
    run(command(message), Duration::from_secs(3))
}

#[cfg(target_os = "macos")]
fn command(message: &str) -> Command {
    let mut command = Command::new("/usr/bin/osascript");
    command.args([
        "-e",
        "on run argv",
        "-e",
        r#"display notification (item 1 of argv) with title "Penguin""#,
        "-e",
        "end run",
        "--",
        message,
    ]);
    command
}

#[cfg(not(target_os = "macos"))]
fn command(message: &str) -> Command {
    let mut command = Command::new("/usr/bin/notify-send");
    command.args(["--app-name=Penguin", "--", "Penguin", message]);
    command
}

fn run(mut command: Command, timeout: Duration) -> io::Result<()> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    let error = loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => return Err(io::Error::other("уведомление отклонено")),
            Err(error) => break error,
            Ok(None) if start.elapsed() >= timeout => break io::ErrorKind::TimedOut.into(),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let killed = child.kill();
    child.wait()?;
    killed?;
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_text_is_a_separate_argument() {
        let text = "test \"quoted\" & <text>";
        let command = command(text);
        assert_eq!(command.get_args().last(), Some(text.as_ref()));
        assert!(std::path::Path::new(command.get_program()).is_absolute());
    }

    #[test]
    fn subprocesses_are_bounded_and_report_failure() {
        let mut sleep = Command::new("/bin/sleep");
        sleep.arg("60");
        let error = run(sleep, Duration::ZERO).expect_err("timeout");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let mut invalid = Command::new("/bin/sleep");
        invalid.arg("not-a-number");
        assert!(run(invalid, Duration::from_secs(3)).is_err());
    }
}

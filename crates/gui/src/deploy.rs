//! Развёртывание сервера Pingwin: окно просит об этом себя-как-CLI.
//!
//! По SSH ходит `penguin deploy pingwin --json` (`AGENTS.md` §1.3, §1.7): окно
//! пишет запрос в его `stdin` (пароль не попадает в аргументы) и пересказывает
//! строки `stdout`. Процесс живёт, пока жив поток: сброс задачи его убивает
//! (`kill_on_drop`).

use std::path::Path;
use std::process::Stdio;
use std::time::Instant;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use uikit::futures::channel::mpsc::Sender;
use uikit::futures::{SinkExt, Stream};

use crate::app::message::{DeployMessage, Message, ServersMessage};
use crate::forms::deploy::Failure;
use crate::forms::deploy::progress::parse_line;

const ARGS: [&str; 3] = ["deploy", "pingwin", "--json"];

/// Разворачивает сервер; последним приходит [`DeployMessage::Finished`].
pub(crate) fn run(request: String) -> impl Stream<Item = Message> {
    uikit::stream::channel(16, async move |mut output: Sender<Message>| {
        let started = Instant::now();
        let result = match std::env::current_exe() {
            Ok(executable) => drive(&executable, &ARGS, &request, &mut output).await,
            Err(err) => Err(err.into()),
        };
        tracing::info!(
            stage = "deploy",
            elapsed_ms = started.elapsed().as_millis() as u64,
            success = result.is_ok(),
            code = ?result.as_ref().err(),
            "процесс развёртывания завершён"
        );
        // Ошибка отправки — окно уже не слушает.
        let _ = output.send(wrap(DeployMessage::Finished(result))).await;
    })
}

fn wrap(message: DeployMessage) -> Message {
    Message::Servers(ServersMessage::Deploy(message))
}

/// Запускает программу, отдаёт ей запрос и пересылает события до её выхода.
async fn drive(
    executable: &Path,
    args: &[&str],
    request: &str,
    output: &mut Sender<Message>,
) -> Result<(), Failure> {
    let mut child = crate::self_exec::child(executable, args)
        .stdin(Stdio::piped())
        // Диагностика SSH может содержать пути, адреса и ключи.
        .stderr(Stdio::null())
        .spawn()?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(Failure::Io(std::io::ErrorKind::BrokenPipe));
    };

    let (written, forwarded) = tokio::join!(write(stdin, request), forward(stdout, output));
    let status = child.wait().await?;
    if !status.success() {
        return Err(Failure::Exit(status));
    }
    written.and(forwarded).map_err(Failure::from)
}

/// Пишет запрос и закрывает `stdin`: CLI читает до конца.
async fn write(mut stdin: ChildStdin, request: &str) -> std::io::Result<()> {
    stdin.write_all(request.as_bytes()).await?;
    stdin.shutdown().await
}

async fn forward(stdout: ChildStdout, output: &mut Sender<Message>) -> std::io::Result<()> {
    let mut lines = BufReader::new(stdout).lines();
    while let Some(line) = lines.next_line().await? {
        let Some(event) = parse_line(&line) else {
            continue;
        };
        if output
            .send(wrap(DeployMessage::Event(event)))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use uikit::futures::StreamExt;
    use uikit::futures::channel::mpsc;

    use super::*;
    use crate::forms::deploy::Event;

    async fn script(body: &str) -> (Result<(), Failure>, Vec<Event>) {
        let (mut sender, receiver) = mpsc::channel(16);
        let result = drive(
            Path::new("/bin/sh"),
            &["-c", body],
            "{\"host\":\"h\"}",
            &mut sender,
        )
        .await;
        drop(sender);
        let events = receiver
            .filter_map(|message| async move {
                match message {
                    Message::Servers(ServersMessage::Deploy(DeployMessage::Event(event))) => {
                        Some(event)
                    }
                    _ => None,
                }
            })
            .collect()
            .await;
        (result, events)
    }

    #[tokio::test]
    async fn the_request_goes_to_stdin_and_events_come_back() {
        let (result, events) = script(
            r#"[ "$(cat)" = '{"host":"h"}' ] || exit 9
echo "шум"
echo '{"event":"step","id":"docker"}'
echo '{"event":"link","link":"pingwin://x"}'"#,
        )
        .await;
        assert_eq!(result, Ok(()));
        assert_eq!(
            events,
            vec![
                Event::Step("docker".to_owned()),
                Event::Link("pingwin://x".to_owned())
            ]
        );
    }

    #[tokio::test]
    async fn a_failure_reports_the_exit_code_without_raw_ssh_output() {
        let (result, events) =
            script(r#"cat >/dev/null; echo '{"event":"step","id":"cert"}'; echo "Error: secret" >&2; exit 3"#)
                .await;
        assert!(matches!(result, Err(Failure::Exit(status)) if status.code() == Some(3)));
        assert_eq!(events, vec![Event::Step("cert".to_owned())]);
    }
}

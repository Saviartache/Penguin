//! Из вывода CLI нужны только этапы и ссылка. Текст SSH может содержать секреты.

use std::io;
use std::process::ExitStatus;

use serde_json::Value;

/// Сбой процесса без его аргументов, путей и вывода.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Ошибка запуска или обмена с процессом.
    Io(io::ErrorKind),
    /// Процесс завершился с ошибкой.
    Exit(ExitStatus),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "{kind}"),
            Self::Exit(status) => write!(f, "{status}"),
        }
    }
}

/// Значимая строка вывода CLI.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// Начался этап.
    Step(String),
    /// Готовая ссылка-приглашение.
    Link(String),
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Step(_) => "Step",
            Self::Link(_) => "Link",
        })
    }
}

/// Не пересылает в окно произвольные сообщения удалённого сервера.
pub fn parse_line(line: &str) -> Option<Event> {
    let value: Value = serde_json::from_str(line.trim()).ok()?;
    match value.get("event")?.as_str()? {
        "step" => Some(Event::Step(value.get("id")?.as_str()?.to_owned())),
        "link" => Some(Event::Link(value.get("link")?.as_str()?.to_owned())),
        _ => None,
    }
}

/// В журнал попадают только известные подписи, без присланных идентификаторов.
pub(super) fn title(id: &str) -> Option<&'static str> {
    let s = crate::i18n::s();
    Some(match id {
        "inspect" => s.stage_inspect,
        "docker" => s.stage_docker,
        "memory" => s.stage_memory,
        "source" => s.stage_source,
        "build" => s.stage_build,
        "cert" => s.stage_cert,
        "keys" => s.stage_keys,
        "start" => s.stage_start,
        "firewall" => s.stage_firewall,
        "check" => s.stage_check,
        "link" => s.stage_link,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_the_contract_are_parsed() {
        assert_eq!(
            parse_line(r#"{"event":"step","id":"docker"}"#),
            Some(Event::Step("docker".to_owned()))
        );
        assert_eq!(
            parse_line(r#"{"event":"link","link":"pingwin://p@h:443?key=k"}"#),
            Some(Event::Link("pingwin://p@h:443?key=k".to_owned()))
        );
    }

    #[test]
    fn untrusted_text_and_foreign_lines_are_skipped() {
        assert_eq!(parse_line(r#"{"event":"ok","text":"secret"}"#), None);
        assert_eq!(parse_line(r#"{"event":"info","text":"secret"}"#), None);
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("Step 3/9 : RUN cargo build"), None);
        assert_eq!(parse_line(r#"{"event":"новое"}"#), None);
        assert_eq!(parse_line(r#"{"event":"step"}"#), None);
        assert_eq!(title("docker"), Some(crate::i18n::s().stage_docker));
        assert_eq!(title("secret"), None);
    }
}

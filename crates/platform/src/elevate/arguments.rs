//! Аргументы и код завершения помощника Windows.

use crate::error::{PlatformError, PlatformResult};

pub(super) fn command_line(args: &[&str]) -> PlatformResult<String> {
    let mut line = String::new();
    for arg in args {
        if arg.contains('\0') {
            return Err(PlatformError::Service("нулевой байт в аргументе".into()));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            line.push_str(arg);
        } else {
            quoted(&mut line, arg);
        }
    }
    Ok(line)
}

fn quoted(line: &mut String, arg: &str) {
    line.push('"');
    let mut slashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            slashes = 2 * slashes + 1;
        }
        line.extend(std::iter::repeat_n('\\', slashes));
        slashes = 0;
        line.push(ch);
    }
    line.extend(std::iter::repeat_n('\\', 2 * slashes));
    line.push('"');
}

pub(super) fn checked_exit(code: u32) -> PlatformResult<bool> {
    if code == 0 {
        return Ok(true);
    }
    tracing::error!(exit_code = code, "ошибка команды с правами администратора");
    Err(PlatformError::Service(format!(
        "команда с правами администратора вернула код {code}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_with_spaces_stays_one_argument() {
        let line = command_line(&[
            "service",
            "ensure",
            "--import-config",
            "C:/My Settings/config.toml",
        ]);
        assert_eq!(
            line.expect("путь"),
            r#"service ensure --import-config "C:/My Settings/config.toml""#
        );
    }

    #[test]
    fn a_plain_argument_gets_no_quotes() {
        assert_eq!(
            command_line(&["service", "install"]).unwrap(),
            "service install"
        );
    }

    #[test]
    fn redirected_documents_and_sid_stay_separate() {
        let config = r"D:\Документы\Saviartache's Projects\k7m3v9qx\config\config.toml";
        let args = [
            "service",
            "ensure",
            "--import-config",
            config,
            "--controller-sid",
            "S-1-5-21-1-2-3-1001",
        ];
        assert_eq!(
            command_line(&args).unwrap(),
            format!(
                r#"service ensure --import-config "{config}" --controller-sid S-1-5-21-1-2-3-1001"#
            )
        );
    }

    #[test]
    fn empty_arguments_tabs_and_trailing_backslashes_survive() {
        assert_eq!(
            command_line(&["", "a\tb", r"C:\My Files\", r#"a\"b"#]).unwrap(),
            "\"\" \"a\tb\" \"C:\\My Files\\\\\" \"a\\\\\\\"b\""
        );
        assert!(command_line(&["bad\0argument"]).is_err());
    }

    #[test]
    fn failure_after_consent_is_never_cancellation() {
        assert!(checked_exit(0).unwrap());
        for code in [1, 3, 1223, u32::MAX] {
            assert!(checked_exit(code).is_err());
        }
    }
}

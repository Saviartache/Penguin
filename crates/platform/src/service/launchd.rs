//! Описание и разбор состояния задания launchd; без обращений к ОС.

use super::ServiceStatus;
use crate::error::{PlatformError, PlatformResult};

pub(super) const TARGET: &str = "system/com.penguin.vpn";
#[cfg(target_os = "macos")]
pub(super) const PLIST_PATH: &str = "/Library/LaunchDaemons/com.penguin.vpn.plist";

/// Каталог копии, которую исполняет launchd: он не берёт программу из дерева сборки, домашнего
/// каталога или с тома, не смонтированного при загрузке.
pub(super) const HELPER_DIR: &str = "/Library/PrivilegedHelperTools/Penguin";
pub(super) const HELPER_PATH: &str = "/Library/PrivilegedHelperTools/Penguin/penguin";

/// Каталог запроса запуска во владении пользователя окна: запрос не требует прав.
#[cfg(target_os = "macos")]
pub(super) const START_DIR: &str = "/Library/Application Support/Penguin";
/// Пока файл есть, launchd держит задание (`KeepAlive.PathState`); служба убирает его перед
/// штатным выходом.
pub(super) const START_REQUEST: &str = "/Library/Application Support/Penguin/start";

/// Описание задания; путь фиксирован, экранировать нечего.
pub(super) const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.penguin.vpn</string>
  <key>ProgramArguments</key>
  <array><string>/Library/PrivilegedHelperTools/Penguin/penguin</string><string>--service</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
    <key>PathState</key><dict><key>/Library/Application Support/Penguin/start</key><true/></dict>
  </dict>
  <key>ExitTimeOut</key><integer>10</integer>
  <key>StandardErrorPath</key><string>/var/log/penguin-service.log</string>
</dict>
</plist>
"#;

/// Состояние службы из отчёта `launchctl print`.
pub(super) fn state_from(report: &str) -> PlatformResult<ServiceStatus> {
    let state = report
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("state = "));
    match state {
        Some("running") => Ok(ServiceStatus::Running),
        Some("spawn scheduled" | "spawning" | "starting" | "terminating") => {
            Ok(ServiceStatus::Transitioning)
        }
        Some(_) => Ok(ServiceStatus::Stopped),
        None => Err(PlatformError::Service(
            "launchctl не вернул состояние службы".into(),
        )),
    }
}

/// Коды «службы нет»: `bootout` — ESRCH (3), `print` — 113.
pub(super) fn absent(code: Option<i32>) -> bool {
    matches!(code, Some(3 | 113))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_runs_the_staged_copy_and_keeps_its_restart_policy() {
        assert!(PLIST.contains(&format!(
            "<array><string>{HELPER_PATH}</string><string>--service</string></array>"
        )));
        assert_eq!(PLIST.matches("<key>ProgramArguments</key>").count(), 1);
        assert!(HELPER_PATH.starts_with(HELPER_DIR));
        assert!(PLIST.contains("<key>RunAtLoad</key><true/>"));
        assert!(PLIST.contains("<key>SuccessfulExit</key><false/>"));
        assert!(PLIST.contains("<key>StandardErrorPath</key>"));
    }

    #[test]
    fn the_start_request_keeps_the_job_alive() {
        assert!(PLIST.contains(&format!(
            "<key>PathState</key><dict><key>{START_REQUEST}</key><true/></dict>"
        )));
    }

    #[test]
    fn the_managed_target_names_the_job_label() {
        let label = TARGET.strip_prefix("system/").expect("system domain");
        assert!(PLIST.contains(&format!("<string>{label}</string>")));
    }

    #[test]
    fn only_absence_is_ignored() {
        assert!(absent(Some(3)));
        assert!(absent(Some(113)));
        for code in [None, Some(1), Some(5), Some(13), Some(127)] {
            assert!(!absent(code));
        }
    }

    #[test]
    fn service_state_precedes_nested_state() {
        for (state, expected) in [
            ("running", ServiceStatus::Running),
            ("spawn scheduled", ServiceStatus::Transitioning),
            ("spawning", ServiceStatus::Transitioning),
            ("starting", ServiceStatus::Transitioning),
            ("terminating", ServiceStatus::Transitioning),
            ("not running", ServiceStatus::Stopped),
        ] {
            assert_eq!(
                state_from(&format!(
                    "state = {state}\nresource coalition = {{\n state = active\n}}\n"
                ))
                .expect("state"),
                expected
            );
        }
        assert!(state_from("").is_err());
        assert!(state_from("Could not find service").is_err());
    }
}

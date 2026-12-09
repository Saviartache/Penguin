//! Описание юнита systemd и разбор его состояния; без обращений к ОС.

use super::ServiceStatus;
use crate::error::{PlatformError, PlatformResult};

/// Имя юнита; его же называет правило polkit.
pub(super) const UNIT: &str = "penguin.service";

/// Постоянный каталог копии во владении `root` (FHS 3.0, §4.5): юнит с путём в каталог сборки
/// systemd примет, а при следующей загрузке откажет.
pub(super) const HELPER_DIR: &str = "/usr/local/lib/penguin";
pub(super) const HELPER_PATH: &str = "/usr/local/lib/penguin/penguin";

/// Описание службы; путь постоянный, экранировать нечего.
pub(super) const UNIT_TEXT: &str = "[Unit]\n\
     Description=Penguin VPN\n\
     After=network.target\n\
     \n\
     [Service]\n\
     Type=simple\n\
     ExecStart=/usr/local/lib/penguin/penguin --service\n\
     Restart=on-failure\n\
     RestartSec=5\n\
     \n\
     [Install]\n\
     WantedBy=multi-user.target\n";

/// Юнита нет и процесс не работает (удаление файла юнита работающий процесс не останавливает).
pub(super) fn absent(report: &str) -> bool {
    report.lines().any(|line| line == "LoadState=not-found")
        && report.lines().any(|line| line == "ActiveState=inactive")
}

/// Состояние службы из `systemctl show`.
pub(super) fn state_from(report: &str) -> PlatformResult<ServiceStatus> {
    let state = report
        .lines()
        .find_map(|line| line.strip_prefix("ActiveState="));
    match state {
        Some("active" | "reloading" | "refreshing") => Ok(ServiceStatus::Running),
        Some("activating" | "deactivating") => Ok(ServiceStatus::Transitioning),
        Some("inactive" | "failed" | "maintenance") => Ok(ServiceStatus::Stopped),
        _ => Err(PlatformError::Service(
            "systemctl не вернул известный ActiveState".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_runs_the_staged_copy_and_keeps_its_restart_policy() {
        assert!(UNIT_TEXT.contains(&format!("\nExecStart={HELPER_PATH} --service\n")));
        assert_eq!(UNIT_TEXT.matches("ExecStart=").count(), 1);
        assert!(HELPER_PATH.starts_with(HELPER_DIR));
        assert!(UNIT_TEXT.contains("Restart=on-failure\nRestartSec=5"));
        assert!(UNIT_TEXT.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn properties_distinguish_transitions_and_bad_answers() {
        for (state, expected) in [
            ("active", ServiceStatus::Running),
            ("reloading", ServiceStatus::Running),
            ("refreshing", ServiceStatus::Running),
            ("activating", ServiceStatus::Transitioning),
            ("deactivating", ServiceStatus::Transitioning),
            ("inactive", ServiceStatus::Stopped),
            ("failed", ServiceStatus::Stopped),
            ("maintenance", ServiceStatus::Stopped),
        ] {
            assert_eq!(
                state_from(&format!("ActiveState={state}\n")).expect("state"),
                expected
            );
        }
        assert!(state_from("").is_err());
        assert!(state_from("Failed to connect to bus").is_err());
        assert!(state_from("ActiveState=unknown").is_err());
    }

    #[test]
    fn only_an_absent_inactive_unit_can_be_ignored() {
        assert!(absent("LoadState=not-found\nActiveState=inactive\n"));
        for report in [
            "",
            "LoadState=not-found\n",
            "LoadState=not-found\nActiveState=active\n",
            "LoadState=not-found\nActiveState=deactivating\n",
            "LoadState=loaded\nActiveState=inactive\n",
            "Failed to connect to bus",
        ] {
            assert!(!absent(report), "{report}");
        }
    }
}

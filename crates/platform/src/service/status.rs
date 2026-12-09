//! Общие имена и состояния службы.

/// Постоянное имя в диспетчере служб.
pub const SERVICE_NAME: &str = "PenguinVpn";

/// Имя для отображения в интерфейсе.
pub const SERVICE_DISPLAY_NAME: &str = "Penguin VPN";

/// Состояние службы в системе.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatus {
    /// Служба отсутствует.
    NotInstalled,
    /// Установлена, но остановлена.
    Stopped,
    /// Работает.
    Running,
    /// Запускается или останавливается.
    Transitioning,
}

impl ServiceStatus {
    /// Диспетчер подтвердил запуск. Готовность IPC проверяется отдельно.
    pub fn is_running(self) -> bool {
        self == Self::Running
    }

    /// Название состояния для интерфейса.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "не установлена",
            Self::Stopped => "остановлена",
            Self::Running => "работает",
            Self::Transitioning => "переключается",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_running_accepts_commands() {
        assert!(ServiceStatus::Running.is_running());
        for status in [
            ServiceStatus::NotInstalled,
            ServiceStatus::Stopped,
            ServiceStatus::Transitioning,
        ] {
            assert!(!status.is_running());
        }
    }

    #[test]
    fn every_status_has_a_human_name() {
        for status in [
            ServiceStatus::NotInstalled,
            ServiceStatus::Stopped,
            ServiceStatus::Running,
            ServiceStatus::Transitioning,
        ] {
            assert!(!status.as_str().is_empty());
        }
    }

    #[test]
    fn querying_status_never_panics() {
        let _ = crate::service::status();
    }
}

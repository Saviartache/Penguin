//! Ни URL, ни содержимое заголовков и тела не попадают в ошибку.

/// Ошибка получения HTTPS-подписки.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    /// Недопустимый адрес или схема.
    #[error("нужна HTTPS-ссылка подписки с публичным адресом без логина и пароля")]
    Url,
    /// Параметр запроса вне допустимого диапазона.
    #[error("срок запроса подписки должен быть от 1 до 60 секунд")]
    TimeoutRange,
    /// Формат идентификатора несовместим с Remnawave.
    #[error("некорректный HWID устройства")]
    InvalidDevice,
    /// Сервер не принял идентификатор.
    #[error("подписке нужен HWID устройства в заголовке x-hwid")]
    DeviceRequired,
    /// Сервер исчерпал квоту.
    #[error("достигнут лимит устройств подписки")]
    DeviceLimit,
    /// Сервер вернул неполный ответ, перенаправление или ошибку.
    #[error("сервер подписки ответил HTTP {0}")]
    Status(u16),
    /// Превышен срок обращения к серверу.
    #[error("истёк срок запроса подписки")]
    Timeout,
    /// Запрос не состоялся или ответ оборвался.
    #[error("не удалось загрузить подписку по HTTPS")]
    Network,
    /// Слишком большой ответ.
    #[error("превышен лимит размера ответа подписки")]
    TooLarge,
}

impl From<ureq::Error> for RemoteError {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::Timeout(_) => Self::Timeout,
            ureq::Error::BodyExceedsLimit(_) => Self::TooLarge,
            _ => Self::Network,
        }
    }
}

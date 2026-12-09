//! Настройки подписки и определение источника по ссылке или сохранённой группе.

use penguin_config::schema::SubscriptionSettings;

/// Источник профилей группы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Подписка VLESS по HTTPS.
    Https,
    /// Ключ шлюза Amnezia.
    Amnezia,
}

impl Source {
    /// Для сохранённой группы достаточно идентификатора, ключ остаётся в хранилище.
    pub(crate) fn detect(id: Option<&str>, key: &str) -> Self {
        let amnezia = match id {
            Some(id) => id.starts_with("amnezia-"),
            None => key.trim_start().starts_with("vpn://"),
        };
        if amnezia { Self::Amnezia } else { Self::Https }
    }
}

/// Настройки группы. У сохранённой подписки источник менять нельзя.
pub struct Draft {
    /// Идентификатор существующей группы.
    pub id: Option<String>,
    /// Параметры группы без ключа.
    pub settings: SubscriptionSettings,
    /// Пользователь подтвердил эту версию формы до получения снимка службы.
    pub submit_on_connect: bool,
    key: String,
}

impl Draft {
    /// Открывает форму без чтения сохранённых секретов.
    pub fn new(id: Option<String>, settings: SubscriptionSettings) -> Self {
        Self {
            id,
            settings,
            submit_on_connect: false,
            key: String::new(),
        }
    }

    /// Источник определяет доступные настройки.
    pub fn source(&self) -> Source {
        Source::detect(self.id.as_deref(), &self.key)
    }

    /// Ключ Amnezia или HTTPS-ссылка.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Ссылку можно ввести только для новой подписки.
    pub fn input(&mut self, value: String) {
        if self.id.is_none() {
            self.key = value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_current_vpn_prefix_selects_amnezia() {
        let mut draft = Draft::new(None, Default::default());
        for (key, source) in [
            ("https:", Source::Https),
            (" vpn://example ", Source::Amnezia),
            ("", Source::Https),
            ("vpn:/", Source::Https),
            ("vpn://", Source::Amnezia),
            ("other://example", Source::Https),
            ("vpn://example", Source::Amnezia),
            ("https://example.org/sub", Source::Https),
            ("ZXhhbXBsZQ", Source::Https),
        ] {
            draft.input(key.into());
            assert_eq!(draft.source(), source);
            assert_eq!(draft.key(), key);
        }
    }

    #[test]
    fn existing_groups_keep_their_source() {
        let mut draft = Draft::new(Some("amnezia-1".into()), Default::default());
        draft.input("https://example.org".into());
        assert_eq!(draft.source(), Source::Amnezia);
        assert!(draft.key().is_empty());
    }
}

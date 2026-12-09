//! Тип источника и секрет новой подписки живут только в открытой форме.

use penguin_config::schema::SubscriptionSettings;

/// Источник профилей группы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Подписка VLESS по HTTPS.
    Https,
    /// Ключ шлюза Amnezia.
    Amnezia,
}

/// Настройки группы. У сохранённой подписки источник менять нельзя.
pub struct Draft {
    /// Идентификатор существующей группы.
    pub id: Option<String>,
    /// Параметры группы без ключа.
    pub settings: SubscriptionSettings,
    /// Пользователь подтвердил эту версию формы до получения снимка службы.
    pub submit_on_connect: bool,
    source: Source,
    key: String,
}

impl Draft {
    /// Открывает форму без чтения сохранённых секретов.
    pub fn new(id: Option<String>, settings: SubscriptionSettings) -> Self {
        let source = if id.as_deref().is_some_and(|id| id.starts_with("amnezia-")) {
            Source::Amnezia
        } else {
            Source::Https
        };
        Self {
            id,
            settings,
            submit_on_connect: false,
            source,
            key: String::new(),
        }
    }

    /// Источник определяет доступные настройки.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Ключ Amnezia или HTTPS-ссылка.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// При ручной смене источника не переносим ключ другому поставщику.
    pub fn select(&mut self, source: Source) {
        if self.id.is_none() && self.source != source {
            self.source = source;
            self.key.clear();
        }
    }

    /// Вставленный ключ сразу выбирает нужный тип, включая Amnezia без префикса.
    pub fn input(&mut self, value: String) {
        if self.id.is_some() {
            return;
        }
        let key = value.trim();
        if key.starts_with("https://") {
            self.source = Source::Https;
        } else if key.starts_with("vpn://")
            || (!key.contains("://") && !"https://".starts_with(key))
        {
            self.source = Source::Amnezia;
        }
        self.key = value;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasting_either_source_updates_the_form_without_discarding_the_key() {
        let mut draft = Draft::new(None, Default::default());
        for (key, source) in [
            ("https:", Source::Https),
            (" vpn://example ", Source::Amnezia),
            ("https://example.org/sub", Source::Https),
            ("ZXhhbXBsZQ", Source::Amnezia),
        ] {
            draft.input(key.into());
            assert_eq!(draft.source(), source);
            assert_eq!(draft.key(), key);
        }
        draft.select(Source::Https);
        assert!(draft.key().is_empty());
        draft.select(Source::Amnezia);
        assert_eq!(draft.source(), Source::Amnezia);
    }

    #[test]
    fn existing_groups_keep_their_source() {
        let mut draft = Draft::new(Some("amnezia-1".into()), Default::default());
        draft.select(Source::Https);
        draft.input("https://example.org".into());
        assert_eq!(draft.source(), Source::Amnezia);
        assert!(draft.key().is_empty());
    }
}

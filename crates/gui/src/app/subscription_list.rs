//! Поиск раскрывает совпадения, сохраняя выбор пользователя на каждой вкладке.

use penguin_config::schema::SubscriptionSettings;

use super::State;

impl State {
    /// Подписки с маршрутизацией по одну сторону от личных правил.
    pub(crate) fn rule_providers(
        &self,
        before_manual: bool,
    ) -> impl DoubleEndedIterator<Item = (&String, &SubscriptionSettings)> {
        self.config
            .subscriptions
            .iter()
            .filter(move |(_, s)| s.use_routing && s.rules_before_manual == before_manual)
    }

    /// При поиске часть групп скрыта, поэтому менять порядок нельзя.
    pub(crate) fn manual_neighbor(&self, below: bool) -> Option<&str> {
        if !self.can_edit_subscription() || !self.split_tunnel.search.trim().is_empty() {
            return None;
        }
        let (id, _) = if below {
            self.rule_providers(false).next()?
        } else {
            self.rule_providers(true).next_back()?
        };
        Some(id)
    }
}

/// Список, из которого пришло нажатие на заголовок подписки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionList {
    /// Профили подписки.
    Servers,
    /// Правила провайдера.
    Rules,
}

impl SubscriptionList {
    /// Состояние заголовка. При поиске и запрете сворачивания кнопки нет.
    pub(crate) fn fold(self, state: &State, id: &str) -> Option<bool> {
        let settings = state.config.subscriptions.get(id);
        let (search, collapsed) = match self {
            Self::Servers => (&state.servers.search, &state.servers.collapsed),
            Self::Rules => (&state.split_tunnel.search, &state.split_tunnel.collapsed),
        };
        if !search.trim().is_empty() || settings.is_some_and(|s| !s.allow_collapse) {
            return None;
        }
        Some(collapsed.contains(id))
    }

    pub(super) fn toggle(self, state: &mut State, id: String) {
        if self.fold(state, &id).is_none() {
            return;
        }
        let groups = match self {
            Self::Servers => &mut state.servers.collapsed,
            Self::Rules => &mut state.split_tunnel.collapsed,
        };
        if !groups.remove(&id) {
            groups.insert(id);
        }
    }
}

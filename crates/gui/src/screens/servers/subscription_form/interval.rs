//! Интервал задаётся одним выбором. Явное число имеет приоритет над ответом сервера.

use super::{Message, Select, Settings, changed};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Interval {
    Provider,
    Hours(u16),
}

impl Interval {
    pub(super) fn picker(s: &Settings, https: bool) -> Select<'_, Self, Message> {
        let provider = https.then_some(Self::Provider);
        let selected = provider
            .filter(|_| s.provider_interval)
            .unwrap_or(Self::Hours(s.interval_hours));
        let choices = provider.into_iter().chain((1..=168).map(Self::Hours));
        Select::new(choices, Some(selected), move |choice| choice.select(s))
    }

    pub(super) fn select(self, s: &Settings) -> Message {
        changed(s, |next| {
            next.provider_interval = self == Self::Provider;
            if let Self::Hours(hours) = self {
                next.interval_hours = hours;
            }
        })
    }
}

impl std::fmt::Display for Interval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Provider => f.write_str(crate::i18n::s().subscription_provider_interval),
            Self::Hours(hours) => hours.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::App;
    use crate::app::message::ServersMessage;

    #[test]
    fn choosing_hours_overrides_the_provider_and_survives_reopening() {
        let mut app = App::online_for_test();
        let id = String::from("https-test");
        app.state_mut()
            .config
            .set_subscription(id.clone(), Settings::default());
        for (choice, provider, hours) in [
            (Interval::Hours(6), false, 6),
            (Interval::Provider, true, 6),
            (Interval::Hours(168), false, 168),
            (Interval::Hours(1), false, 1),
        ] {
            let _ = app.update(Message::Servers(ServersMessage::SubscriptionOpen(Some(
                id.clone(),
            ))));
            let draft = app
                .state()
                .servers
                .subscription_editor
                .as_ref()
                .expect("draft");
            assert_eq!(draft.settings, app.state().config.subscriptions[&id]);
            let _ = app.update(choice.select(&draft.settings));
            let _ = app.update(Message::Servers(ServersMessage::SubscriptionSubmit));
            let saved = &app.state().config.subscriptions[&id];
            assert_eq!(
                (saved.provider_interval, saved.interval_hours),
                (provider, hours)
            );
            assert!(saved.auto_update);
        }
    }
}

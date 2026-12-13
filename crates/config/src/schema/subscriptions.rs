//! Обновление управляемых профилей в окне и терминале.

use std::collections::BTreeSet;

use super::RootConfig;
use super::profile::Profile;

impl RootConfig {
    /// Убирает только запрошенную группу. Проверку ссылок выполняет запись настроек.
    pub fn remove_subscription(&mut self, id: &str) {
        self.subscriptions.remove(id);
        self.profiles
            .retain(|p| p.subscription.as_deref() != Some(id));
        self.clear_missing_selection();
    }

    /// При запуске можно подключиться только к одной группе.
    pub fn set_subscription(&mut self, id: String, settings: super::SubscriptionSettings) {
        if settings.connect_on_open {
            for other in self.subscriptions.values_mut() {
                other.connect_on_open = false;
            }
        }
        self.subscriptions.insert(id, settings);
    }

    /// При обновлении поставщик не меняет порядок групп и личный маршрут по умолчанию.
    pub fn refresh_subscription_settings(
        &mut self,
        id: String,
        mut settings: super::SubscriptionSettings,
    ) {
        let current = self.subscriptions.get(&id);
        settings.rules_before_manual = current.is_some_and(|s| s.rules_before_manual);
        settings.fallback_override = current.and_then(|s| s.fallback_override);
        self.set_subscription(id, settings);
    }

    /// Адрес и редактор профиля скрыты настройками группы.
    pub fn hides_server(&self, profile: &Profile) -> bool {
        profile
            .subscription
            .as_ref()
            .and_then(|id| self.subscriptions.get(id))
            .is_some_and(|settings| settings.hide_servers)
    }

    /// При частичном обновлении сохраняет остальные страны и порядок профилей.
    pub fn merge_subscription(&mut self, added: Vec<Profile>, partial: bool) {
        if partial {
            for profile in added {
                if !profile.is_managed() {
                    continue;
                }
                if let Some(old) = self
                    .profiles
                    .iter_mut()
                    .find(|old| old.id == profile.id && old.subscription == profile.subscription)
                {
                    *old = profile;
                } else {
                    self.profiles.push(profile);
                }
            }
        } else {
            let first = self.profiles.first().map(|p| p.id.clone());
            let ids: BTreeSet<_> = added
                .iter()
                .filter_map(|p| p.subscription.as_ref())
                .collect();
            self.profiles
                .retain(|p| p.subscription.as_ref().is_none_or(|id| !ids.contains(id)));
            self.profiles.extend(added);
            if self.active_profile.is_none()
                && first.as_ref() != self.profiles.first().map(|p| &p.id)
            {
                self.active_profile = first;
            }
        }
        self.clear_missing_selection();
    }

    /// Снимает выбор только при исчезновении активного профиля.
    pub fn clear_missing_selection(&mut self) {
        if self
            .active_profile
            .as_ref()
            .is_some_and(|id| self.profile(id).is_none())
        {
            self.active_profile = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::outbound::RawOutbound;
    use crate::schema::routing::TunnelMode;
    use crate::schema::{SubscriptionRouting, SubscriptionSettings};

    fn managed(id: &str) -> Profile {
        let mut p = Profile::new(id, id, RawOutbound::new("wireguard", serde_json::json!({})));
        p.subscription = Some("a".to_owned());
        p
    }

    #[test]
    fn refresh_replaces_the_provider_default_but_keeps_local_routing_choices() {
        let mut config = RootConfig::default();
        let local = SubscriptionSettings {
            use_routing: true,
            rules_before_manual: true,
            fallback_override: Some(TunnelMode::Block),
            routing: Some(SubscriptionRouting::default()),
            ..Default::default()
        };
        config.set_subscription("a".into(), local.clone());
        let downloaded = SubscriptionSettings {
            use_routing: true,
            routing: Some(SubscriptionRouting {
                global_proxy: false,
                ..Default::default()
            }),
            ..Default::default()
        };
        config.refresh_subscription_settings("a".into(), downloaded);
        let stored = &config.subscriptions["a"];
        assert!(stored.rules_before_manual);
        assert_eq!(stored.fallback_override, Some(TunnelMode::Block));
        let routes = stored.routing.as_ref().unwrap();
        assert_eq!(routes.fallback_mode(), TunnelMode::Direct);

        config.refresh_subscription_settings("b".into(), local);
        let added = &config.subscriptions["b"];
        assert!(!added.rules_before_manual);
        assert_eq!(added.fallback_override, None);
    }

    #[test]
    fn rotating_the_first_group_preserves_the_implicit_selection() {
        let mut other = managed("other");
        other.subscription = Some("b".into());
        let mut config = RootConfig {
            profiles: vec![managed("de"), other],
            ..Default::default()
        };
        config.merge_subscription(vec![managed("de"), managed("nl")], false);
        assert_eq!(config.active().expect("active").id.as_str(), "de");
    }

    #[test]
    fn partial_refresh_preserves_order_other_locations_and_selection() {
        let mut config = RootConfig {
            profiles: vec![managed("nl"), managed("de")],
            active_profile: Some("nl".into()),
            ..Default::default()
        };
        let mut fresh = managed("nl");
        fresh.name = "new".into();
        config.merge_subscription(vec![fresh.clone()], true);
        assert_eq!(config.profiles, [fresh.clone(), managed("de")]);
        config.merge_subscription(vec![fresh], false);
        assert_eq!(config.active().expect("active").name, "new");
        assert!(config.active_profile.is_some());
        config.merge_subscription(vec![managed("us")], false);
        assert!(config.active_profile.is_none());
    }
}

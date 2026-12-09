//! Действие основной кнопки компактного окна.

use penguin_core::state::TunnelState;
use uikit::widgets::ButtonVariant;

/// Подпись и вид кнопки; в переходных состояниях она означает «прервать».
pub fn describe_button(tunnel: &TunnelState) -> (&'static str, ButtonVariant) {
    match tunnel {
        TunnelState::Connected { .. }
        | TunnelState::Connecting { .. }
        | TunnelState::Reconnecting { .. } => (crate::i18n::s().disconnect, ButtonVariant::Danger),

        TunnelState::Disconnecting => (crate::i18n::s().disconnect, ButtonVariant::Neutral),
        TunnelState::Disconnected | TunnelState::Failed { .. } => {
            (crate::i18n::s().connect, ButtonVariant::Primary)
        }
    }
}

/// Подпись и вид кнопки, пока служба не отвечает: подключаться не к кому, её надо запустить.
pub fn describe_service_button(starting: bool) -> (&'static str, ButtonVariant) {
    if starting {
        (crate::i18n::s().start_service, ButtonVariant::Neutral)
    } else {
        (crate::i18n::s().start_service, ButtonVariant::Primary)
    }
}

#[cfg(test)]
mod tests {
    use penguin_core::id::ProfileId;

    use super::*;

    #[test]
    fn busy_buttons_keep_action_labels() {
        assert_eq!(
            describe_service_button(true).0,
            crate::i18n::s().start_service
        );
        assert_eq!(
            describe_button(&TunnelState::Disconnecting).0,
            crate::i18n::s().disconnect
        );
    }

    #[test]
    fn the_button_offers_the_opposite_of_what_is_happening() {
        let (label, variant) = describe_button(&TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 0,
        });
        assert_eq!(label, crate::i18n::s().disconnect);
        assert_eq!(variant, ButtonVariant::Danger);

        let (label, variant) = describe_button(&TunnelState::Disconnected);
        assert_eq!(label, crate::i18n::s().connect);
        assert_eq!(variant, ButtonVariant::Primary);
    }

    #[test]
    fn after_a_failure_the_button_offers_to_try_again() {
        let (label, _) = describe_button(&TunnelState::Failed {
            reason: "не вышло".to_owned(),
        });
        assert_eq!(label, crate::i18n::s().connect);
    }

    #[test]
    fn without_the_service_the_button_starts_it() {
        assert_eq!(
            describe_service_button(false),
            (crate::i18n::s().start_service, ButtonVariant::Primary)
        );
        assert_eq!(describe_service_button(true).1, ButtonVariant::Neutral);
    }
}

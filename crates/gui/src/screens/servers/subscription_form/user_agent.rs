//! Прежние явные значения сохраняются, пока пользователь не выберет новый профиль.

use penguin_config::schema::SubscriptionUserAgent as Agent;
use uikit::Element;

use super::{Message, Select, Settings, changed};

fn choices() -> [(Option<Agent>, &'static str); 7] {
    [
        (None, crate::i18n::s().subscription_default_agent),
        (Some(Agent::SafariIos), "safari-ios"),
        (Some(Agent::SafariMacos), "safari-macos"),
        (Some(Agent::FirefoxWin), "firefox-win"),
        (Some(Agent::FirefoxLinux), "firefox-linux"),
        (Some(Agent::ChromeWin), "chrome-win"),
        (Some(Agent::ChromeAndroid), "chrome-android"),
    ]
}

pub(super) fn picker(s: &Settings) -> Element<'_, Message> {
    Select::keyed(choices(), Some(s.user_agent), move |choice| {
        changed(s, |next| next.user_agent = choice)
    })
    .placeholder(crate::i18n::s().subscription_saved_agent)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picker_offers_the_default_and_only_browser_platform_pairs() {
        let [default, browsers @ ..] = choices();
        assert_eq!(default.0, None);
        for (index, choice) in browsers.iter().enumerate() {
            assert_eq!(serde_json::to_value(choice.0).unwrap(), choice.1);
            assert!(!browsers[..index].contains(choice));
            assert!(matches!(
                choice.1.split_once('-'),
                Some(("safari" | "firefox" | "chrome", _))
            ));
        }
    }
}

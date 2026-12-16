//! Прежние явные значения сохраняются, пока пользователь не выберет новый профиль.

use penguin_config::schema::SubscriptionUserAgent as Agent;
use uikit::Element;

use super::{Message, Select, Settings, changed};

#[derive(Clone, Copy, PartialEq)]
struct Choice(Option<Agent>, &'static str);

impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.1)
    }
}

fn choices() -> [Choice; 7] {
    [
        Choice(None, crate::i18n::s().subscription_default_agent),
        Choice(Some(Agent::SafariIos), "safari-ios"),
        Choice(Some(Agent::SafariMacos), "safari-macos"),
        Choice(Some(Agent::FirefoxWin), "firefox-win"),
        Choice(Some(Agent::FirefoxLinux), "firefox-linux"),
        Choice(Some(Agent::ChromeWin), "chrome-win"),
        Choice(Some(Agent::ChromeAndroid), "chrome-android"),
    ]
}

pub(super) fn picker(s: &Settings) -> Element<'_, Message> {
    let options = choices();
    let selected = options.iter().find(|c| c.0 == s.user_agent).copied();
    Select::new(options, selected, move |choice| {
        changed(s, |next| next.user_agent = choice.0)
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

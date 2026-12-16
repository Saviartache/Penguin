//! Настройки приложения.
//!
//! Каждый переключатель уезжает демону сразу, без «Сохранить». Правила при этом
//! не уезжают: [`save`] берёт их из принятого демоном, иначе переключатель
//! сохранил бы набор, который правят на соседней вкладке.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use penguin_config::schema::app::{Language, LogLevel};
use penguin_config::schema::dns::DnsMode;
use penguin_config::schema::network::InboundConfig;
use penguin_core::dpi::{DpiStrategy, HttpCase};
use uikit::Task;

use crate::app::App;
use crate::app::message::{Message, SettingsMessage};
use crate::app::update::save;
use crate::forms::dpi::cycle_split;

pub(crate) const LANGUAGES: [Language; 2] = [Language::Ru, Language::En];
pub(crate) const DNS_MODES: [DnsMode; 3] = [DnsMode::FakeIp, DnsMode::Resolve, DnsMode::System];

/// Разбирает экран настроек.
pub fn handle(app: &mut App, message: SettingsMessage) -> Task<Message> {
    if !super::commands::can_save(app) {
        return Task::none();
    }
    let state = app.state_mut();
    if !matches!(message, SettingsMessage::ScrollDpiTtl(_)) {
        state.ttl_scroll = 0.0;
    }
    let config = &mut state.config;
    let dpi = &mut config.network.dpi;
    match message {
        SettingsMessage::Autostart(enabled) => {
            if let Err(error) = apply_autostart(enabled) {
                tracing::warn!(enabled, "автозапуск не изменён");
                app.state_mut()
                    .connection
                    .push_log(penguin_ipc::schema::LogLevel::Error, error.to_string());
                return Task::none();
            }
            tracing::info!(enabled, "автозапуск изменён");
            config.app.autostart = enabled;
        }
        SettingsMessage::Autoconnect(enabled) => config.app.autoconnect = enabled,
        SettingsMessage::KillSwitch(enabled) => config.network.kill_switch = enabled,
        SettingsMessage::AllowLan(enabled) => config.network.allow_lan = enabled,
        SettingsMessage::CaptureDefaultRoute(enabled) => {
            config.network.capture_default_route = enabled;
        }
        SettingsMessage::DpiEnabled(enabled) => dpi.enabled = enabled,
        SettingsMessage::DpiDirectOnly(enabled) => dpi.direct_only = enabled,
        SettingsMessage::DpiStrategy(step) => {
            use DpiStrategy::{Disorder, Multisplit, TlsRecord};
            dpi.strategy = step.select(dpi.strategy, &[Multisplit, Disorder, TlsRecord]);
        }
        SettingsMessage::DpiSplit(step) => dpi.split_pos = cycle_split(&dpi.split_pos, step),
        SettingsMessage::DpiDelay(step) => {
            dpi.delay_ms = step.index(Some(usize::from(dpi.delay_ms)), 101) as u16;
        }
        SettingsMessage::DpiTtl(step) => {
            let index = usize::from(dpi.ttl.saturating_sub(1));
            dpi.ttl = step.index(Some(index), 255) as u8 + 1;
        }
        SettingsMessage::ScrollDpiTtl(delta) => {
            if !dpi.enabled || dpi.strategy != DpiStrategy::Disorder {
                return Task::none();
            }
            let ttl = scroll_ttl(dpi.ttl, &mut state.ttl_scroll, delta);
            if ttl == dpi.ttl {
                return Task::none();
            }
            dpi.ttl = ttl;
        }
        SettingsMessage::DpiHttpCase(step) => {
            use HttpCase::{Both, Domain, Header, Preserve};
            dpi.http_case = step.select(dpi.http_case, &[Preserve, Header, Domain, Both]);
        }
        SettingsMessage::DnsHijack(enabled) => config.dns.hijack = enabled,
        SettingsMessage::VerboseLog(enabled) => config.app.log_level = log_level(enabled),
        SettingsMessage::CheckUpdates(enabled) => config.app.check_updates = enabled,
        SettingsMessage::Language(step) => {
            config.app.language = step.select(config.app.language, &LANGUAGES);
            crate::i18n::set_language(config.app.language);
            // Меню лотка собрано на прежнем языке.
            app.rebuild_tray();
        }
        SettingsMessage::Ipv6(enabled) => config.network.tun.ipv6_enabled = enabled,
        SettingsMessage::DnsMode(step) => {
            config.dns.mode = step.select(config.dns.mode, &DNS_MODES);
        }
        SettingsMessage::Socks(enabled) => config.network.socks = inbound(enabled, SOCKS_LISTEN),
        SettingsMessage::Http(enabled) => config.network.http = inbound(enabled, HTTP_LISTEN),
        #[cfg(target_os = "macos")]
        SettingsMessage::DockIcon(enabled) => {
            config.app.dock_icon = enabled;
            app.sync_dock();
        }
    }
    save(app)
}

/// Адрес SOCKS5, если включают из окна.
pub(crate) const SOCKS_LISTEN: SocketAddr = local(1080);

/// Адрес HTTP-прокси, если включают из окна.
pub(crate) const HTTP_LISTEN: SocketAddr = local(8080);

const fn local(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Прокси на loopback без пароля; выключение забывает и адрес, заданный в файле.
fn inbound(enabled: bool, listen: SocketAddr) -> Option<InboundConfig> {
    enabled.then_some(InboundConfig { listen, auth: None })
}

/// Инерция трекпада не должна перебрасывать значение с одного края на другой.
fn scroll_ttl(ttl: u8, remainder: &mut f32, delta: f32) -> u8 {
    if !delta.is_finite() || delta == 0.0 {
        return ttl;
    }
    if remainder.signum() != delta.signum() {
        *remainder = 0.0;
    }
    let total = *remainder + delta;
    let next = (f32::from(ttl) + total.trunc()).clamp(1.0, 255.0) as u8;
    *remainder = if (next == 1 && delta < 0.0) || (next == 255 && delta > 0.0) {
        0.0
    } else {
        total.fract()
    };
    next
}

/// Уровень журнала под переключателем: `debug` или `info`; `trace` ставят руками
/// в файле.
fn log_level(verbose: bool) -> LogLevel {
    if verbose {
        LogLevel::Debug
    } else {
        LogLevel::Info
    }
}

/// ОС должна принять изменение до записи настройки.
fn apply_autostart(enabled: bool) -> penguin_platform::PlatformResult<()> {
    if enabled {
        penguin_platform::autostart::enable(&std::env::current_exe()?)
    } else {
        penguin_platform::autostart::disable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forms::step::Step;

    #[test]
    fn toggles_reach_the_config_and_are_saved_at_once() {
        let mut app = App::online_for_test();

        let _ = handle(&mut app, SettingsMessage::KillSwitch(false));
        assert!(!app.state().config.network.kill_switch);
        assert!(!app.state().saved.network.kill_switch, "не уехало демону");

        let _ = handle(&mut app, SettingsMessage::AllowLan(false));
        assert!(!app.state().saved.network.allow_lan);

        let _ = handle(&mut app, SettingsMessage::Autoconnect(true));
        assert!(app.state().saved.app.autoconnect);

        let _ = handle(&mut app, SettingsMessage::CaptureDefaultRoute(false));
        assert!(!app.state().saved.network.capture_default_route);

        let _ = handle(&mut app, SettingsMessage::DnsHijack(false));
        assert!(!app.state().saved.dns.hijack);

        let _ = handle(&mut app, SettingsMessage::VerboseLog(true));
        assert_eq!(app.state().saved.app.log_level, LogLevel::Debug);

        let _ = handle(&mut app, SettingsMessage::Ipv6(true));
        assert!(app.state().saved.network.tun.ipv6_enabled);

        let _ = handle(&mut app, SettingsMessage::DnsMode(Step::Next));
        assert_eq!(app.state().saved.dns.mode, DnsMode::Resolve);

        assert!(
            !app.state().dirty,
            "сохранять больше нечего — и предлагать нечего"
        );
    }

    #[test]
    fn right_click_wraps_and_left_click_undoes_it() {
        let mut app = App::online_for_test();
        let dpi = &mut app.state_mut().config.network.dpi;
        dpi.enabled = true;
        dpi.ttl = 1;
        let original = app.state().config.clone();
        let choices = [
            SettingsMessage::DnsMode,
            SettingsMessage::DpiSplit,
            SettingsMessage::DpiDelay,
            SettingsMessage::DpiStrategy,
            SettingsMessage::DpiHttpCase,
        ];
        for choice in choices {
            let _ = handle(&mut app, choice(Step::Previous));
        }
        let config = &app.state().saved;
        assert_eq!(config.dns.mode, DnsMode::System);
        assert_eq!(config.network.dpi.strategy, DpiStrategy::TlsRecord);
        assert_eq!(config.network.dpi.split_pos, ["1", "sld+2", "midsld-1"]);
        assert_eq!(config.network.dpi.delay_ms, 100);
        assert_eq!(config.network.dpi.http_case, HttpCase::Both);
        for choice in choices {
            let _ = handle(&mut app, choice(Step::Next));
        }
        assert_eq!(app.state().saved, original);
        let _ = handle(&mut app, SettingsMessage::DpiStrategy(Step::Next));
        let _ = handle(&mut app, SettingsMessage::DpiTtl(Step::Previous));
        assert_eq!(app.state().saved.network.dpi.ttl, 255);
        let _ = handle(&mut app, SettingsMessage::DpiTtl(Step::Next));
        assert_eq!(app.state().saved.network.dpi.ttl, 1);
    }

    #[test]
    fn ttl_scroll_accumulates_fractions_and_never_wraps_or_saves_a_no_op() {
        let mut app = App::online_for_test();
        let dpi = &mut app.state_mut().config.network.dpi;
        dpi.enabled = true;
        dpi.strategy = DpiStrategy::Disorder;
        for delta in [0.0, f32::NAN, f32::INFINITY, 0.5] {
            let _ = handle(&mut app, SettingsMessage::ScrollDpiTtl(delta));
            assert!(app.state().writing.is_none());
        }
        for (delta, expected) in [(0.5, 4), (5.0, 9), (-10.0, 1), (300.0, 255)] {
            let _ = handle(&mut app, SettingsMessage::ScrollDpiTtl(delta));
            assert_eq!(app.state().saved.network.dpi.ttl, expected);
        }
        app.state_mut().writing = None;
        let _ = handle(&mut app, SettingsMessage::ScrollDpiTtl(5.0));
        assert!(app.state().writing.is_none());
        app.state_mut().config.network.dpi.enabled = false;
        let _ = handle(&mut app, SettingsMessage::ScrollDpiTtl(-5.0));
        assert_eq!(app.state().config.network.dpi.ttl, 255);
        assert!(app.state().writing.is_none());
    }

    #[test]
    fn repeated_dpi_clicks_cycle_through_every_value_and_save_the_last_click() {
        use penguin_core::dpi::DpiStrategy::{Disorder, Multisplit, TlsRecord};

        let mut app = App::online_for_test();
        let _ = handle(&mut app, SettingsMessage::DpiEnabled(true));
        for expected in [Disorder, TlsRecord, Multisplit] {
            let _ = handle(&mut app, SettingsMessage::DpiStrategy(Step::Next));
            assert_eq!(app.state().saved.network.dpi.strategy, expected);
        }
        let _ = handle(&mut app, SettingsMessage::DpiStrategy(Step::Next));
        for expected in (1..=100).chain([0]) {
            let _ = handle(&mut app, SettingsMessage::DpiDelay(Step::Next));
            assert_eq!(app.state().saved.network.dpi.delay_ms, expected);
        }
        for expected in (4..=u8::MAX).chain(1..=3) {
            let _ = handle(&mut app, SettingsMessage::DpiTtl(Step::Next));
            assert_eq!(app.state().saved.network.dpi.ttl, expected);
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..12 {
            let _ = handle(&mut app, SettingsMessage::DpiSplit(Step::Next));
            let dpi = &app.state().saved.network.dpi;
            assert!(seen.insert(dpi.split_pos.clone()));
            dpi.validate().expect("допустимые параметры");
        }
        assert!(app.state().saved.network.dpi.split_pos.is_empty());
        assert_eq!(
            app.state().saved.network.dpi,
            app.state().config.network.dpi
        );
    }

    #[test]
    fn dpi_choices_save_immediately_without_changing_custom_positions_or_profiles() {
        let mut app = App::online_for_test();
        app.state_mut().config.network.dpi.split_pos = vec!["sni+2".to_owned()];
        app.state_mut().config.network.dpi.delay_ms = 4;
        app.state_mut().config.network.dpi.ttl = 6;
        for message in [
            SettingsMessage::DpiEnabled(true),
            SettingsMessage::DpiDirectOnly(true),
            SettingsMessage::DpiStrategy(Step::Next),
            SettingsMessage::DpiDelay(Step::Next),
            SettingsMessage::DpiTtl(Step::Next),
            SettingsMessage::DpiEnabled(false),
        ] {
            let _ = handle(&mut app, message);
            assert_eq!(
                app.state().config.network.dpi,
                app.state().saved.network.dpi
            );
            penguin_config::validate::validate(&app.state().saved).expect("допустимые настройки");
        }
        let saved = &app.state().saved.network.dpi;
        assert!(!saved.enabled && saved.direct_only);
        assert_eq!(saved.split_pos, ["sni+2"]);
        assert_eq!(saved.strategy, penguin_core::dpi::DpiStrategy::Disorder);
        assert_eq!(saved.delay_ms, 5);
        assert_eq!(saved.ttl, 7);
        assert!(app.state().saved.profiles.is_empty());
        let _ = handle(&mut app, SettingsMessage::DpiSplit(Step::Next));
        assert!(app.state().saved.network.dpi.split_pos.is_empty());
    }

    #[test]
    fn direct_http_case_changes_are_opt_in_and_saved_independently() {
        use penguin_core::dpi::HttpCase::{Both, Domain, Header, Preserve};

        let mut app = App::online_for_test();
        let _ = handle(&mut app, SettingsMessage::DpiEnabled(true));
        let mut expected = app.state().saved.network.dpi.clone();
        assert_eq!(expected.http_case, Preserve);
        for case in [Header, Domain, Both, Preserve] {
            let _ = handle(&mut app, SettingsMessage::DpiHttpCase(Step::Next));
            expected.http_case = case;
            assert_eq!(app.state().saved.network.dpi, expected);
            assert_eq!(app.state().config.network.dpi, expected);
        }
    }

    #[test]
    fn local_proxies_listen_on_loopback_and_pass_validation() {
        let mut app = App::online_for_test();

        let _ = handle(&mut app, SettingsMessage::Socks(true));
        let _ = handle(&mut app, SettingsMessage::Http(true));
        let saved = &app.state().saved;
        assert_eq!(
            saved.network.socks.as_ref().map(|i| i.listen),
            Some(SOCKS_LISTEN)
        );
        assert_eq!(
            saved.network.http.as_ref().map(|i| i.listen),
            Some(HTTP_LISTEN)
        );
        assert!(SOCKS_LISTEN.ip().is_loopback() && HTTP_LISTEN.ip().is_loopback());
        penguin_config::validate::validate(saved)
            .expect("включённые из окна прокси проходят проверку");

        let _ = handle(&mut app, SettingsMessage::Socks(false));
        assert!(app.state().saved.network.socks.is_none());
    }

    #[test]
    fn choices_cycle_through_every_value() {
        for step in [Step::Next, Step::Previous] {
            let mut mode = DnsMode::FakeIp;
            for _ in 0..3 {
                mode = step.select(mode, &DNS_MODES);
            }
            assert_eq!(mode, DnsMode::FakeIp);
            assert_eq!(step.select(Language::Ru, &LANGUAGES), Language::En);
            assert_eq!(step.select(Language::En, &LANGUAGES), Language::Ru);
        }
    }

    #[test]
    fn a_toggle_does_not_save_rules_the_user_is_still_editing() {
        let mut app = App::online_for_test();
        app.state_mut().config.routing.mode = penguin_config::schema::routing::TunnelMode::Direct;
        app.state_mut().dirty = true;

        let _ = handle(&mut app, SettingsMessage::AllowLan(false));

        assert_eq!(
            app.state().saved.routing.mode,
            penguin_config::schema::routing::TunnelMode::default(),
            "неподтверждённое правило уехало демону"
        );
        assert!(app.state().dirty, "правило всё ещё ждёт «Сохранить»");
    }
}

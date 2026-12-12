//! Профили: список, добавление, проверка задержки.

use std::sync::Arc;
use std::time::Duration;

use penguin_core::address::SocketAddress;
use penguin_core::id::{OutboundId, ProfileId};
use penguin_engine::Engine;
use penguin_ipc::schema::{ProbeResult, Response};
use penguin_proto::probe;

/// Отдаёт настройки.
pub(super) fn get_config(engine: &Arc<Engine>) -> Response {
    Response::Config(Box::new((*engine.config()).clone()))
}

/// Сначала сборка правил, затем запись и публикация.
pub(super) fn set_config(
    engine: &Arc<Engine>,
    store: &penguin_config::ConfigStore,
    config: penguin_config::RootConfig,
) -> Response {
    let update = match engine.prepare_reload(config) {
        Ok(update) => update,
        Err(err) => {
            tracing::warn!(stage = "compile", "правила отклонены");
            return Response::error(err, true);
        }
    };
    if let Err(err) = store.save(update.config()) {
        tracing::error!(stage = "persist", "настройки не записаны");
        return Response::error(err, true);
    }
    let level = update.config().app.log_level;
    update.apply();
    crate::logging::set_level(level);
    Response::Ok
}

/// Сколько ждать ответа при проверке.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Сколько всего на один профиль: рукопожатие и замер.
const PROBE_DEADLINE: Duration = Duration::from_secs(10);

/// Через I2P ответ идёт секундами: поток до outproxy и дальше до цели.
const I2P_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const I2P_PROBE_DEADLINE: Duration = Duration::from_secs(40);

const NO_ANSWER: &str = "сервер не ответил";

const NOT_CONNECTED_I2P: &str = "задержка I2P меряется после подключения";

/// Проверяет задержку до профилей.
///
/// Через сам протокол, а не `ping`: ICMP может ходить, пока QUIC режется.
pub(super) async fn probe_profiles(engine: &Arc<Engine>, profile: Option<ProfileId>) -> Response {
    let config = engine.config();
    let profiles: Vec<_> = match &profile {
        Some(id) => config.profile(id).into_iter().collect(),
        None => config.profiles.iter().collect(),
    };

    if profiles.is_empty() {
        return Response::error("нет профилей для проверки", true);
    }

    let mut results = Vec::with_capacity(profiles.len());
    for profile in profiles {
        results.push(probe_one(engine, profile).await);
    }
    Response::Probes { results }
}

/// Проверяет один профиль.
async fn probe_one(
    engine: &Arc<Engine>,
    profile: &penguin_config::schema::profile::Profile,
) -> ProbeResult {
    let name = profile.id.to_string();

    // Сначала без сети: ошибка настроек видна мгновенно
    if let Err(err) = engine.outbounds().validate(profile) {
        return failed(name, err.to_string());
    }

    let id = OutboundId::from(profile.id.clone());
    let was_pooled = engine.outbounds().get(&id).is_some();

    // i2pd поднимается только с тоннелем: без него замерять нечего.
    let slow = engine.uses_i2pd(profile);
    if slow && !was_pooled {
        return failed(name, NOT_CONNECTED_I2P.to_owned());
    }
    let (timeout, deadline) = if slow {
        (I2P_PROBE_TIMEOUT, I2P_PROBE_DEADLINE)
    } else {
        (PROBE_TIMEOUT, PROBE_DEADLINE)
    };

    let outcome = within(deadline, measure(engine, profile, timeout)).await;

    // Направление, поднятое ради замера, не копится в пуле
    if !was_pooled {
        engine.release_probe(&profile.id).await;
    }

    match outcome {
        Ok(millis) => ProbeResult {
            profile: name,
            rtt_millis: Some(millis),
            error: None,
        },
        Err(message) => failed(name, message),
    }
}

fn failed(profile: String, message: String) -> ProbeResult {
    ProbeResult {
        profile,
        rtt_millis: None,
        error: Some(message),
    }
}

/// Не даёт зависшему подключению держать очередь.
async fn within(
    deadline: Duration,
    work: impl Future<Output = Result<u32, String>>,
) -> Result<u32, String> {
    tokio::time::timeout(deadline, work)
        .await
        .unwrap_or_else(|_| Err(NO_ANSWER.to_owned()))
}

/// Подключается (если надо) и меряет задержку.
async fn measure(
    engine: &Arc<Engine>,
    profile: &penguin_config::schema::profile::Profile,
    timeout: Duration,
) -> Result<u32, String> {
    let outbound = engine
        .outbounds()
        .get_or_connect(profile)
        .await
        .map_err(|err| err.to_string())?;

    let target: SocketAddress = probe::PROBE_TARGET
        .parse()
        .unwrap_or_else(|_| SocketAddress::domain("cp.cloudflare.com", 80));

    match probe::probe(outbound.as_ref(), &target, timeout).await {
        probe::ProbeResult::Alive(rtt) => Ok(rtt.millis),
        probe::ProbeResult::Timeout => Err(NO_ANSWER.to_owned()),
        probe::ProbeResult::Rejected(message) => Err(message),
    }
}

#[cfg(test)]
mod tests {
    use penguin_config::RootConfig;

    use super::*;

    fn engine() -> Arc<Engine> {
        Engine::new(RootConfig::default()).expect("движок собирается")
    }

    /// Настоящее хранилище во временном каталоге.
    fn store() -> (tempfile::TempDir, penguin_config::ConfigStore) {
        let dir = tempfile::tempdir().expect("каталог");
        let store = penguin_config::ConfigStore::new(penguin_config::Paths::rooted(dir.path()));
        (dir, store)
    }

    #[test]
    fn config_comes_back_whole() {
        let Response::Config(config) = get_config(&engine()) else {
            panic!("не тот ответ")
        };
        assert_eq!(config.version, penguin_config::SCHEMA_VERSION);
    }

    #[test]
    fn broken_config_is_refused_before_applying() {
        let engine = engine();
        let mut config = RootConfig::default();
        config.network.tun.mtu = 9000;

        let (_dir, store) = store();
        assert!(set_config(&engine, &store, config).is_error());
        assert!(
            !store.paths().config_file().exists(),
            "негодные настройки всё-таки записались"
        );
    }

    #[test]
    fn a_rule_rejected_by_the_router_never_replaces_the_saved_settings() {
        let engine = engine();
        let (_dir, store) = store();
        let original = RootConfig::default();
        store.save(&original).expect("previous settings");
        let mut invalid = original.clone();
        invalid.routing.rules = serde_json::from_value(serde_json::json!([
            { "id": "bad", "when": { "dest_ip": ["invalid CIDR"] }, "action": "block" }
        ]))
        .expect("rule");
        assert!(set_config(&engine, &store, invalid).is_error());
        assert_eq!(*engine.config(), original);
        assert_eq!(store.load().expect("previous settings"), original);
    }

    #[test]
    fn failed_write_keeps_live_rules_unchanged() {
        let engine = engine();
        let temp = tempfile::tempdir().expect("directory");
        let blocked = temp.path().join("not-a-directory");
        std::fs::write(&blocked, "obstruction").expect("file");
        let store = penguin_config::ConfigStore::new(penguin_config::Paths::rooted(blocked));
        let mut changed = RootConfig::default();
        changed.routing.mode = penguin_config::schema::routing::TunnelMode::Block;
        assert!(set_config(&engine, &store, changed).is_error());
        assert_eq!(engine.router().mode(), RootConfig::default().routing.mode);
        assert_eq!(*engine.config(), RootConfig::default());
    }

    #[test]
    fn good_config_is_accepted() {
        let (_dir, store) = store();
        assert!(!set_config(&engine(), &store, RootConfig::default()).is_error());
    }

    #[test]
    fn accepted_settings_reach_the_disk() {
        let (_dir, store) = store();
        let mut config = RootConfig::default();
        config.network.kill_switch = false;

        assert!(!set_config(&engine(), &store, config).is_error());

        let back = store.load().expect("записанное читается");
        assert!(!back.network.kill_switch, "правка не дошла до файла");
    }

    #[tokio::test]
    async fn probing_without_profiles_says_so() {
        assert!(probe_profiles(&engine(), None).await.is_error());
    }

    // До подключения i2pd не запущен: замер упёрся бы в закрытый порт.
    #[cfg(feature = "i2p")]
    #[tokio::test]
    async fn i2p_is_not_probed_before_it_is_connected() {
        let profile = penguin_config::schema::profile::Profile::new(
            "i2p",
            "I2P",
            penguin_config::schema::outbound::RawOutbound::new("i2p", serde_json::json!({})),
        );
        let result = probe_one(&engine(), &profile).await;
        assert_eq!(result.rtt_millis, None);
        assert_eq!(result.error.as_deref(), Some(NOT_CONNECTED_I2P));
    }

    #[tokio::test]
    async fn a_hung_connection_gives_up_at_the_deadline() {
        let outcome = within(Duration::from_millis(20), std::future::pending()).await;
        assert_eq!(outcome, Err(NO_ANSWER.to_owned()));
    }

    #[tokio::test]
    async fn work_within_the_deadline_keeps_its_result() {
        let outcome = within(Duration::from_secs(1), async { Ok(7) }).await;
        assert_eq!(outcome, Ok(7));
    }

    #[test]
    fn probe_target_parses() {
        assert!(probe::PROBE_TARGET.parse::<SocketAddress>().is_ok());
    }
}

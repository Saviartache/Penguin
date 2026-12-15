//! Реальный цикл сеанса с виртуальными часами и управляемым отказом транспорта.

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use penguin_config::schema::outbound::RawOutbound;
use tokio::time::{sleep, timeout};

use super::*;
use crate::outbounds::tests::{Mortal, managed, mortal_pool};
use crate::pipeline::recovery::Recovery;

async fn connected() -> (Arc<Engine>, Arc<Mortal>, Arc<Recovery>) {
    let direct = Profile::new(
        "other",
        "Other",
        RawOutbound::new("direct", serde_json::json!({})),
    );
    let mut engine = Engine::new(RootConfig {
        profiles: vec![managed(), direct],
        ..Default::default()
    })
    .unwrap();
    let (pool, factory) = mortal_pool();
    Arc::get_mut(&mut engine).unwrap().outbounds = Arc::new(pool);
    engine.connect(None).await.unwrap();
    let recovery = Arc::clone(engine.session.lock().await.as_ref().unwrap().recovery());
    tokio::task::yield_now().await;
    (engine, factory, recovery)
}

#[tokio::test(start_paused = true)]
async fn dead_transport_retries_through_a_long_outage_and_recovers_twice() {
    let (engine, factory, _) = connected().await;
    for _ in 0..2 {
        let old = engine.outbounds.get(&"home".into()).unwrap();
        let builds = factory.builds.load(SeqCst);
        factory.offline.store(true, SeqCst);
        factory.alive.store(false, SeqCst);
        sleep(Duration::from_secs(90)).await;
        let retries = factory.builds.load(SeqCst) - builds;
        assert!((6..=9).contains(&retries), "попыток за 90 с: {retries}");
        assert!(engine.outbounds.is_current(&old));
        factory.offline.store(false, SeqCst);
        sleep(Duration::from_secs(31)).await;
        assert!(!engine.outbounds.is_current(&old));
        assert!(engine.outbounds.get(&old.id()).unwrap().is_alive());
        assert_eq!(factory.builds.load(SeqCst), builds + retries + 1);
        assert_eq!(engine.state().profile(), Some(&"home".into()));
    }
    engine.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn concurrent_requests_share_one_retry_schedule_during_an_outage() {
    let (engine, factory, recovery) = connected().await;
    let old = engine.outbounds.get(&"home".into()).unwrap();
    factory.alive.store(false, SeqCst);
    factory.offline.store(true, SeqCst);
    let open = || recovery.live(&engine.outbounds, Arc::clone(&old));
    let (a, b, c, ()) = tokio::join!(open(), open(), open(), async {
        sleep(Duration::from_millis(500)).await;
        assert_eq!(factory.builds.load(SeqCst), 2);
        factory.offline.store(false, SeqCst);
    });
    for current in [a, b, c] {
        let new = current.unwrap();
        assert!(!Arc::ptr_eq(&old, &new));
        assert!(engine.outbounds.is_current(&new));
    }
    assert_eq!(factory.builds.load(SeqCst), 3);
    engine.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn restoration_survives_reload_without_changing_the_connected_profile() {
    let (engine, factory, recovery) = connected().await;
    factory.hang.store(true, SeqCst);
    recovery.network_restored.notify_one();
    tokio::task::yield_now().await;
    assert_eq!(factory.builds.load(SeqCst), 2);
    let mut config = (*engine.config()).clone();
    config.active_profile = Some("other".into());
    factory.hang.store(false, SeqCst);
    engine.reload(config).unwrap();
    sleep(Duration::from_secs(1)).await;
    assert_eq!(factory.builds.load(SeqCst), 3);
    assert_eq!(engine.router.active(), OutboundId::from("home"));
    engine.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn stop_or_switch_cancels_the_handshake_and_discards_late_signals() {
    for switch in [false, true] {
        let (engine, factory, recovery) = connected().await;
        factory.hang.store(true, SeqCst);
        recovery.network_restored.notify_one();
        sleep(Duration::from_secs(1)).await;
        assert_eq!(factory.builds.load(SeqCst), 2);
        timeout(Duration::from_secs(1), async {
            if switch {
                engine.connect(Some("other".into())).await.unwrap();
            } else {
                engine.disconnect().await.unwrap();
            }
        })
        .await
        .expect("остановка не ждёт ответа сервера");
        recovery.network_restored.notify_one();
        sleep(Duration::from_secs(120)).await;
        assert_eq!(factory.builds.load(SeqCst), 2);
        assert!(engine.outbounds.get(&"home".into()).is_none());
        assert_eq!(engine.state().is_active(), switch);
        engine.disconnect().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn one_failed_handshake_does_not_trigger_subscription_refresh() {
    let (engine, factory, recovery) = connected().await;
    let mut config = (*engine.config()).clone();
    config.set_subscription("https-a".into(), Default::default());
    engine.reload(config).unwrap();
    factory.offline.store(true, SeqCst);
    recovery.network_restored.notify_one();
    sleep(Duration::from_millis(500)).await;
    assert_eq!(factory.builds.load(SeqCst), 2);
    assert!(!recovery.stalled());
    sleep(Duration::from_secs(1)).await;
    assert!(recovery.stalled());
    factory.offline.store(false, SeqCst);
    sleep(Duration::from_secs(2)).await;
    assert!(!recovery.stalled());
    assert!(!recovery.refresh_routes.load(SeqCst));
    engine.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn rejected_credentials_are_not_retried() {
    let (engine, factory, recovery) = connected().await;
    factory.rejected.store(true, SeqCst);
    recovery.network_restored.notify_one();
    sleep(Duration::from_secs(120)).await;
    assert_eq!(factory.builds.load(SeqCst), 2);
    engine.disconnect().await.unwrap();
}

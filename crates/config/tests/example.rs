//! Проверка конфигурации с профилем и правилами маршрутизации.

#![allow(clippy::expect_used)] // Паника в тесте — это провал

use std::path::Path;

use penguin_config::{ConfigStore, RootConfig, SCHEMA_VERSION};

fn example() -> RootConfig {
    let raw = include_str!("fixtures/routing.toml");
    ConfigStore::parse(raw, Path::new("routing.toml")).expect("образец разбирается")
}

#[test]
fn example_uses_the_current_schema() {
    let config = example();
    assert_eq!(
        config.version, SCHEMA_VERSION,
        "образец от другой версии схемы"
    );
}

#[test]
fn example_is_valid() {
    penguin_config::validate::validate(&example()).expect("образец проходит проверку");
}

#[test]
fn example_has_an_active_profile_and_rules() {
    let config = example();

    assert!(!config.profiles.is_empty(), "нет ни одного профиля");
    assert!(!config.routing.rules.is_empty(), "нет ни одного правила");
    assert!(config.active().is_some(), "не понять, куда подключаться");
}

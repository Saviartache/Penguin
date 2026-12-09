//! Запросы SCM и systemd не требуют снятия.

/// Сохраняет единый путь останова для всех платформ.
pub fn withdraw() -> crate::PlatformResult<()> {
    Ok(())
}

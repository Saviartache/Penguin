//! Формат SID пользователя перед подстановкой в дескриптор Windows.

/// Принимает только канонические SID локальных, доменных и Entra ID учётных записей.
pub fn valid_controller_sid(sid: &str) -> bool {
    let Some(tail) = sid
        .strip_prefix("S-1-5-21-")
        .or_else(|| sid.strip_prefix("S-1-12-1-"))
    else {
        return false;
    };
    let mut parts = tail.split('-');
    (0..4).all(|_| {
        parts.next().is_some_and(|part| {
            part.len() <= 10
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        })
    }) && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_sid_is_a_single_sddl_field() {
        assert!(valid_controller_sid("S-1-5-21-1-2-3-1001"));
        assert!(valid_controller_sid("S-1-12-1-0-2-4294967295-9"));
        for invalid in [
            "IU",
            "S-1-1-0",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1-5",
            "S-1-5-21-1-2-3-+1",
            "S-1-5-21-1-2-3-01",
            "S-1-5-21-1-2-3-4294967296",
            "S-1-5-21-1-2-3-1)(A;;GA;;;WD",
            "S-1-5-21-1-2-3-1\0",
        ] {
            assert!(!valid_controller_sid(invalid), "{invalid:?}");
        }
    }
}

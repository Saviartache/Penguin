//! Права на управление службой в SCM.

use crate::error::{PlatformError, PlatformResult};

pub(super) fn descriptor(controller: Option<&str>) -> PlatformResult<String> {
    let mut acl = String::from("D:(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = controller {
        if !penguin_core::identity::valid_controller_sid(sid) {
            return Err(PlatformError::Service("неверный SID контроллера".into()));
        }
        // QUERY_CONFIG, QUERY_STATUS, START.
        acl.push_str(&format!("(A;;CCLCRP;;;{sid})"));
    }
    Ok(acl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_desktop_user_may_start_but_not_stop_or_reconfigure() {
        let sid = "S-1-5-21-1-2-3-1001";
        let acl = descriptor(Some(sid)).expect("валидный SID");
        let user = acl.split(')').find(|ace| ace.ends_with(sid)).unwrap();
        assert!(user.contains("RP"), "{user}");
        for right in ["WP", "DC", "WD", "WO", "SD", "GA"] {
            assert!(!user.contains(right), "{right} в {user}");
        }
        assert!(!acl.contains(";;;IU"));
    }

    #[test]
    fn no_controller_or_an_injected_ace_grants_no_desktop_access() {
        assert!(!descriptor(None).unwrap().contains("RP"));
        assert!(descriptor(Some("S-1-5-21-1-2-3-1001)(A;;GA;;;WD")).is_err());
    }
}

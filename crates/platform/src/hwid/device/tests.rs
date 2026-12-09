use super::*;

const HWID: &str = "0123456789abcdef";

#[test]
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn subscription_uses_a_stable_alias_instead_of_the_machine_model() {
    let (model, _) = details(HWID);
    let prefix = match std::env::consts::OS {
        "macos" => "Pingwin-Mac-",
        "windows" => "Pingwin-Win-",
        _ => "Pingwin-Linux-",
    };
    let suffix = model.strip_prefix(prefix).expect("Pingwin alias");
    assert_eq!(suffix.len(), 8);
    assert!(suffix.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_eq!(model, details(HWID).0);
}

#[test]
fn alias_depends_on_device_platform_and_os_version() {
    let mac = alias("Mac", HWID, "27.2.1");
    assert_eq!(mac, "Pingwin-Mac-YGFOZJ7Y");
    assert_ne!(mac, alias("Mac", "1123456789abcdef", "27.2.1"));
    assert_ne!(mac, alias("Mac", HWID, "27.2.2"));
    assert_eq!(alias("Win", HWID, "11"), "Pingwin-Win-TGQUTKSX");
    assert_eq!(alias("Linux", HWID, "13"), "Pingwin-Linux-3MM6WMTF");
    assert!(!alias("Linux", HWID, "\r\n").contains(['\r', '\n']));
}

#[test]
fn linux_uses_version_id_then_kernel_even_without_a_distro_name() {
    let release =
        "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=13\n";
    let model = alias("Linux", HWID, "13");
    assert_eq!(
        linux_details(HWID, release, || panic!("kernel not needed")),
        (model.clone(), "Debian GNU/Linux 13".into())
    );
    assert_eq!(
        linux_details(HWID, "VERSION_ID='13'", || String::from("6.8")),
        (model, "13".into())
    );
    assert_eq!(
        linux_details(HWID, "NAME=Fedora", || String::from("6.8\n")),
        (alias("Linux", HWID, "6.8"), "Fedora".into())
    );
    assert_eq!(
        linux_details(HWID, "", String::new),
        (alias("Linux", HWID, ""), String::new())
    );
}

#[test]
fn windows_salt_changes_only_on_a_major_upgrade() {
    assert_eq!(windows_salt(10240, "1507"), "10");
    assert_eq!(windows_salt(21999, "22H2"), "10");
    assert_eq!(windows_salt(22000, "21H2"), "11");
    assert_eq!(windows_salt(26100, "24H2"), "11");
    assert_eq!(windows_salt(0, "unknown"), "unknown");
}

#[test]
fn device_headers_are_bounded_and_cannot_inject_another_field() {
    assert_eq!(header("  Ubuntu 24.04 "), "Ubuntu 24.04");
    assert!(header("Linux\rx-hwid: other").is_empty());
    assert!(header(&"x".repeat(129)).is_empty());
}

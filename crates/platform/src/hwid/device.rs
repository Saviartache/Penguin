//! Метаданные HWID для запроса подписки.

/// Данные устройства для запроса подписки с привязкой к компьютеру.
pub struct SubscriptionDevice {
    /// Стабильный идентификатор устройства.
    pub hwid: String,
    /// Модель компьютера или название системы.
    pub model: String,
    /// Версия системы, если её удалось определить.
    pub os_version: String,
}

/// Читает данные, которые Koala Clash передаёт вместе с HWID.
pub fn subscription_device() -> std::io::Result<SubscriptionDevice> {
    let hwid = super::subscription_hwid()?;
    let (model, os_version) = details();
    Ok(SubscriptionDevice {
        hwid,
        model: header(&model).to_owned(),
        os_version: header(&os_version).to_owned(),
    })
}

fn header(value: &str) -> &str {
    let value = value.trim();
    if value.len() > 128 || !value.is_ascii() || value.contains(char::is_control) {
        return "";
    }
    value
}

#[cfg(target_os = "macos")]
fn details() -> (String, String) {
    let model = sysctl(c"hw.model");
    let chip = sysctl(c"machdep.cpu.brand_string");
    let version = sysctl(c"kern.osproductversion");
    let version = if version.is_empty() {
        sysctl(c"kern.osrelease")
    } else {
        version
    };
    (mac_model(&model, &chip), version)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code, reason = "чтение строковых параметров macOS")]
fn sysctl(name: &std::ffi::CStr) -> String {
    let mut bytes = [0u8; 256];
    let mut size = bytes.len();
    // SAFETY: name завершён нулём, выходной буфер ограничен size, записи в ядро нет.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return String::new();
    }
    std::ffi::CStr::from_bytes_until_nul(&bytes)
        .ok()
        .and_then(|s| s.to_str().ok())
        .unwrap_or_default()
        .trim()
        .to_owned()
}

#[cfg(any(test, target_os = "macos"))]
fn mac_model(model: &str, chip: &str) -> String {
    if model.is_empty() {
        return "Mac".into();
    }
    let Some(series) = chip.strip_prefix("Apple M") else {
        return model.to_owned();
    };
    let mut words = series.split_ascii_whitespace();
    let Some(number) = words
        .next()
        .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
    else {
        return model.to_owned();
    };
    match words.next() {
        Some(suffix) => format!("{model} (M{number} {suffix})"),
        None => format!("{model} (M{number})"),
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "фактический номер сборки Windows")]
fn details() -> (String, String) {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    let read = |name| super::registry_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", name);
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: буфер полностью инициализирован и содержит свой размер в байтах.
    let release = if unsafe { RtlGetVersion(&mut info) } >= 0 {
        format!(
            "{}.{}.{}",
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
        )
    } else {
        String::new()
    };
    let model = match read("ProductName") {
        Some(name) => windows_model(&name, info.dwBuildNumber),
        None => format!("Windows {release}"),
    };
    (model, read("DisplayVersion").unwrap_or(release))
}

#[cfg(any(test, windows))]
fn windows_model(product: &str, build: u32) -> String {
    if build >= 22000 {
        product.replacen("Windows 10", "Windows 11", 1)
    } else {
        product.to_owned()
    }
}

#[cfg(target_os = "linux")]
fn details() -> (String, String) {
    use std::io::Read;

    fn read(path: &str, limit: u64) -> String {
        let mut text = String::new();
        if std::fs::File::open(path)
            .and_then(|file| file.take(limit).read_to_string(&mut text))
            .is_err()
        {
            return String::new();
        }
        text
    }
    let (model, mut version) = linux_details(&read("/etc/os-release", 16 * 1024));
    if version.is_empty() {
        version = read("/proc/sys/kernel/osrelease", 128);
    }
    (model, version)
}

#[cfg(any(test, target_os = "linux"))]
fn linux_details(release: &str) -> (String, String) {
    let field = |key| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|s| s.trim_matches(['"', '\'']))
            .filter(|s| !s.is_empty())
    };
    let name = field("NAME=");
    let model = field("PRETTY_NAME=").or(name).unwrap_or("Linux");
    let version = match (name, field("VERSION_ID=")) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        _ => name.unwrap_or_default().into(),
    };
    (model.into(), version)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn details() -> (String, String) {
    (std::env::consts::OS.into(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_model_includes_only_apple_chip_family() {
        assert_eq!(mac_model("Mac14,5", "Apple M2 Max"), "Mac14,5 (M2 Max)");
        assert_eq!(mac_model("Mac14,5", "Apple M2"), "Mac14,5 (M2)");
        assert_eq!(mac_model("Macmini8,1", "Intel Core i7"), "Macmini8,1");
        assert_eq!(mac_model("", "Apple M2"), "Mac");
    }

    #[test]
    fn linux_uses_distro_name_and_release_without_the_codename() {
        let release = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=13\n";
        assert_eq!(
            linux_details(release),
            (
                "Debian GNU/Linux 13 (trixie)".into(),
                "Debian GNU/Linux 13".into()
            )
        );
        assert_eq!(
            linux_details("NAME=Fedora"),
            ("Fedora".into(), "Fedora".into())
        );
    }

    #[test]
    fn windows_corrects_the_legacy_product_name_using_the_build_number() {
        assert_eq!(windows_model("Windows 10 Pro", 21999), "Windows 10 Pro");
        assert_eq!(windows_model("Windows 10 Pro", 22000), "Windows 11 Pro");
        assert_eq!(windows_model("Windows Server", 26100), "Windows Server");
    }

    #[test]
    fn device_headers_are_bounded_and_cannot_inject_another_field() {
        assert_eq!(header("  Ubuntu 24.04 "), "Ubuntu 24.04");
        assert!(header("Linux\rx-hwid: other").is_empty());
        assert!(header(&"x".repeat(129)).is_empty());
    }
}

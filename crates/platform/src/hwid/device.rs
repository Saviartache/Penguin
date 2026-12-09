//! Метаданные HWID для запроса подписки.

use sha2::{Digest, Sha256};

/// Данные устройства для запроса подписки с привязкой к компьютеру.
pub struct SubscriptionDevice {
    /// Стабильный идентификатор устройства.
    pub hwid: String,
    /// Псевдоним компьютера для панели поставщика.
    pub model: String,
    /// Версия системы, если её удалось определить.
    pub os_version: String,
}

/// Сохраняет HWID Koala Clash, подставляя псевдоним вместо модели компьютера.
pub fn subscription_device() -> std::io::Result<SubscriptionDevice> {
    let hwid = super::subscription_hwid()?;
    let (model, os_version) = details(&hwid);
    Ok(SubscriptionDevice {
        hwid,
        model,
        os_version: header(&os_version).to_owned(),
    })
}

fn alias(platform: &str, hwid: &str, version: &str) -> String {
    const PREFIX: &str = "Pingwin-";
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let digest = Sha256::new()
        .chain_update(PREFIX)
        .chain_update(platform)
        .chain_update(b"\0")
        .chain_update(hwid)
        .chain_update(b"\0")
        .chain_update(version)
        .finalize();
    let mut name = String::with_capacity(PREFIX.len() + platform.len() + 1 + 8);
    name.push_str(PREFIX);
    name.push_str(platform);
    name.push('-');
    for &byte in &digest[..8] {
        name.push(ALPHABET[usize::from(byte & 31)] as char);
    }
    name
}

fn header(value: &str) -> &str {
    let value = value.trim();
    if value.len() > 128 || !value.is_ascii() || value.contains(char::is_control) {
        return "";
    }
    value
}

#[cfg(target_os = "macos")]
fn details(hwid: &str) -> (String, String) {
    let version = sysctl(c"kern.osproductversion");
    let version = if version.is_empty() {
        sysctl(c"kern.osrelease")
    } else {
        version
    };
    (alias("Mac", hwid, &version), version)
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

#[cfg(windows)]
#[allow(unsafe_code, reason = "фактический номер сборки Windows")]
fn details(hwid: &str) -> (String, String) {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    let read = |name| super::registry_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", name);
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: буфер полностью инициализирован и содержит свой размер в байтах.
    let (build, release) = if unsafe { RtlGetVersion(&mut info) } >= 0 {
        (
            info.dwBuildNumber,
            format!(
                "{}.{}.{}",
                info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
            ),
        )
    } else {
        let build = read("CurrentBuildNumber").and_then(|value| value.parse().ok());
        (build.unwrap_or_default(), String::new())
    };
    let version = read("DisplayVersion").unwrap_or(release);
    (alias("Win", hwid, windows_salt(build, &version)), version)
}

#[cfg(any(test, windows))]
fn windows_salt(build: u32, fallback: &str) -> &str {
    match build {
        22000.. => "11",
        10240.. => "10",
        _ => fallback,
    }
}

#[cfg(target_os = "linux")]
fn details(hwid: &str) -> (String, String) {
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
    let release = read("/etc/os-release", 16 * 1024);
    linux_details(hwid, &release, || read("/proc/sys/kernel/osrelease", 128))
}

#[cfg(any(test, target_os = "linux"))]
fn linux_details(hwid: &str, release: &str, kernel: impl FnOnce() -> String) -> (String, String) {
    let field = |key| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|s| s.trim_matches(['"', '\'']))
            .filter(|s| !s.is_empty())
    };
    let id = field("VERSION_ID=");
    let fallback = id.is_none().then(kernel);
    let salt = id.or(fallback.as_deref()).unwrap_or_default().trim();
    let version = match (field("NAME="), id) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.to_owned(),
        (None, _) => salt.to_owned(),
    };
    (alias("Linux", hwid, salt), version)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn details(hwid: &str) -> (String, String) {
    (alias(std::env::consts::OS, hwid, ""), String::new())
}

#[cfg(test)]
mod tests;

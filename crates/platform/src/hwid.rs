//! Идентификатор устройства для подписки.

use std::io;

use sha2::{Digest, Sha256};

mod device;
pub use device::{SubscriptionDevice, subscription_device};

/// Возвращает HWID в формате Koala Clash. При сбое не занимает новый слот случайным ID.
pub fn subscription_hwid() -> io::Result<String> {
    identifier(&machine_id()?)
}

fn unavailable() -> io::Error {
    io::Error::other("не удалось получить стабильный HWID устройства")
}

fn identifier(raw: &str) -> io::Result<String> {
    let raw = raw.trim();
    let digits = raw.bytes().filter(u8::is_ascii_hexdigit).count();
    if digits != 32
        || !raw.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        || raw.bytes().all(|b| matches!(b, b'0' | b'-'))
    {
        return Err(unavailable());
    }

    // getHWID() в koala-clash/src/main/utils/deviceInfo.ts сохраняет регистр и дефисы.
    let mut prefix = [0; 8];
    prefix.copy_from_slice(&Sha256::digest(raw)[..8]);
    Ok(format!("{:016x}", u64::from_be_bytes(prefix)))
}

#[cfg(windows)]
fn machine_id() -> io::Result<String> {
    registry_string(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid").ok_or_else(unavailable)
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "чтение системных строк устройства через Win32")]
fn registry_string(key: &str, name: &str) -> Option<String> {
    use windows::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };
    use windows::core::HSTRING;

    let mut value = [0u16; 129];
    let mut size = size_of_val(&value) as u32;
    // SAFETY: размер указан в байтах, буфер выровнен под UTF-16, обе строки нуль-терминированы.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key),
            &HSTRING::from(name),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            None,
            Some(value.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if !result.is_ok() {
        return None;
    }
    let end = value.iter().position(|&unit| unit == 0)?;
    String::from_utf16(&value[..end])
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "linux")]
fn machine_id() -> io::Result<String> {
    use std::io::Read;

    let mut id = String::new();
    std::fs::File::open("/etc/machine-id")
        .or_else(|_| std::fs::File::open("/var/lib/dbus/machine-id"))
        .and_then(|file| file.take(128).read_to_string(&mut id))
        .map_err(|_| unavailable())?;
    Ok(id)
}

#[cfg(target_os = "macos")]
fn machine_id() -> io::Result<String> {
    let output = crate::command::run("/usr/sbin/ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])
        .map_err(|_| unavailable())?;
    platform_uuid(&output)
        .map(str::to_owned)
        .ok_or_else(unavailable)
}

#[cfg(target_os = "macos")]
fn platform_uuid(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "\"IOPlatformUUID\"").then(|| value.trim().trim_matches('"'))
    })
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn machine_id() -> io::Result<String> {
    Err(unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_koala_clash_without_exposing_machine_id() {
        let raw = " 00112233-4455-6677-8899-AABBCCDDEEFF\n";
        assert_eq!(identifier(raw).expect("HWID"), "c4cfaf86a691a4ba");
        assert!(identifier("").is_err());
        assert!(identifier("uninitialized").is_err());
        assert!(identifier("00000000-0000-0000-0000-000000000000").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_reads_platform_uuid() {
        let text = r#"
          "IOPlatformSerialNumber" = "other"
          "IOPlatformUUID" = "00112233-4455-6677-8899-AABBCCDDEEFF"
        "#;
        assert_eq!(
            platform_uuid(text),
            Some("00112233-4455-6677-8899-AABBCCDDEEFF")
        );
        assert_eq!(platform_uuid(""), None);
    }
}

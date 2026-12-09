//! Подлинность Wintun из поставки проекта.

use sha2::{Digest, Sha256};

/// Имя библиотеки рядом с исполняемым файлом.
pub const DLL: &str = "wintun.dll";
/// Размер файла из официального архива Wintun 0.14.1 (amd64).
pub const SIZE: usize = 427_552;

// Один эталон со scripts/fetch-wintun.sh, разбирается при компиляции.
const SHA256: [u8; 32] = {
    let mut hex = include_str!("../assets/wintun-amd64.sha256").trim_ascii();
    let mut hash = [0; 32];
    assert!(hex.len() == hash.len() * 2);
    let mut i = 0;
    while i < hash.len() {
        let (pair, rest) = hex.split_at(2);
        let Ok(byte) = u8::from_str_radix(pair, 16) else {
            panic!("invalid Wintun SHA-256");
        };
        hash[i] = byte;
        hex = rest;
        i += 1;
    }
    hash
};

/// Проверяет именно те байты, которые будут установлены или загружены.
pub fn verified(bytes: &[u8]) -> bool {
    bytes.len() == SIZE && Sha256::digest(bytes).as_slice() == SHA256
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_contents_or_length_are_rejected() {
        assert!(!verified(&[]));
        assert!(!verified(&vec![0; SIZE]));
        assert!(!verified(&vec![0; SIZE + 1]));
    }
}

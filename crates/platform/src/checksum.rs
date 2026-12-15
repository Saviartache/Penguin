//! Проверка файлов перед передачей службе.

use std::fs::File;
use std::io::{self, Read, Seek};

use sha2::{Digest, Sha256};

/// SHA-256 непустого файла в пределах `limit`. После проверки файл готов к передаче.
pub fn file_sha256(file: &mut File, limit: u64) -> io::Result<[u8; 32]> {
    let size = file.metadata()?.len();
    if !(1..=limit).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }

    file.rewind()?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if file.metadata()?.len() != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.rewind()?;
    Ok(digest.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn hashes_across_blocks_and_rewinds_the_same_descriptor() -> io::Result<()> {
        let mut file = tempfile::tempfile()?;
        let bytes = vec![1; 65_537];
        let limit = bytes.len() as u64;
        assert!(file_sha256(&mut file, limit).is_err());
        file.write_all(&bytes)?;
        assert!(file_sha256(&mut file, limit - 1).is_err());
        let expected: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(file_sha256(&mut file, limit)?, expected);
        assert_eq!(file.stream_position()?, 0);
        Ok(())
    }
}

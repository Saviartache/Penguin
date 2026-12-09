//! Чтение protobuf без рекурсии и без выделения памяти по длинам из файла.

use super::GeoError;

pub(super) struct Fields<'a>(pub(super) &'a [u8]);

pub(super) enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Fixed,
}

impl<'a> Value<'a> {
    pub(super) fn bytes(self) -> Result<&'a [u8], GeoError> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(GeoError::Invalid),
        }
    }

    pub(super) fn number(self) -> Result<u64, GeoError> {
        match self {
            Self::Number(n) => Ok(n),
            _ => Err(GeoError::Invalid),
        }
    }

    pub(super) fn text(self, limit: usize) -> Result<&'a str, GeoError> {
        let bytes = self.bytes()?;
        if bytes.len() > limit {
            return Err(GeoError::Limit);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| GeoError::Invalid)?;
        if text.trim().is_empty() || text.contains(char::is_control) {
            return Err(GeoError::Invalid);
        }
        Ok(text)
    }
}

impl<'a> Fields<'a> {
    pub(super) fn next(&mut self) -> Result<Option<(u32, Value<'a>)>, GeoError> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let key = u32::try_from(self.varint()?).map_err(|_| GeoError::Invalid)?;
        let id = key >> 3;
        if id == 0 {
            return Err(GeoError::Invalid);
        }
        let value = match key & 7 {
            0 => Value::Number(self.varint()?),
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| GeoError::Invalid)?;
                Value::Bytes(self.take(len)?)
            }
            1 | 5 => {
                self.take(if key & 7 == 1 { 8 } else { 4 })?;
                Value::Fixed
            }
            _ => return Err(GeoError::Invalid),
        };
        Ok(Some((id, value)))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], GeoError> {
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(GeoError::Invalid)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn varint(&mut self) -> Result<u64, GeoError> {
        let mut result = 0;
        for shift in (0..64).step_by(7) {
            let (&b, rest) = self.0.split_first().ok_or(GeoError::Invalid)?;
            self.0 = rest;
            if shift == 63 && b > 1 {
                return Err(GeoError::Invalid);
            }
            result |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(GeoError::Invalid)
    }
}

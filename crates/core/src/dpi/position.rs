//! Точки разреза относительно начала сообщения или имени на проводе.

/// Ориентир внутри первой посылки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// Начало имени в SNI или Host.
    Sni,
    /// Начало предпоследней метки.
    Sld,
    /// Середина предпоследней метки.
    MidSld,
    /// Конец предпоследней метки.
    EndSld,
    /// Конец имени узла.
    EndHost,
}

/// Смещение из настроек, разобранное один раз на весь план.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// От начала.
    Absolute(usize),
    /// От конца.
    FromEnd(usize),
    /// От ориентира в имени.
    Relative {
        /// Ориентир.
        marker: Marker,
        /// Знаковое смещение.
        shift: i32,
    },
}

const BAD_POSITION: &str = "неверная точка разреза DPI";
const LIMIT: i32 = 16 * 1024;

impl Position {
    /// Разбирает число или ориентир с необязательным сдвигом.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let raw = raw.trim();
        if raw.is_empty() || raw.len() > 24 {
            return Err(BAD_POSITION);
        }
        if let Ok(value) = raw.parse::<i32>() {
            return match value {
                1..=LIMIT => Ok(Self::Absolute(value as usize)),
                n if (-LIMIT..0).contains(&n) => Ok(Self::FromEnd(n.unsigned_abs() as usize)),
                _ => Err(BAD_POSITION),
            };
        }
        let (name, tail) = raw.split_at(raw.find(['+', '-']).unwrap_or(raw.len()));
        let marker = match name {
            "sni" | "host" => Marker::Sni,
            "sld" => Marker::Sld,
            "midsld" => Marker::MidSld,
            "endsld" => Marker::EndSld,
            "endhost" => Marker::EndHost,
            _ => return Err(BAD_POSITION),
        };
        let shift = if tail.is_empty() {
            0
        } else {
            tail.parse::<i32>().map_err(|_| BAD_POSITION)?
        };
        if !(-LIMIT..=LIMIT).contains(&shift) {
            return Err(BAD_POSITION);
        }
        Ok(Self::Relative { marker, shift })
    }

    /// Оставляет только точки внутри посылки. Имя заимствовано из SNI или Host.
    pub fn resolve(&self, len: usize, host_at: Option<(usize, &str)>) -> Option<usize> {
        let cut = match *self {
            Self::Absolute(offset) => offset,
            Self::FromEnd(offset) => len.checked_sub(offset)?,
            Self::Relative { marker, shift } => {
                let (start, name) = host_at?;
                start
                    .checked_add(marker.offset(name))?
                    .checked_add_signed(shift as isize)?
            }
        };
        (cut > 0 && cut < len).then_some(cut)
    }
}

impl Marker {
    fn offset(self, name: &str) -> usize {
        let domain = name.trim_end_matches('.');
        let end = domain.rfind('.').unwrap_or(domain.len());
        let start = domain[..end].rfind('.').map_or(0, |dot| dot + 1);
        match self {
            Self::Sni => 0,
            Self::Sld => start,
            Self::MidSld => start + (end - start) / 2,
            Self::EndSld => end,
            Self::EndHost => name.len(),
        }
    }
}

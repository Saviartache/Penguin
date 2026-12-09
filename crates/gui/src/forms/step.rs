//! Переключение значений по кругу в настройках.

/// Направление одного нажатия.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Следующий вариант.
    Next,
    /// Предыдущий вариант.
    Previous,
}

impl Step {
    /// Из ручного значения начинаем с первого или последнего пункта.
    pub(crate) fn index(self, current: Option<usize>, len: usize) -> usize {
        match (self, current) {
            (Self::Next, Some(i)) if i + 1 < len => i + 1,
            (Self::Next, _) => 0,
            (Self::Previous, Some(i)) if i > 0 => i - 1,
            (Self::Previous, _) => len.saturating_sub(1),
        }
    }

    /// Переключает перечисление в порядке, заданном меню.
    pub(crate) fn select<T: Copy + Eq>(self, current: T, options: &[T]) -> T {
        let index = self.index(options.iter().position(|v| *v == current), options.len());
        options.get(index).copied().unwrap_or(current)
    }
}

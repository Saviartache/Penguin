//! Тема панели Windows может отличаться от темы приложений.

use uikit::futures::channel::mpsc;
use uikit::{Task, window};

use super::message::{Message, WindowMessage};
use super::placement;

pub(super) fn watch(id: window::Id, light: bool) -> Task<Message> {
    window::run(id, move |window| {
        // У отправителя один собственный слот. Повторные события можно объединить:
        // окно прочитает текущий цвет при обработке сигнала.
        let (mut sender, receiver) = mpsc::channel(0);
        if let Some(hwnd) = placement::hwnd(window)
            && !penguin_platform::appearance::watch_taskbar(hwnd, light, move || {
                let _ = sender.try_send(());
            })
        {
            tracing::warn!("не удалось подписаться на смену темы панели задач");
        }
        receiver
    })
    .then(|events| Task::run(events, |()| Message::Window(WindowMessage::TaskbarChanged)))
}

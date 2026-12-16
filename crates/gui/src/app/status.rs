//! Общий индикатор окна. Постоянные подписки и анимация не считаются работой.

use penguin_core::state::TunnelState;
use uikit::window::Indicator;

use super::State;
use super::state::UpdateStatus;

impl State {
    pub(super) fn status(&self) -> Indicator {
        let connection = &self.connection;
        if connection.online && connection.internet_offline {
            Indicator::Offline
        } else if self.busy() {
            Indicator::Busy
        } else if !connection.online
            || matches!(connection.tunnel, TunnelState::Failed { .. })
            || connection.unread_error.is_some()
        {
            Indicator::Failed
        } else {
            Indicator::Ready
        }
    }

    pub(super) fn busy(&self) -> bool {
        let connection = &self.connection;
        connection.is_busy_with_service()
            || (!connection.online && connection.error.is_none())
            || connection.tunnel.is_busy()
            || connection.reload.is_some()
            || connection.installing_i2pd
            || connection.pending_requests != 0
            || self.writing.is_some()
            || self.saving_theme
            || self.servers.probe.is_running()
            || self.servers.subscription_busy
            || self.servers.importing_conf
            || self.servers.deploy_task.is_some()
            || self.servers.locating != 0
            || self.split_tunnel.picking
            || self.split_tunnel.sending_geoip
            || matches!(
                self.updates.status,
                UpdateStatus::Checking | UpdateStatus::Installing | UpdateStatus::Restarting
            )
    }
}

#[cfg(test)]
mod tests {
    use penguin_core::state::TunnelState;
    use penguin_ipc::schema::LogLevel;
    use uikit::window::Indicator as Status;

    use crate::app::message::{HomeMessage, ServersMessage, ServiceOutcome, UpdateMessage};
    use crate::app::{App, Message, Screen};

    #[test]
    fn outage_keeps_the_indicator_button_without_a_tooltip() {
        let mut app = App::online_for_test();
        let tag = |app: &App| {
            app.state()
                .status()
                .button(Some(Message::Screen(Screen::Logs)))
                .as_widget()
                .tag()
        };
        let button = tag(&app);
        app.state_mut().connection.internet_offline = true;
        assert_eq!(tag(&app), button);
    }

    #[test]
    fn local_outage_overrides_busy_and_restores_the_underlying_status() {
        use crate::app::message::IpcMessage;

        let report = |offline: bool| {
            let event = serde_json::from_value(serde_json::json!({
                "event": "connectivity", "offline": offline,
            }))
            .expect("событие доступности интернета");
            Message::Ipc(IpcMessage::Event(Box::new(event)))
        };
        let mut app = App::online_for_test();
        app.state_mut().connection.set_tunnel(TunnelState::Failed {
            reason: "сервер не ответил".into(),
        });
        assert_eq!(app.state().status(), Status::Failed);
        let _ = app.update(report(true));
        assert_eq!(app.state().status(), Status::Offline);
        app.state_mut().servers.subscription_busy = true;
        assert_eq!(app.state().status(), Status::Offline);
        let _ = app.update(report(false));
        assert_eq!(app.state().status(), Status::Busy);
        app.state_mut().servers.subscription_busy = false;
        assert_eq!(app.state().status(), Status::Failed);
    }

    #[test]
    fn outage_survives_reading_the_log_but_not_losing_the_service() {
        use penguin_ipc::schema::Event;

        use crate::app::message::IpcMessage;

        let mut app = App::online_for_test();
        let event = Message::Ipc(IpcMessage::Event(Box::new(Event::Connectivity {
            offline: true,
        })));
        let _ = app.update(event.clone());
        let _ = app.update(event);
        assert_eq!(app.state().connection.log.len(), 1);
        let _ = app.update(Message::Screen(Screen::Logs));
        assert_eq!(app.state().status(), Status::Offline);
        let _ = app.update(Message::Ipc(IpcMessage::Disconnected("IPC".into())));
        assert_eq!(app.state().status(), Status::Failed);
        assert!(!app.state().connection.internet_offline);
    }

    #[test]
    fn startup_waits_for_the_snapshot_and_offline_stays_red_after_reading() {
        let (mut app, _) = App::new(uikit::ThemeType::Dark, false);
        assert_eq!(app.state().status(), Status::Busy);
        let _ = app.update(Message::Home(HomeMessage::ServiceChecked(
            ServiceOutcome::Failed("offline".into()),
        )));
        assert_eq!(app.state().status(), Status::Failed);
        let _ = app.update(Message::Screen(Screen::Logs));
        assert_eq!(app.state().status(), Status::Failed);
        let _ = app.update(Message::Home(HomeMessage::ToggleConnection));
        let _ = app.update(Message::Home(HomeMessage::ServiceChecked(
            ServiceOutcome::Ready,
        )));
        assert_eq!(app.state().status(), Status::Busy);
    }

    #[test]
    fn concurrent_operations_stay_yellow_and_preserve_an_error_until_read() {
        let mut app = App::online_for_test();
        assert_eq!(app.state().status(), Status::Ready);
        app.state_mut().servers.subscription_busy = true;
        assert_eq!(app.state().status(), Status::Busy);
        let _ = app.update(Message::Update(UpdateMessage::Check));
        let _ = app.update(Message::Update(UpdateMessage::Checked {
            manual: true,
            result: Err("offline".into()),
        }));
        assert_eq!(app.state().status(), Status::Busy);
        app.state_mut().servers.subscription_busy = false;
        app.state_mut()
            .connection
            .push_log(LogLevel::Info, "ok".into());
        assert_eq!(app.state().status(), Status::Failed);
        let _ = app.update(Message::Screen(Screen::Logs));
        assert_eq!(app.state().status(), Status::Ready);
        assert_eq!(app.state().connection.log[0].level, LogLevel::Error);
    }

    #[test]
    fn stopping_a_probe_clears_the_light_only_after_other_work_finishes() {
        let mut app = App::online_for_test();
        let _ = app.update(Message::Servers(ServersMessage::ProbeOne("a".into())));
        assert_eq!(app.state().status(), Status::Busy);
        app.state_mut().split_tunnel.picking = true;
        let _ = app.update(Message::Servers(ServersMessage::ProbeStopped));
        assert_eq!(app.state().status(), Status::Busy);
        app.state_mut().split_tunnel.picking = false;
        assert_eq!(app.state().status(), Status::Ready);
    }

    #[test]
    fn retry_replaces_the_error_without_removing_it_from_the_log() {
        let mut app = App::online_for_test();
        let _ = app.update(Message::ThemeToggle);
        assert_eq!(app.state().status(), Status::Busy);
        let _ = app.update(Message::ThemeSaved(uikit::ThemeType::Dark.next(), false));
        assert_eq!(app.state().status(), Status::Failed);
        let _ = app.update(Message::ThemeToggle);
        assert_eq!(app.state().status(), Status::Busy);
        let _ = app.update(Message::ThemeSaved(
            uikit::ThemeType::Dark.next().next(),
            true,
        ));
        assert_eq!(app.state().status(), Status::Ready);
        assert_eq!(app.state().connection.log.len(), 1);
    }
}

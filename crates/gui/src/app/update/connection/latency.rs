//! Замеры задержки действующего сеанса для компактного экрана.

use std::time::Instant;

use iced::Task;
use penguin_core::state::TunnelState;
use penguin_ipc::schema::{Request, Response};

use crate::app::App;
use crate::app::message::{IpcMessage, Message};

pub(super) fn probe(app: &mut App, now: Instant) -> Task<Message> {
    if !app.compact_visible() || app.state().servers.probe.is_running() {
        return Task::none();
    }
    let connection = &mut app.state_mut().connection;
    let TunnelState::Connected { profile, .. } = &connection.tunnel else {
        return Task::none();
    };
    if connection.jitter_task.is_some() || connection.pending_requests != 0 {
        return Task::none();
    }
    let Some(serial) = connection.jitter.start(now) else {
        return Task::none();
    };
    let profile = profile.clone();
    let request = crate::ipc::client::send_or_error(Request::ProbeTunnel);
    let (task, handle) = Task::perform(request, move |reply| {
        let rtt = sample(reply, profile.as_str());
        Message::Ipc(IpcMessage::StreamProbe(serial, rtt))
    })
    .abortable();
    connection.jitter_task = Some(handle.abort_on_drop());
    task
}

fn sample(response: Response, profile: &str) -> Option<u32> {
    let Response::Probes { results } = response else {
        return None;
    };
    let [row] = results.as_slice() else {
        return None;
    };
    row.rtt_millis
        .filter(|_| row.profile == profile && row.error.is_none())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use penguin_ipc::schema::{Event, ProbeResult};

    use super::*;

    fn response(rtt_millis: Option<u32>) -> Box<Response> {
        Box::new(Response::Probes {
            results: vec![ProbeResult {
                profile: "home".into(),
                rtt_millis,
                error: None,
            }],
        })
    }

    fn answer(app: &mut App, serial: u64, rtt_millis: Option<u32>) {
        let _ = app.update(Message::Ipc(IpcMessage::StreamProbe(
            serial,
            sample(*response(rtt_millis), "home"),
        )));
    }

    #[test]
    fn no_answer_or_another_profile_gives_no_sample() {
        assert_eq!(sample(*response(Some(54)), "work"), None);
        assert_eq!(sample(Response::Probes { results: vec![] }, "home"), None);
        assert_eq!(sample(Response::error("timeout", false), "home"), None);
    }

    #[test]
    fn only_automatic_probes_of_the_current_session_are_paired() {
        let mut app = App::online_for_test();
        let connected = TunnelState::Connected {
            profile: "home".into(),
            uptime_secs: 1,
        };
        let _ = super::super::handle_event(
            &mut app,
            Event::State {
                state: connected.clone(),
            },
        );
        let now = Instant::now();
        let later = now + Duration::from_secs(6);
        assert_eq!(probe(&mut app, now).units(), 0);
        let _ = app.update(Message::Ipc(IpcMessage::Response(response(Some(70)))));
        assert_eq!(probe(&mut app, now).units(), 1);
        assert_eq!(probe(&mut app, later).units(), 0);
        answer(&mut app, 1, Some(50));
        assert_eq!(app.state().servers.latencies, [("home".into(), Some(70))]);
        assert_eq!(app.state().connection.jitter_ms(), None);
        app.state_mut().expanded = true;
        assert_eq!(probe(&mut app, later).units(), 0);
        app.state_mut().expanded = false;
        app.state_mut().servers.probe.start(["home".into()]);
        let manual = app.state().servers.probe.serial();
        assert_eq!(probe(&mut app, later).units(), 0);
        let _ = app.update(Message::Ipc(IpcMessage::ProbeResponse(
            manual,
            response(Some(200)),
        )));
        assert_eq!(probe(&mut app, later).units(), 1);
        assert!(!app.state().busy());
        answer(&mut app, 2, Some(39));
        assert_eq!(app.state().connection.jitter_ms(), Some(11));
        let next = later + Duration::from_secs(6);
        assert_eq!(probe(&mut app, next).units(), 1);
        answer(&mut app, 3, None);
        assert_eq!(app.state().connection.jitter_ms(), None);
        assert!(app.state().connection.log.is_empty());

        let _ = probe(&mut app, next + Duration::from_secs(6));
        app.state_mut()
            .connection
            .set_tunnel(TunnelState::Disconnected);
        let _ = super::super::handle_event(&mut app, Event::State { state: connected });
        let _ = app.update(Message::Ipc(IpcMessage::Response(response(Some(20)))));
        assert_eq!(probe(&mut app, Instant::now()).units(), 1);
        answer(&mut app, 4, Some(30));
        answer(&mut app, 5, Some(45));
        assert_eq!(app.state().connection.jitter_ms(), None);
    }
}

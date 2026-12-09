//! Решение о команде SCM с учётом уже отправленного запроса.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Phase {
    Running,
    Starting,
    Stopped,
    Stopping,
    Paused,
    Changing,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Action {
    Done,
    Start,
    Stop,
    Wait,
    InProgress,
    Failed,
    Paused,
}

pub(super) fn next(state: Phase, target: Phase, requested: bool) -> Action {
    if state == target {
        return Action::Done;
    }
    if requested {
        return if state == Phase::Stopped {
            Action::Failed
        } else {
            Action::Wait
        };
    }
    match (state, target) {
        (Phase::Stopped, Phase::Running) => Action::Start,
        (Phase::Running | Phase::Paused, Phase::Stopped) => Action::Stop,
        (Phase::Starting, Phase::Running) | (Phase::Stopping, Phase::Stopped) => Action::InProgress,
        (Phase::Paused, _) => Action::Paused,
        _ => Action::Wait,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Phase::*;

    #[test]
    fn upgrade_sends_stop_then_start_once_each() {
        assert_eq!(next(Running, Stopped, false), Action::Stop);
        assert_eq!(next(Running, Stopped, true), Action::Wait);
        assert_eq!(next(Stopping, Stopped, true), Action::Wait);
        assert_eq!(next(Stopped, Stopped, true), Action::Done);
        assert_eq!(next(Stopped, Running, false), Action::Start);
        assert_eq!(next(Starting, Running, true), Action::Wait);
        assert_eq!(next(Running, Running, true), Action::Done);
    }

    #[test]
    fn a_failed_start_is_not_retried_and_external_transitions_are_respected() {
        assert_eq!(next(Stopped, Running, true), Action::Failed);
        assert_eq!(next(Starting, Running, false), Action::InProgress);
        assert_eq!(next(Stopping, Stopped, false), Action::InProgress);
        assert_eq!(next(Starting, Stopped, false), Action::Wait);
        assert_eq!(next(Stopping, Running, false), Action::Wait);
        assert_eq!(next(Changing, Running, false), Action::Wait);
        assert_eq!(next(Paused, Running, false), Action::Paused);
    }
}

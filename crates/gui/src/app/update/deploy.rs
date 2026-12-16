//! Развёртывание сервера Pingwin из редактора нового профиля.

use penguin_ipc::schema::LogLevel;
use uikit::Task;

use crate::app::App;
use crate::app::message::{DeployMessage, Message};
use crate::forms::deploy::{Deploy, Failure};

/// Разбирает окно развёртывания.
pub fn handle(app: &mut App, message: DeployMessage) -> Task<Message> {
    match message {
        DeployMessage::Opened => {
            let servers = &mut app.state_mut().servers;
            if servers.editor.as_ref().is_some_and(offers_deploy) {
                servers.deploy = Some(Deploy::default());
            }
            Task::none()
        }
        DeployMessage::Changed(field, value) => {
            if let Some(deploy) = app.state_mut().servers.deploy.as_mut()
                && !deploy.running()
            {
                deploy.form.set(field, value);
            }
            Task::none()
        }
        DeployMessage::Started => start(app),
        DeployMessage::Event(event) => {
            let state = app.state_mut();
            if let Some(deploy) = state.servers.deploy.as_mut()
                && let Some(stage) = deploy.apply(event)
            {
                state
                    .connection
                    .push_log(LogLevel::Info, format!("Pingwin · {stage}"));
            }
            Task::none()
        }
        DeployMessage::Finished(result) => {
            finished(app, result);
            Task::none()
        }
        DeployMessage::Cancelled => {
            cancel(app);
            Task::none()
        }
    }
}

/// Развернуть можно только новый профиль Pingwin: правка уже знает свой сервер.
pub fn offers_deploy(draft: &crate::forms::server::Draft) -> bool {
    draft.protocol() == "pingwin" && !draft.is_edit()
}

/// Запускает CLI только после проверки формы.
fn start(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    let servers = &mut state.servers;
    let Some(deploy) = servers.deploy.as_mut() else {
        return Task::none();
    };
    if deploy.running() {
        return Task::none();
    }
    let profile = servers.editor.as_ref().map_or("", |draft| &draft.name);
    let request = match deploy.start(profile) {
        Ok(request) => request,
        Err(reason) => {
            state.connection.push_log(LogLevel::Error, reason);
            return Task::none();
        }
    };

    let (task, handle) = Task::stream(crate::deploy::run(request)).abortable();
    servers.deploy_task = Some(handle.abort_on_drop());
    task
}

/// Ссылка ложится в редактор; набранное имя профиля остаётся.
fn finished(app: &mut App, result: Result<(), Failure>) {
    let state = app.state_mut();
    let servers = &mut state.servers;
    servers.deploy_task = None;
    let Some(deploy) = servers.deploy.as_mut() else {
        return;
    };
    let Some(outcome) = deploy.finish(result) else {
        return;
    };

    match outcome.and_then(|link| crate::forms::link::parse(&link).map(|draft| (link, draft))) {
        Ok((link, mut draft)) => {
            if let Some(name) = servers
                .editor
                .as_ref()
                .map(|typed| typed.name.clone())
                .filter(|name| !name.trim().is_empty())
            {
                draft.name = name;
            }
            servers.editor = Some(draft);
            servers.link = link;
            servers.deploy = None;
            state
                .connection
                .push_log(LogLevel::Info, crate::i18n::s().deploy_finished.into());
        }
        Err(reason) => {
            tracing::warn!("развёртывание сервера не завершено");
            state.connection.push_log(LogLevel::Error, reason);
        }
    }
}

/// Идущее развёртывание обрывается (процесс убит), иначе окно закрывается.
fn cancel(app: &mut App) {
    let servers = &mut app.state_mut().servers;
    match servers.deploy.as_mut() {
        Some(deploy) if deploy.running() => {
            servers.deploy_task = None;
            deploy.cancel();
        }
        _ => servers.deploy = None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::message::ServersMessage;
    use crate::app::update::profiles;
    use crate::forms::deploy::{Event, Field};

    fn pingwin_editor(name: &str) -> App {
        let (mut app, _task) = App::new(uikit::ThemeType::Dark, false);
        let _ = profiles::handle(&mut app, ServersMessage::PickerOpened);
        let _ = profiles::handle(&mut app, ServersMessage::ProtocolChosen("pingwin"));
        let _ = profiles::handle(&mut app, ServersMessage::EditorNameChanged(name.to_owned()));
        let _ = handle(&mut app, DeployMessage::Opened);
        app
    }

    fn deploy(app: &App) -> &Deploy {
        app.state().servers.deploy.as_ref().expect("окно открыто")
    }

    /// Как будто CLI запущен: задача не исполняется, состояние то же.
    fn running(app: &mut App) {
        for (field, value) in [
            (Field::Host, "203.0.113.5"),
            (Field::Domain, "vpn.example.com"),
        ] {
            let _ = handle(app, DeployMessage::Changed(field, value.to_owned()));
        }
        let _ = handle(app, DeployMessage::Started);
        assert!(deploy(app).running());
    }

    #[test]
    fn only_a_new_pingwin_profile_offers_deploying() {
        let mut app = pingwin_editor("");
        assert!(app.state().servers.deploy.is_some());

        let _ = handle(&mut app, DeployMessage::Cancelled);
        assert!(app.state().servers.deploy.is_none());
        assert!(app.state().servers.editor.is_some(), "редактор закрылся");

        let draft = app.state().servers.editor.clone().expect("редактор");
        assert!(!offers_deploy(&draft.with_id(Some("home".to_owned()))));
        assert!(!offers_deploy(&crate::forms::server::Draft::default()));
    }

    #[test]
    fn an_invalid_form_does_not_start() {
        let mut app = pingwin_editor("");
        let _ = handle(&mut app, DeployMessage::Started);
        assert!(!deploy(&app).running());
        assert!(app.state().servers.deploy_task.is_none());
        let line = app.state().connection.log.back().expect("ошибка формы");
        assert_eq!(line.level, LogLevel::Error);
        assert_eq!(line.message, crate::i18n::s().need_deploy_host);
    }

    #[test]
    fn cancelling_a_run_keeps_the_dialog_and_the_fields() {
        let mut app = pingwin_editor("");
        running(&mut app);
        assert!(app.state().servers.deploy_task.is_some());

        let _ = handle(&mut app, DeployMessage::Cancelled);
        assert!(app.state().servers.deploy_task.is_none());
        assert!(!deploy(&app).running());
        assert_eq!(deploy(&app).form.get(Field::Host), "203.0.113.5");
    }

    #[test]
    fn the_link_fills_the_editor_and_keeps_the_typed_name() {
        let mut app = pingwin_editor("Мой сервер");
        running(&mut app);
        let link = "pingwin://s3cret@vpn.example.com:443?key=AAAA#client";
        let _ = handle(&mut app, DeployMessage::Event(Event::Link(link.to_owned())));
        let _ = handle(&mut app, DeployMessage::Finished(Ok(())));

        let servers = &app.state().servers;
        assert!(servers.deploy.is_none());
        let draft = servers.editor.as_ref().expect("редактор");
        assert_eq!(draft.name, "Мой сервер");
        assert_eq!(draft.text("server"), "vpn.example.com:443");
        assert_eq!(draft.text("password"), "s3cret");
        let log = &app.state().connection.log;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].level, LogLevel::Info);
        assert_eq!(log[0].message, crate::i18n::s().deploy_finished);
    }

    #[test]
    fn a_failure_logs_the_stage_and_reason_without_raw_output() {
        let mut app = pingwin_editor("");
        running(&mut app);
        let _ = handle(&mut app, DeployMessage::Event(Event::Step("cert".into())));
        let reason = std::io::Error::new(std::io::ErrorKind::NotFound, "secret");
        let _ = handle(&mut app, DeployMessage::Finished(Err(reason.into())));
        assert!(!deploy(&app).running());
        assert!(app.state().servers.deploy_task.is_none());
        let log = &app.state().connection.log;
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].level, LogLevel::Info);
        assert_eq!(log[1].level, LogLevel::Error);
        assert!(log[1].message.contains(crate::i18n::s().deploy_failed));
        for line in log {
            assert!(line.message.contains(crate::i18n::s().stage_cert));
            assert!(!line.message.contains("secret"));
        }
    }

    #[test]
    fn a_malformed_link_is_not_copied_to_the_log() {
        let mut app = pingwin_editor("");
        running(&mut app);
        let link = "pingwin://private@vpn.example.com:443";
        let _ = handle(&mut app, DeployMessage::Event(Event::Link(link.into())));
        let _ = handle(&mut app, DeployMessage::Finished(Ok(())));
        assert!(!deploy(&app).running());
        let log = &app.state().connection.log;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].level, LogLevel::Error);
        assert_eq!(log[0].message, crate::i18n::s().need_server_public_key);
    }
}

//! Окно развёртывания Pingwin. Во время работы поля заблокированы,
//! прервать развёртывание можно только «Отменой».

use uikit::Element;
use uikit::layout::{Flex, gap};
use uikit::tokens::type_scale;
use uikit::widgets::{Modal, TextInput, controls as ui};

use crate::app::message::{DeployMessage, Message, ServersMessage};
use crate::app::state::State;
use crate::forms::deploy::{Deploy, Field};
use crate::i18n::Strings;

/// Ширина окна — как у формы профиля.
const WIDTH: f32 = 620.0;

/// Высота прокручиваемой части, как у формы профиля.
const BODY_HEIGHT: f32 = 300.0;

/// Собирает окно развёртывания.
pub fn view<'a>(state: &'a State, deploy: &'a Deploy) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let cancel = message(DeployMessage::Cancelled);

    let modal = Modal::new(form(state, deploy));
    let modal = if deploy.running() {
        modal.frame_action(strings.cancel, cancel)
    } else {
        modal
            .on_enter(message(DeployMessage::Started))
            .on_close(cancel.clone())
            .on_backdrop(cancel)
    };

    modal
        .title(format!("{} · Pingwin", strings.deploy_server))
        .max_width(WIDTH)
        .build()
        .into()
}

fn message(message: DeployMessage) -> Message {
    Message::Servers(ServersMessage::Deploy(message))
}

fn form<'a>(state: &'a State, deploy: &'a Deploy) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let mut rows = Flex::col();
    for field in Field::ALL {
        rows = rows.push_auto(row(strings, deploy, field));
        // Без указывающего имени сертификат не выпустится.
        if field == Field::Domain {
            rows = rows.push_auto(ui::muted(
                &state.palette,
                strings.deploy_domain_hint,
                type_scale::MICRO,
            ));
        }
    }

    let mut body = Flex::col().push_auto(ui::scroll_box(rows.gap(gap::MD).build(), BODY_HEIGHT));
    if !deploy.running()
        && let Err(reason) = deploy.form.request("")
    {
        body = body.push_auto(ui::muted(&state.palette, reason, type_scale::MICRO));
    }
    body.gap(gap::SM).build()
}

fn row<'a>(strings: &'static Strings, deploy: &'a Deploy, field: Field) -> Element<'a, Message> {
    let (label, example) = labels(strings, field);
    let mut input =
        TextInput::new(example, deploy.form.get(field)).secure(field == Field::Password);
    if !deploy.running() {
        input = input.on_input(move |value| message(DeployMessage::Changed(field, value)));
    }
    ui::form_row(label, input.build())
}

/// Подпись и подсказка внутри поля.
fn labels(strings: &'static Strings, field: Field) -> (&'static str, &'static str) {
    match field {
        Field::Host => (strings.server_address, "203.0.113.5"),
        Field::SshPort => (strings.ssh_port, "22"),
        Field::SshUser => (strings.ssh_user, "root"),
        Field::Password => (strings.ssh_password, strings.ssh_password_hint),
        Field::KeyFile => (strings.ssh_key_file, strings.optional_hint),
        Field::Domain => (strings.deploy_domain, "vpn.example.com"),
        Field::Port => (strings.deploy_port, strings.deploy_port_hint),
        Field::Email => (strings.deploy_email, strings.optional_hint),
        Field::User => (strings.deploy_user, "client"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forms::deploy::{Event, Failure};

    #[test]
    fn renders_the_form() {
        let _ = view(&State::default(), &Deploy::default());
    }

    #[test]
    fn invalid_fields_still_show_their_validation_hint() {
        let state = State::default();
        let deploy = Deploy::default();
        assert_eq!(form(&state, &deploy).as_widget().children().len(), 2);
    }

    #[test]
    fn a_run_and_a_failure_keep_only_the_valid_fields_in_the_form() {
        let state = State::default();
        let mut deploy = Deploy::default();
        deploy.form.set(Field::Host, "203.0.113.5".to_owned());
        deploy.form.set(Field::Domain, "vpn.example.com".to_owned());
        deploy.start("").expect("запрос");
        let _ = deploy.apply(Event::Step("swap2".to_owned()));
        assert_eq!(form(&state, &deploy).as_widget().children().len(), 1);
        let _ = view(&state, &deploy);
        let _ = deploy.finish(Err(Failure::Io(std::io::ErrorKind::NotFound)));
        assert_eq!(form(&state, &deploy).as_widget().children().len(), 1);
    }

    #[test]
    fn the_deploy_dialog_replaces_the_editor() {
        let mut state = State::default();
        state.servers.editor = Some(crate::forms::server::Draft::default());
        state.servers.deploy = Some(Deploy::default());
        let _ = crate::screens::servers::view(&state);
    }

    #[test]
    fn the_body_fits_the_smallest_window() {
        const { assert!(BODY_HEIGHT < crate::app::EXPANDED.height) };
    }
}

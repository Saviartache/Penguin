//! Черновик развёртывания и результат текущего запуска.

use super::form::Form;
use super::progress::{self, Event, Failure};

#[derive(Default)]
struct Progress {
    stage: Option<&'static str>,
    link: Option<String>,
}

/// Состояние окна развёртывания.
#[derive(Default)]
pub struct Deploy {
    /// Набранное; при неудаче остаётся для повтора.
    pub form: Form,
    /// Ход работы; `None` — не идёт.
    progress: Option<Progress>,
}

impl Deploy {
    /// Идёт ли развёртывание.
    pub fn running(&self) -> bool {
        self.progress.is_some()
    }

    /// Начинает: запрос для CLI либо причина, по которой нельзя (ничего не меняется).
    pub fn start(&mut self, profile: &str) -> Result<String, String> {
        let request = self.form.request(profile)?;
        self.progress = Some(Progress::default());
        Ok(request)
    }

    /// Возвращает безопасную подпись для журнала при смене этапа.
    pub fn apply(&mut self, event: Event) -> Option<&'static str> {
        let progress = self.progress.as_mut()?;
        match event {
            Event::Step(id) => {
                let stage = progress::title(&id);
                if stage != progress.stage {
                    progress.stage = stage;
                    return stage;
                }
            }
            Event::Link(link) => progress.link = Some(link),
        }
        None
    }

    /// Возвращает ссылку или причину для журнала. После отмены ответ не нужен.
    pub fn finish(&mut self, result: Result<(), Failure>) -> Option<Result<String, String>> {
        let progress = self.progress.take()?;
        let reason = match (result, progress.link) {
            (Ok(()), Some(link)) => return Some(Ok(link)),
            (Ok(()), None) => crate::i18n::s().deploy_no_link.to_owned(),
            (Err(reason), _) => format!("{} ({reason})", crate::i18n::s().deploy_failed),
        };
        Some(Err(match progress.stage {
            Some(stage) => format!("{stage}: {reason}"),
            None => reason,
        }))
    }

    /// Отмена идущего развёртывания: поля снова правятся.
    pub fn cancel(&mut self) {
        self.progress = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forms::deploy::Field;

    fn ready() -> Deploy {
        let mut deploy = Deploy::default();
        deploy.form.set(Field::Host, "203.0.113.5".to_owned());
        deploy.form.set(Field::Domain, "vpn.example.com".to_owned());
        deploy
    }

    #[test]
    fn an_invalid_form_does_not_start() {
        let mut deploy = Deploy::default();
        assert!(deploy.start("").is_err());
        assert!(!deploy.running());
    }

    #[test]
    fn success_returns_the_link() {
        let mut deploy = ready();
        deploy.start("").expect("начинается");
        assert!(deploy.running());

        assert_eq!(deploy.apply(Event::Link("pingwin://x".to_owned())), None);
        assert_eq!(deploy.finish(Ok(())), Some(Ok("pingwin://x".to_owned())));
        assert!(!deploy.running());
    }

    #[test]
    fn failure_names_the_stage_and_keeps_the_fields() {
        let mut deploy = ready();
        deploy.start("").expect("начинается");
        let stage = deploy.apply(Event::Step("cert".to_owned()));
        assert_eq!(stage, Some(crate::i18n::s().stage_cert));
        assert_eq!(deploy.apply(Event::Step("cert".to_owned())), None);
        let reason = Failure::Io(std::io::ErrorKind::NotFound);
        let Some(Err(error)) = deploy.finish(Err(reason)) else {
            panic!("нет причины");
        };
        assert!(error.starts_with(crate::i18n::s().stage_cert), "{error}");
        assert!(error.contains(&reason.to_string()));
        assert_eq!(deploy.form.get(Field::Host), "203.0.113.5");
    }

    #[test]
    fn success_without_a_link_is_a_failure() {
        let mut deploy = ready();
        deploy.start("").expect("начинается");
        assert_eq!(
            deploy.finish(Ok(())),
            Some(Err(crate::i18n::s().deploy_no_link.to_owned()))
        );
    }

    #[test]
    fn unknown_stages_and_cancelled_results_never_reach_the_log() {
        let mut deploy = ready();
        deploy.start("").expect("начинается");
        assert!(deploy.apply(Event::Step("cert".into())).is_some());
        assert_eq!(deploy.apply(Event::Step("private".into())), None);
        assert_eq!(
            deploy.finish(Ok(())),
            Some(Err(crate::i18n::s().deploy_no_link.to_owned()))
        );
        deploy.start("").expect("повтор");
        deploy.cancel();
        assert_eq!(deploy.apply(Event::Step("docker".into())), None);
        assert_eq!(deploy.finish(Ok(())), None);
    }
}

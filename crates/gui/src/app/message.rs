//! Сообщения верхнего уровня; каждый экран приносит своё вложенное.

use penguin_config::import::Imported;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::routing::TunnelMode;
use penguin_core::network::Network;
use penguin_ipc::schema::{Event, Response};

use crate::forms::deploy::{Event as DeployEvent, Field as DeployField};
use crate::forms::rule::{Action as DraftAction, Section as DraftSection};
use crate::forms::step::Step;

/// Что произошло в интерфейсе.
#[derive(Clone)]
pub enum Message {
    /// Окно: перетаскивание, размер, закрытие.
    Window(WindowMessage),
    /// Переключение экрана.
    Screen(Screen),
    /// Смена темы.
    ThemeToggle,
    /// Завершилась фоновая запись темы окна.
    ThemeSaved(uikit::ThemeType, bool),
    /// Раскрыть или свернуть панель настроек.
    PanelToggled,
    /// Кадр таймера, пока окно едет.
    Frame(std::time::Instant),
    /// Связь с демоном.
    Ipc(IpcMessage),
    /// Главный экран.
    Home(HomeMessage),
    /// Серверы.
    Servers(ServersMessage),
    /// Раздельное тоннелирование.
    SplitTunnel(SplitTunnelMessage),
    /// Журнал.
    Logs(LogsMessage),
    /// Настройки.
    Settings(SettingsMessage),
    /// Обновление программы.
    Update(UpdateMessage),
}

// Внутри сообщений бывают ключи подписок, пароли и конфигурация.
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Window(_) => "Window",
            Self::Screen(_) => "Screen",
            Self::ThemeToggle => "ThemeToggle",
            Self::ThemeSaved(..) => "ThemeSaved",
            Self::PanelToggled => "PanelToggled",
            Self::Frame(_) => "Frame",
            Self::Ipc(_) => "Ipc",
            Self::Home(_) => "Home",
            Self::Servers(_) => "Servers",
            Self::SplitTunnel(_) => "SplitTunnel",
            Self::Logs(_) => "Logs",
            Self::Settings(_) => "Settings",
            Self::Update(_) => "Update",
        })
    }
}

/// Обновление программы; сеть ходит в отдельном процессе (`penguin update`).
#[derive(Debug, Clone)]
pub enum UpdateMessage {
    /// Кнопка «Проверить».
    Check,
    /// Проверка закончилась; `manual` — по кнопке, а не при запуске.
    Checked {
        /// Нажал человек.
        manual: bool,
        /// Ответ или причина отказа.
        result: Result<penguin_update::CheckReport, String>,
    },
    /// Кнопка «Обновить».
    Install,
    /// Окно обновления закрыто.
    Dismissed,
    /// Установка закончилась: путь файла, который надо запустить заново.
    Installed(Result<std::path::PathBuf, String>),
}

/// Журнал: копирование строки и правило по соединению.
#[derive(Debug, Clone)]
pub enum LogsMessage {
    /// Нажата запись: номер и кнопка мыши.
    LinePressed(usize, iced::mouse::Button),
    /// Ловить адрес.
    CatchHost(bool),
    /// Ширина адреса — номер варианта.
    WidthSelected(usize),
    /// Ловить приложение.
    CatchApp(bool),
    /// Действие новой группы.
    ActionSelected(DraftAction),
    /// Создать закреплённое правило по соединению.
    PinNewRule(bool),
    /// Куда вписать: группа или `None` — новая.
    TargetSelected(Option<usize>),
    /// Добавить и сохранить.
    RuleSaved,
    /// Закрыть окно.
    RuleClosed,
}

/// Экраны раскрытой панели; главный экран — окно в покое, не вкладка.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    /// Список серверов.
    #[default]
    Servers,
    /// Правила раздельного тоннелирования.
    SplitTunnel,
    /// Журнал.
    Logs,
    /// Настройки.
    Settings,
}

impl Screen {
    /// Все экраны в порядке вкладок.
    pub const ALL: [Self; 4] = [Self::Servers, Self::SplitTunnel, Self::Logs, Self::Settings];

    /// Номер вкладки.
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|screen| *screen == self)
            .unwrap_or(0)
    }

    /// Экран по номеру вкладки.
    pub fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or_default()
    }
}

/// Управление окном.
#[derive(Debug, Clone, Copy)]
pub enum WindowMessage {
    /// Окно открыто: настоящий идентификатор (в `iced 0.14` приходит только
    /// событием), положение и размер для `Morph`.
    Opened(iced::window::Id, Option<iced::Point>, iced::Size),
    /// Начато перетаскивание за шапку.
    DragStarted,
    /// Курсор сдвинулся.
    CursorMoved(iced::Point),
    /// Свернуть в лоток, без лотка — на панель задач; тоннель не трогается.
    Minimize,
    /// Достать окно из лотка.
    Show,
    /// Щелчок по значку: спрятать или показать.
    Toggle,
    /// Панель задач Windows стала светлой или тёмной.
    #[cfg(windows)]
    TaskbarChanged,
    /// Закрыть программу: сначала службе уходит `Request::Shutdown`, иначе
    /// остались бы TUN и маршруты; потом [`Self::Stopped`].
    Close,
    /// Служба остановлена — окно можно закрывать.
    Stopped,
    /// Кнопка отпущена.
    DragStopped,
    /// Окно передвинули; `Morph` держит центр и должен знать положение.
    Moved(i32, i32),
    /// Поменялся масштаб или монитор.
    WorkAreaRequested,
    /// Перемещение остановилось; старые положения игнорируются.
    #[cfg(windows)]
    MoveSettled(i32, i32),
    /// Рабочая область монитора в логических координатах.
    #[cfg(windows)]
    WorkArea(Option<iced::Rectangle>),
}

/// Связь с демоном.
#[derive(Debug, Clone)]
pub enum IpcMessage {
    /// Явный запрос подключения профиля завершился ошибкой.
    ConnectFailed(penguin_core::id::ProfileId, String),
    /// Служба завершила запись настроек.
    Saved(Result<(), String>),
    /// Подписка установлена, статус и настройки согласованы до автоподключения.
    Connected {
        /// Состояние до применения настроек.
        status: Box<penguin_ipc::schema::StatusReport>,
        /// Конфигурация этой службы.
        config: Box<penguin_config::RootConfig>,
    },
    /// Демон ответил.
    Response(Box<Response>),
    /// Решение для конкретной проверки правил в окне.
    RuleExplanation(u64, Box<penguin_ipc::schema::Explanation>),
    /// Ответ очереди замеров, которая ведёт свой учёт отмены и завершения.
    ProbeResponse(u64, Box<Response>),
    /// Пришло событие.
    Event(Box<Event>),
    /// Связь потеряна.
    Disconnected(String),
}

/// Главный экран.
#[derive(Debug, Clone)]
pub enum HomeMessage {
    /// Нажата кнопка подключения.
    ToggleConnection,
    /// Служба проверена или поднята (при открытии окна или кнопкой «Запустить службу»).
    ServiceChecked(ServiceOutcome),
    /// Подписка активного профиля обновлена перед подключением (или причина отказа).
    ReloadedForConnect(Result<Vec<Profile>, String>),
    /// Открыть или закрыть список профилей под строкой «Профиль».
    ProfileMenu(bool),
    /// Список прокручен на столько строк: вниз — плюс.
    ProfileScrolled(f32),
    /// Выбран профиль по месту в списке профилей.
    ProfileChosen(usize),
}

/// Итог попытки поднять службу; отказ в окне прав — решение человека, не сбой.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOutcome {
    /// Служба работает и отвечает.
    Ready,
    /// Человек отказался дать права.
    Refused,
    /// Не получилось, и вот почему.
    Failed(String),
}

/// Безопасная для журнала причина отказа без пути и содержимого файла.
#[derive(Debug, Clone, Copy)]
pub enum FileFailure {
    /// Системное окно не открылось.
    Dialog,
    /// Чтение или запись завершились ошибкой.
    Io(std::io::ErrorKind),
    /// Фоновая задача завершилась без ответа.
    Interrupted,
}

impl From<std::io::Error> for FileFailure {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Серверы.
#[derive(Clone)]
pub enum ServersMessage {
    /// Изменён поиск по списку.
    SearchChanged(String),
    /// Выбран профиль.
    Select(String),
    /// Проверить задержку.
    Probe,
    /// Проверить задержку одного профиля.
    ProbeOne(String),
    /// Остановить проверку.
    ProbeStopped,
    /// Показать список протоколов: поля формы приносит протокол.
    PickerOpened,
    /// Закрыть список протоколов.
    PickerClosed,
    /// Выбран протокол по имени: номер в каталоге нестабилен.
    ProtocolChosen(&'static str),
    /// Открыть редактор существующего профиля.
    EditorOpened(String),
    /// Закрыть редактор, ничего не сохранив.
    EditorClosed,
    /// Изменено имя профиля.
    EditorNameChanged(String),
    /// Изменено поле формы — по месту в форме, не по имени.
    EditorChanged(usize, String),
    /// Переключён флажок формы.
    EditorToggled(usize, bool),
    /// Вставлена ссылка-приглашение.
    LinkChanged(String),
    /// Сохранить профиль из редактора.
    EditorSubmitted,
    /// Удалить профиль.
    Removed(String),
    /// Добавить WireGuard вручную (форма).
    WireguardManual,
    /// Добавить WireGuard из файла `.conf`.
    WireguardFromConf,
    /// Файл `.conf` разобран в профиль (или причина отказа; `None` — отменили).
    ConfImported(Result<Option<Profile>, String>),
    /// Закрыть окно добавления WireGuard.
    WireguardClosed,
    /// Открыть новую или существующую подписку.
    SubscriptionOpen(Option<String>),
    /// Закрыть форму и отменить загрузку.
    SubscriptionClose,
    /// Изменён ключ подписки.
    SubscriptionKeyChanged(String),
    /// Изменились параметры в форме.
    SubscriptionChanged(Box<penguin_config::schema::SubscriptionSettings>),
    /// Сохранить форму.
    SubscriptionSubmit,
    /// Обновить одну группу.
    SubscriptionUpdate(String),
    /// Свернуть или развернуть группу.
    SubscriptionToggle(super::subscription_list::SubscriptionList, String),
    /// Показать или скрыть подтверждение удаления.
    SubscriptionConfirm(Option<String>),
    /// Удалить всю группу и источник.
    SubscriptionRemove(String),
    /// Проверить расписание.
    SubscriptionTick,
    /// Ответ процесса для конкретного поколения запроса.
    SubscriptionRefreshed(
        u64,
        Result<Box<penguin_config::schema::SubscriptionBatch>, String>,
    ),
    /// Завершилась очистка данных устройства.
    SubscriptionForgotten(Result<(), String>),
    /// Пришли страны серверов: о каких спрашивали и ответ.
    CountriesLocated(
        Vec<String>,
        Result<std::collections::HashMap<String, String>, String>,
    ),
    /// i2pd передан службе (или причина отказа).
    I2pdSent(Result<(), String>),
    /// Окно развёртывания сервера Pingwin.
    Deploy(DeployMessage),
}

/// Окно развёртывания сервера Pingwin.
#[derive(Clone)]
pub enum DeployMessage {
    /// Открыть окно из редактора нового профиля.
    Opened,
    /// Изменено поле.
    Changed(DeployField, String),
    /// «Развернуть».
    Started,
    /// Строка вывода CLI.
    Event(DeployEvent),
    /// Процесс завершился: успех или причина.
    Finished(Result<(), crate::forms::deploy::Failure>),
    /// «Отмена»: идущее развёртывание убивается, иначе окно закрывается.
    Cancelled,
}

/// Раздельное тоннелирование.
#[derive(Debug, Clone)]
pub enum SplitTunnelMessage {
    /// Выбрано, куда идёт всё остальное.
    ModeSelected(TunnelMode),
    /// Изменён поиск по списку правил.
    SearchChanged(String),
    /// Свернуть или раскрыть личные правила.
    ManualGroupToggled,
    /// Свернуть или раскрыть закреплённые правила.
    PinnedGroupToggled,
    /// Закрепить правило перед всеми группами или вернуть его в личные.
    RulePinned {
        /// Индекс в полном списке.
        index: usize,
        /// Идентификатор для проверки актуальности позиции.
        id: String,
        /// Новое состояние закрепления.
        pinned: bool,
    },
    /// Выбор маршрута для оставшегося трафика активной подписки.
    FallbackSelected {
        /// Подписка на момент открытия списка.
        subscription: String,
        /// Без явного выбора действует настройка поставщика.
        mode: Option<TunnelMode>,
    },
    /// Переместить личные правила через соседнюю подписку.
    ManualGroupMoved {
        /// Идентификатор соседней группы на момент нажатия.
        subscription: String,
        /// Поставить личные правила ниже подписки.
        below: bool,
    },
    /// На строке правила нажата кнопка мыши: щелчок или начало перетаскивания.
    RuleGrabbed(usize),
    /// Курсор с взятым правилом вошёл в строку с этим номером.
    RuleDraggedOver(usize),
    /// Кнопка мыши отпущена над строкой; без сдвига — щелчок.
    RuleReleased(usize),
    /// Курсор со взятым правилом зашёл за край списка или вернулся.
    EdgeHovered(Option<crate::app::state::ScrollEdge>),
    /// Шаг прокрутки, пока правило держат за краем.
    AutoScroll,
    /// Правило удалено.
    RuleRemoved(usize),
    /// Переключение одного набора поставщика без изменения личных правил.
    ProviderRuleToggled {
        /// Группа серверов.
        subscription: String,
        /// Позиция внутри набора поставщика до фильтрации поиском.
        index: usize,
        /// Название для проверки после обновления подписки.
        name: String,
        /// Состояние переключателя.
        enabled: bool,
    },
    /// Открыть окно проверки.
    ProbeOpened,
    /// Закрыть окно проверки.
    ProbeClosed,
    /// Изменён адрес для проверки.
    ProbeDestinationChanged(String),
    /// Изменено приложение для проверки.
    ProbeProcessChanged(String),
    /// Запущена проверка; решение приходит как [`IpcMessage::RuleExplanation`].
    ProbeRequested,
    /// Открыть окно группы: новой или правила с этим номером.
    EditorOpened(Option<usize>),
    /// Закрыть окно, ничего не добавив.
    EditorClosed,
    /// Изменён поиск по списку приложений.
    AppSearchChanged(String),
    /// Приложение отмечено или снято — полным путём.
    AppToggled(String, bool),
    /// Показать системное окно выбора файла (список службы — только запущенное).
    AppPickRequested,
    /// Ответ окна выбора; `Ok(None)` — закрыто без выбора, не ошибка.
    AppPicked(Result<Option<String>, FileFailure>),
    /// Изменено имя нового правила.
    DraftNameChanged(String),
    /// Открыт раздел группы.
    DraftSectionSelected(DraftSection),
    /// Изменено поле адресов и портов: и поиск по списку, и новое значение.
    DraftEntryChanged(String),
    /// Enter или «Добавить»: понятое из поля уходит в разделы.
    DraftEntrySubmitted,
    /// Убрать адрес или порт.
    DraftValueRemoved(String),
    /// Выбрано действие группы.
    DraftActionSelected(DraftAction),
    /// Закрепить новое правило перед всеми группами.
    PinNewRule(bool),
    /// Выбран вид трафика группы; `None` — любой.
    DraftNetworkSelected(Option<Network>),
    /// Группа добавлена в список или заменила прежнюю.
    DraftSaved,
    /// База GeoIP передана службе (или причина отказа).
    GeoIpSent(Result<(), String>),
    /// Показать окно выбора списка правил.
    ImportRequested,
    /// Разобранный список; `Ok(None)` — окно закрыто без выбора.
    Imported(Result<Option<Imported>, FileFailure>),
    /// Показать окно сохранения списка правил.
    ExportRequested,
    /// Итог выгрузки строкой для человека; `Ok(None)` — окно закрыто без выбора.
    Exported(Result<Option<String>, FileFailure>),
    /// Сохранить правила.
    Save,
}

/// Настройки; каждый переключатель уезжает демону сразу, без «Сохранить».
#[derive(Debug, Clone)]
pub enum SettingsMessage {
    /// Автозапуск.
    Autostart(bool),
    /// Автоподключение.
    Autoconnect(bool),
    /// Kill switch.
    KillSwitch(bool),
    /// Локальная сеть мимо тоннеля.
    AllowLan(bool),
    /// Забирать маршрут по умолчанию.
    CaptureDefaultRoute(bool),
    /// Использовать обход DPI при совместимом подключении.
    DpiEnabled(bool),
    /// Ограничить обход DPI прямыми профилями.
    DpiDirectOnly(bool),
    /// Изменить способ разделения первой посылки.
    DpiStrategy(Step),
    /// Выбрать набор точек.
    DpiSplit(Step),
    /// Выбрать задержку в миллисекундах.
    DpiDelay(Step),
    /// Выбрать TTL первой части.
    DpiTtl(Step),
    /// Смещение TTL колесом или трекпадом в единицах TTL.
    ScrollDpiTtl(f32),
    /// Регистр заголовка Host в открытом HTTP профиля Direct.
    DpiHttpCase(Step),
    /// Перехват запросов имён.
    DnsHijack(bool),
    /// Подробность журнала службы.
    VerboseLog(bool),
    /// Проверять обновления при запуске.
    CheckUpdates(bool),
    /// Переключить язык.
    Language(Step),
    /// IPv6 через тоннель.
    Ipv6(bool),
    /// Переключить режим DNS.
    DnsMode(Step),
    /// Локальный SOCKS5.
    Socks(bool),
    /// Локальный HTTP-прокси.
    Http(bool),
    /// Значок в Dock.
    #[cfg(target_os = "macos")]
    DockIcon(bool),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_index_round_trips() {
        for screen in Screen::ALL {
            assert_eq!(Screen::from_index(screen.index()), screen);
        }
    }

    #[test]
    fn unknown_index_falls_back_to_the_first_tab() {
        assert_eq!(Screen::from_index(999), Screen::Servers);
    }

    #[test]
    fn servers_open_first() {
        assert_eq!(Screen::default(), Screen::Servers);
        assert_eq!(Screen::Servers.index(), 0);
    }

    #[test]
    fn message_diagnostics_omit_private_input() {
        for event in [
            ServersMessage::SubscriptionKeyChanged("private".to_owned()),
            ServersMessage::LinkChanged("private".to_owned()),
            ServersMessage::EditorChanged(1, "private".to_owned()),
            ServersMessage::Deploy(DeployMessage::Changed(
                DeployField::Password,
                "private".into(),
            )),
        ] {
            assert!(!format!("{:?}", Message::Servers(event)).contains("private"));
        }
    }
}

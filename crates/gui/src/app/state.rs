//! Состояние приложения как композиция состояний экранов.
//!
//! Отдельно стоит [`Connection`] — отражение демона, правит его только поток событий.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use penguin_config::RootConfig;
use penguin_config::schema::profile::Profile;
use penguin_core::id::ProfileId;
use penguin_core::state::TunnelState;
use penguin_core::stats::{Throughput, Traffic};
use penguin_ipc::schema::{AppInfo, Explanation, LogLevel, StatusReport};
use uikit::ThemeType;

use crate::app::message::Screen;
use crate::forms::flow::{Flow, FlowRule};
use crate::forms::rule::{Draft as RuleDraft, Section as RuleSection};
use crate::forms::server::Draft as ServerDraft;
use crate::forms::subscription::Draft as SubscriptionDraft;

/// Строк журнала в окне; полный журнал лежит у демона.
pub const LOG_CAPACITY: usize = 500;

/// Отсчётов скорости в окне истории (по нему считается шкала).
pub const GRAPH_POINTS: usize = 60;

/// Сколько печатается заставка при первом открытии.
const BOOT: Duration = Duration::from_millis(750);

/// Всё состояние окна.
pub struct State {
    /// Открытый экран раскрытой панели.
    pub screen: Screen,
    /// Панель раскрыта.
    pub expanded: bool,
    /// Выбранная тема окна и графика трафика.
    pub(crate) theme: ThemeType,
    /// Готовая палитра для отрисовки экранов.
    pub palette: uikit::theme::Palette,
    /// Запись темы окна ещё не завершена.
    pub(crate) saving_theme: bool,
    /// Что приходит от демона.
    pub connection: Connection,
    /// Настройки, какими их правит окно.
    pub config: RootConfig,
    /// Последний снимок для службы, без черновика правил.
    pub saved: RootConfig,
    /// Пока служба пишет снимок, следующие изменения объединяются.
    pub writing: Option<PendingSave>,
    /// Есть несохранённые правила.
    pub dirty: bool,
    /// Экран раздельного тоннелирования.
    pub split_tunnel: SplitTunnelState,
    /// Экран журнала.
    pub logs: LogsState,
    /// Экран серверов.
    pub servers: ServersState,
    /// Печатающая заставка.
    pub boot: Boot,
    /// Обновление программы.
    pub updates: Updates,
    /// Открыт список профилей на компактном экране: первая видимая строка,
    /// дробная — трекпад листает долями строки.
    pub profile_menu: Option<f32>,
    /// Дробная часть шага трекпада над значением TTL.
    pub ttl_scroll: f32,
}

/// Одна запись в работе и максимум одна ожидающая.
#[derive(Default)]
pub struct PendingSave {
    /// Накопился новый снимок.
    pub again: bool,
    /// Отправлены изменённые правила.
    pub rules: bool,
    /// Подключиться после подтверждения последнего снимка.
    pub connect: Option<ProfileId>,
}

/// Что окно знает об обновлении.
#[derive(Debug, Default)]
pub struct Updates {
    /// Где дело.
    pub status: UpdateStatus,
    /// Проверка при запуске уже решалась: настройки приходят от демона не раз.
    pub startup_done: bool,
    /// Открыто окно с предложением обновиться.
    pub dialog: bool,
    /// Обновление ждёт окончания записи настроек.
    pub restart_after_save: Option<std::path::PathBuf>,
}

/// Ход обновления.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    /// Нет активной операции или предложения обновиться.
    #[default]
    Idle,
    /// Идёт проверка.
    Checking,
    /// Есть новый выпуск.
    Available(penguin_update::Available),
    /// Идёт скачивание и подмена.
    Installing,
    /// Установлено, окно перезапускается.
    Restarting,
}

impl Default for State {
    fn default() -> Self {
        Self::with_theme(ThemeType::default())
    }
}

impl State {
    pub(super) fn with_theme(theme: ThemeType) -> Self {
        Self {
            screen: Screen::default(),
            expanded: false,
            theme,
            palette: theme.to_iced_theme().palette(),
            saving_theme: false,
            connection: Connection::default(),
            config: RootConfig::default(),
            saved: RootConfig::default(),
            writing: None,
            dirty: false,
            split_tunnel: SplitTunnelState::default(),
            logs: LogsState::default(),
            servers: ServersState::default(),
            boot: Boot::idle(),
            updates: Updates::default(),
            profile_menu: None,
            ttl_scroll: 0.0,
        }
    }
}

/// Печатающая заставка; доля напечатанного считается по времени, не по кадрам.
#[derive(Debug, Default, Clone, Copy)]
pub struct Boot {
    /// `None` — заставки нет.
    started: Option<Instant>,
}

impl Boot {
    /// Заставки нет.
    pub fn idle() -> Self {
        Self { started: None }
    }

    /// Запускает печать от текущего момента.
    pub fn begin() -> Self {
        Self {
            started: Some(Instant::now()),
        }
    }

    /// Доля напечатанного, `0.0..=1.0`; `None` — показывать целиком.
    pub fn progress(&self) -> Option<f32> {
        let started = self.started?;
        let fraction = started.elapsed().as_secs_f32() / BOOT.as_secs_f32();
        Some(fraction.clamp(0.0, 1.0))
    }

    /// Нужен ли таймер кадров; запас в кадр, чтобы последний показал всё.
    pub fn typing(&self) -> bool {
        self.started
            .is_some_and(|started| started.elapsed() < BOOT + Duration::from_millis(32))
    }
}

/// Отражение того, что происходит у демона.
#[derive(Debug, Default)]
pub struct Connection {
    /// Связь с демоном есть.
    pub online: bool,
    /// Служба подтвердила потерю доступа в интернет вне тоннеля.
    pub(super) internet_offline: bool,
    /// Служба поднимается: связи нет, но так и задумано.
    pub starting: bool,
    /// Служба гасится вместе с окном.
    pub stopping: bool,
    /// Почему связи нет.
    pub error: Option<String>,
    /// Состояние тоннеля по последнему сообщению службы.
    pub tunnel: TunnelState,
    /// Когда окно получило длительность текущего подключения от службы.
    pub(super) uptime_received_at: Option<Instant>,
    /// Целевая локация обновляется, пока прежний тоннель ещё может работать.
    pub reload: Option<(ProfileId, uikit::task::Handle)>,
    /// Автоподключение этого запуска уже сработало.
    pub autoconnected: bool,
    /// Номер последней непрочитанной ошибки в журнале.
    pub(super) unread_error: Option<u64>,
    /// Разовые запросы IPC вне очередей записи и проверки задержки.
    pub(super) pending_requests: usize,
    /// Окно качает i2pd и передаёт его службе.
    pub installing_i2pd: bool,
    /// Счётчики.
    pub traffic: Traffic,
    /// Мгновенная скорость.
    pub rate: Throughput,
    /// Открытых соединений.
    pub connections: u64,
    /// История скорости.
    pub graph: VecDeque<Throughput>,
    /// Журнал.
    pub log: VecDeque<LogLine>,
    /// Журнал строками для консоли кита: она берёт их взаймы.
    pub lines: Vec<String>,
    /// Сколько строк пришло за всё время: журнал ограничен, длина расти
    /// перестаёт, а консоли нужно знать, сколько записей новых.
    pub appended: u64,
}

impl Connection {
    /// Принимает свежее состояние.
    pub fn apply_status(&mut self, status: &StatusReport) {
        self.online = true;
        self.error = None;
        self.set_tunnel(status.state.clone());
        self.traffic = status.traffic;
        self.rate = status.rate;
        self.connections = status.connections;
    }

    /// При первом снимке событие журнала о сбое могло пройти до подписки.
    pub fn set_tunnel(&mut self, state: TunnelState) {
        if self.tunnel.is_active()
            && (!state.is_active() || self.tunnel.profile() != state.profile())
        {
            self.graph.clear();
            self.rate = Throughput::default();
            self.connections = 0;
        }
        if let TunnelState::Failed { reason } = &state
            && self.tunnel != state
            && !self
                .log
                .back()
                .is_some_and(|line| line.level == LogLevel::Error && line.message == *reason)
        {
            self.push_log(LogLevel::Error, reason.clone());
        }
        self.uptime_received_at = state.is_active().then(Instant::now);
        self.tunnel = state;
    }

    /// Время подключения с учётом секунд, прошедших после снимка службы.
    pub(crate) fn uptime_secs(&self, now: Instant) -> u64 {
        let TunnelState::Connected { uptime_secs, .. } = self.tunnel else {
            return 0;
        };
        let elapsed = self
            .uptime_received_at
            .map_or(0, |at| now.saturating_duration_since(at).as_secs());
        uptime_secs.saturating_add(elapsed)
    }

    /// Принимает замер скорости.
    pub fn apply_throughput(&mut self, rate: Throughput, total: Traffic, connections: u64) {
        self.rate = rate;
        self.traffic = total;
        self.connections = connections;

        if self.graph.len() == GRAPH_POINTS {
            self.graph.pop_front();
        }
        self.graph.push_back(rate);
    }

    /// Добавляет строку в журнал.
    pub fn push_log(&mut self, level: LogLevel, message: String) {
        self.push_line(level, message, None);
    }

    /// Добавляет решение по соединению: строку и то, из чего она собрана.
    pub fn push_flow(&mut self, flow: Flow) {
        self.push_line(LogLevel::Info, flow.line(), Some(flow));
    }

    fn push_line(&mut self, level: LogLevel, message: String, flow: Option<Flow>) {
        self.appended += 1;
        if level == LogLevel::Error {
            self.unread_error = Some(self.appended);
        }
        if self.log.len() == LOG_CAPACITY {
            self.log.pop_front();
            self.lines.remove(0);
        }

        // Консоль красит по тексту: уровень должен стоять в начале строки.
        self.lines.push(match mark(level) {
            Some(label) => format!("{label} {message}"),
            None => message.clone(),
        });
        self.log.push_back(LogLine {
            level,
            message,
            flow,
        });
    }

    /// Окно само возится со службой (ставит, запускает, гасит).
    pub fn is_busy_with_service(&self) -> bool {
        self.starting || self.stopping
    }

    /// Во время перехода или обновления локации нельзя начать ещё одно переключение.
    pub fn locks_profile(&self) -> bool {
        self.reload.is_some() || self.tunnel.is_busy() || self.is_busy_with_service()
    }

    /// Отмечает потерю связи; «подключено» без демона было бы враньём.
    pub fn mark_offline(&mut self, reason: impl Into<String>) {
        self.online = false;
        self.internet_offline = false;
        self.reload = None;
        self.error = Some(reason.into());
        self.set_tunnel(TunnelState::Disconnected);
        self.rate = Throughput::default();
        self.connections = 0;
    }

    /// Пиковые скорости в обоих направлениях за последнюю минуту.
    pub fn graph_scale(&self) -> Throughput {
        let mut peak = Throughput {
            down_bps: self.rate.down_bps.max(1),
            up_bps: self.rate.up_bps.max(1),
        };
        for sample in &self.graph {
            peak.down_bps = peak.down_bps.max(sample.down_bps);
            peak.up_bps = peak.up_bps.max(sample.up_bps);
        }
        peak
    }
}

/// Приставка уровня в строке журнала; обычные строки идут без неё.
pub fn mark(level: LogLevel) -> Option<&'static str> {
    match level {
        LogLevel::Error => Some(crate::i18n::s().level_error),
        LogLevel::Warning => Some(crate::i18n::s().level_warning),
        LogLevel::Info => None,
    }
}

/// Строка журнала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Насколько это важно.
    pub level: LogLevel,
    /// Текст.
    pub message: String,
    /// Соединение, если строка — решение по нему.
    pub flow: Option<Flow>,
}

/// Экран журнала.
#[derive(Debug, Default)]
pub struct LogsState {
    /// Окно «Правило для соединения»; `None` — закрыто.
    pub rule: Option<FlowRule>,
}

/// Экран раздельного тоннелирования.
#[derive(Debug, Default)]
pub struct SplitTunnelState {
    /// Поиск по списку правил.
    pub search: String,
    /// Свёрнутые группы правил, независимо от списка серверов.
    pub collapsed: std::collections::BTreeSet<String>,
    /// Личные правила сворачиваются независимо от подписок.
    pub manual_collapsed: bool,
    /// Закреплённые правила сворачиваются отдельно от остальных личных.
    pub pinned_collapsed: bool,
    /// Черновик правила в модальном окне; `None` — закрыто.
    pub editor: Option<RuleDraft>,
    /// Открыто окно проверки; поля проверки переживают закрытие.
    pub probe_open: bool,
    /// Адрес для проверки правил.
    pub probe_destination: String,
    /// Приложение для проверки.
    pub probe_process: String,
    /// Номер проверки меняется и при правке полей до следующего запроса.
    pub(super) probe_serial: u64,
    /// Ответ проверки.
    pub probe_result: Option<Explanation>,
    /// Запущенные приложения — для выбора.
    pub running_apps: Vec<AppInfo>,
    /// Поиск по списку приложений.
    pub app_search: String,
    /// Открытый раздел окна группы.
    pub section: RuleSection,
    /// Поле адресов и портов: поиск по списку и новое значение.
    pub entry: String,
    /// Открыто системное окно выбора файла (чужое, второе открывать нельзя).
    pub picking: bool,
    /// Сейчас передаётся база GeoIP.
    pub(super) sending_geoip: bool,
    /// База GeoIP передана службе за этот запуск.
    pub geoip_sent: bool,
    /// Номер перетаскиваемого правила; `None` — ничего не тащат.
    pub dragging: Option<usize>,
    /// Строка нажата и ещё не сдвинута: отпускание на ней — щелчок.
    pub pressed: Option<usize>,
    /// Прошлый щелчок по строке: следующий за ним вскоре — двойной.
    pub last_click: Option<RuleClick>,
    /// Взятое правило держат за краем списка: список едет туда.
    pub edge: Option<ScrollEdge>,
}

/// Край списка, за которым держат взятое правило.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollEdge {
    /// Над списком.
    Top,
    /// Под списком.
    Bottom,
}

/// Щелчок по строке правила.
#[derive(Debug, Clone, Copy)]
pub struct RuleClick {
    /// Номер правила.
    pub index: usize,
    /// Когда.
    pub at: Instant,
    /// Были ли несохранённые правки до щелчка: двойной щелчок их не добавляет.
    pub dirty_before: bool,
}

/// Экран серверов.
#[derive(Default)]
pub struct ServersState {
    /// Поиск по списку профилей.
    pub search: String,
    /// Задержки до профилей.
    pub latencies: Vec<(String, Option<u32>)>,
    /// Очередь проверки: серверы по одному.
    pub probe: crate::app::probe_queue::ProbeQueue,
    /// Открыт выбор протокола (первый шаг «Добавить сервер»).
    pub picker: bool,
    /// Открытый редактор профиля; `None` — закрыт.
    pub editor: Option<ServerDraft>,
    /// Вставленная ссылка-приглашение; живёт, пока открыт редактор.
    pub link: String,
    /// Открыт выбор способа добавить WireGuard (вручную или из `.conf`).
    pub wireguard: bool,
    /// Открыт системный диалог или читается выбранный файл WireGuard.
    pub importing_conf: bool,
    /// Форма добавления или настройки группы.
    pub subscription_editor: Option<SubscriptionDraft>,
    /// Вкладка, в которой открыты настройки или подтверждение удаления подписки.
    pub subscription_screen: Screen,
    /// Свёрнутые группы.
    pub collapsed: std::collections::BTreeSet<String>,
    /// Группа, для которой запрошено подтверждение удаления.
    pub confirm_subscription: Option<String>,
    pub(crate) sync: super::schedule::Schedule,
    /// Выполняется операция над подпиской.
    pub subscription_busy: bool,
    /// Страны серверов для флагов.
    pub countries: crate::app::countries::Countries,
    /// Параллельные запросы стран для разных групп серверов.
    pub(super) locating: usize,
    /// i2pd передан службе за этот запуск или передаётся.
    pub i2pd_sent: bool,
    /// Окно развёртывания сервера Pingwin поверх редактора; `None` — закрыто.
    pub deploy: Option<crate::forms::deploy::Deploy>,
    /// Идущее развёртывание; сброс обрывает поток и убивает процесс.
    pub deploy_task: Option<uikit::task::Handle>,
}

impl State {
    /// Пока служба использует прежний профиль, показываем его на обоих экранах.
    pub(crate) fn selected_profile(&self) -> Option<&Profile> {
        self.connection
            .tunnel
            .profile()
            .and_then(|id| self.config.profile(id))
            .or_else(|| self.config.active())
    }

    pub(crate) fn can_edit_subscription(&self) -> bool {
        self.connection.online && !self.connection.stopping && !self.servers.subscription_locked()
    }
}

impl ServersState {
    fn has_subscription_dialog(&self) -> bool {
        self.subscription_editor.is_some() || self.confirm_subscription.is_some()
    }

    pub(crate) fn subscription_dialog_on(&self, screen: Screen) -> bool {
        self.subscription_screen == screen && self.has_subscription_dialog()
    }

    pub(crate) fn subscription_locked(&self) -> bool {
        self.subscription_busy || self.has_subscription_dialog()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn throughput(down: u64) -> Throughput {
        Throughput {
            up_bps: 0,
            down_bps: down,
        }
    }

    #[test]
    fn graph_keeps_a_fixed_window() {
        let mut connection = Connection::default();
        for step in 0..(GRAPH_POINTS as u64 * 3) {
            connection.apply_throughput(throughput(step), Traffic::default(), 0);
        }
        assert_eq!(connection.graph.len(), GRAPH_POINTS);
    }

    #[test]
    fn uptime_follows_the_service_even_without_traffic() {
        let mut connection = Connection::default();
        let connected = |uptime_secs| TunnelState::Connected {
            profile: "home".into(),
            uptime_secs,
        };
        connection.set_tunnel(connected(59));
        let at = connection.uptime_received_at.unwrap();
        let later = at + Duration::from_secs(65);
        assert_eq!(connection.uptime_secs(at), 59);
        assert_eq!(connection.uptime_secs(later), 124);
        connection.mark_offline("offline");
        assert_eq!(connection.uptime_secs(later), 0);
        connection.set_tunnel(connected(0));
        let reconnected = connection.uptime_received_at.unwrap();
        assert_eq!(connection.uptime_secs(reconnected), 0);
        connection.set_tunnel(connected(u64::MAX));
        let updated = connection.uptime_received_at.unwrap();
        assert_eq!(
            connection.uptime_secs(updated + Duration::from_secs(1)),
            u64::MAX
        );
    }

    #[test]
    fn stream_metrics_belong_to_one_session() {
        let connected = |name: &str, uptime_secs| TunnelState::Connected {
            profile: name.into(),
            uptime_secs,
        };
        for next in [TunnelState::Disconnected, connected("work", 1)] {
            let mut connection = Connection::default();
            connection.set_tunnel(connected("home", 1));
            connection.apply_throughput(throughput(400), Traffic::default(), 3);
            connection.set_tunnel(connected("home", 2));
            assert_eq!(connection.graph_scale().down_bps, 400);
            connection.set_tunnel(next);
            assert!(connection.graph.is_empty());
            assert_eq!(connection.rate, Throughput::default());
            assert_eq!(connection.connections, 0);
        }
    }

    #[test]
    fn a_failed_snapshot_always_leaves_one_reason_in_the_log() {
        for received_event in [false, true] {
            let mut connection = Connection::default();
            if received_event {
                connection.push_log(LogLevel::Error, "offline".into());
            }
            let failed = TunnelState::Failed {
                reason: "offline".into(),
            };
            connection.set_tunnel(failed.clone());
            connection.set_tunnel(failed);
            assert_eq!(connection.log.len(), 1);
            assert_eq!(connection.log[0].message, "offline");
        }
    }

    #[test]
    fn log_keeps_a_fixed_window() {
        let mut connection = Connection::default();
        for step in 0..(LOG_CAPACITY * 2) {
            connection.push_log(LogLevel::Info, format!("строка {step}"));
        }
        assert_eq!(connection.log.len(), LOG_CAPACITY);
        // Строки и их копии для консоли идут вровень.
        assert_eq!(connection.lines.len(), LOG_CAPACITY);
        let last = format!("строка {}", LOG_CAPACITY * 2 - 1);
        assert_eq!(connection.log.back().expect("есть").message, last);
        assert_eq!(connection.lines.last().expect("есть"), &last);
    }

    #[test]
    fn losing_the_daemon_clears_the_tunnel_state() {
        let mut connection = Connection {
            tunnel: TunnelState::Connected {
                profile: penguin_core::id::ProfileId::new("home"),
                uptime_secs: 42,
            },
            connections: 7,
            ..Connection::default()
        };

        connection.mark_offline("служба остановлена");

        assert!(!connection.online);
        assert_eq!(connection.tunnel, TunnelState::Disconnected);
        assert_eq!(connection.connections, 0);
        assert!(connection.error.is_some());
    }

    #[test]
    fn graph_scale_never_divides_by_zero() {
        let connection = Connection::default();
        assert_eq!(connection.graph_scale().down_bps, 1);
        assert_eq!(connection.graph_scale().up_bps, 1);
    }

    #[test]
    fn graph_scale_follows_the_peak() {
        let mut connection = Connection::default();
        connection.apply_throughput(throughput(100), Traffic::default(), 0);
        connection.apply_throughput(throughput(5_000), Traffic::default(), 0);
        connection.apply_throughput(throughput(200), Traffic::default(), 0);
        assert_eq!(connection.graph_scale().down_bps, 5_000);
        assert_eq!(connection.graph_scale().up_bps, 1);
    }

    #[test]
    fn status_marks_the_connection_online() {
        let mut connection = Connection::default();
        connection.mark_offline("нет связи");

        connection.apply_status(&StatusReport {
            state: TunnelState::Disconnected,
            traffic: Traffic::default(),
            rate: Throughput::default(),
            connections: 0,
            rules: 0,
            mode: "tunnel".to_owned(),
            rtt: None,
        });

        assert!(connection.online);
        assert!(connection.error.is_none());
    }
}

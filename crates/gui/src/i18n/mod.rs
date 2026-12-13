//! Локализация: все подписи в одной структуре [`Strings`], язык — её значение
//! ([`ru::STRINGS`], [`en::STRINGS`]); пропущенный перевод не собирается.
//!
//! Язык выбирается до первой отрисовки и меняется на ходу из настроек.

pub mod en;
pub mod ru;

use std::sync::atomic::{AtomicBool, Ordering};

use penguin_config::schema::app::Language;
use penguin_config::schema::dns::DnsMode;
use penguin_config::schema::routing::TunnelMode;

/// Все подписи окна.
#[derive(Debug, Clone, Copy)]
pub struct Strings {
    // --- вкладки ---
    /// Подписи вкладок в порядке [`crate::app::Screen::ALL`].
    pub screens: [&'static str; 4],

    // --- компактное окно ---
    /// Заголовок панели с текущей конфигурацией.
    pub configuration: &'static str,
    /// Профиль.
    pub profile: &'static str,
    /// Сервер.
    pub server: &'static str,
    /// Протокол.
    pub protocol: &'static str,
    /// Задержка до сервера.
    pub latency: &'static str,

    /// Раздел трафика.
    pub traffic: &'static str,
    /// Раздел списка правил.
    pub rules: &'static str,
    /// Раздел событий журнала.
    pub events: &'static str,

    // --- журнал ---
    /// Ошибка сохранения темы.
    pub theme_failed: &'static str,
    /// Демон не отвечает.
    pub daemon_offline: &'static str,
    /// Нет доступа в интернет вне тоннеля.
    pub internet_offline: &'static str,
    /// Доступ в интернет восстановлен.
    pub internet_restored: &'static str,
    /// Служба поднимается.
    pub service_starting: &'static str,
    /// Прав не дали.
    pub service_needs_rights: &'static str,
    /// Истёк срок запуска.
    pub service_silent: &'static str,
    /// Сборка службы отличается.
    pub service_lost: &'static str,
    /// Служба останавливается вместе с окном.
    pub service_stopping: &'static str,

    // --- действия ---
    /// Запустить службу, которая не отвечает.
    pub start_service: &'static str,
    /// Включить тоннель.
    pub connect: &'static str,
    /// Выключить тоннель.
    pub disconnect: &'static str,
    /// Сохранить изменения.
    pub save: &'static str,
    /// Проверить.
    pub probe: &'static str,
    /// Остановить идущую проверку.
    pub probe_stop: &'static str,
    /// Проверить один сервер — действие в строке.
    pub ping: &'static str,
    /// Удалить.
    pub remove: &'static str,
    /// Как выбрать профиль — подсказкой у нижнего края списка.
    pub select_hint: &'static str,
    /// Править.
    pub edit: &'static str,
    /// Поиск по таблице — подсказкой внутри поля.
    pub search: &'static str,

    // --- главный экран ---
    /// Отдано.
    pub uploaded: &'static str,
    /// Принято.
    pub downloaded: &'static str,
    /// Соединений открыто.
    pub connections: &'static str,

    // --- серверы ---
    /// Профилей нет.
    pub no_profiles: &'static str,
    /// Не ответил.
    pub no_answer: &'static str,
    /// Единицы задержки.
    pub millis: &'static str,
    /// Профиль приехал из подписки.
    pub managed: &'static str,
    /// Добавить сервер.
    pub add_server: &'static str,
    /// Заголовок окна выбора протокола.
    pub choose_protocol: &'static str,
    /// Раздел выбора: свой протокол, прямое соединение, I2P.
    pub protocols_special: &'static str,
    /// Видимое название прямого подключения.
    pub direct_label: &'static str,
    /// Предупреждение в редакторе прямого профиля.
    pub direct_warning: &'static str,
    /// Раздел выбора: протоколы поверх UDP и QUIC.
    pub protocols_udp: &'static str,
    /// Раздел выбора: протоколы поверх TCP и TLS.
    pub protocols_tcp: &'static str,
    /// Самостоятельная форма добавления группы.
    pub subscription_add: &'static str,
    /// Настройки существующей группы.
    pub subscription_settings: &'static str,
    /// Предупреждение перед удалением всей группы.
    pub subscription_confirm: &'static str,
    /// В форме новой группы нет ссылки или ключа.
    pub subscription_required: &'static str,
    /// Проверка параметров подписки.
    pub subscription_invalid: &'static str,
    /// Сервер используется тоннелем или правилом.
    pub subscription_in_use: &'static str,
    /// Удаление подтверждено.
    pub subscription_removed: &'static str,
    /// Истекло время запроса.
    pub subscription_timeout: &'static str,
    /// Отправка идентификатора устройства.
    pub subscription_hwid: &'static str,
    /// Раздел параметров устройства.
    pub subscription_device: &'static str,
    /// Штатный заголовок, закреплённый за источником.
    pub subscription_default_agent: &'static str,
    /// Прежний выбор, которого больше нет в списке браузеров.
    pub subscription_saved_agent: &'static str,
    /// Отправка идентификатора в cookie.
    pub subscription_cookie: &'static str,
    /// Тайм-аут в секундах.
    pub subscription_seconds: &'static str,
    /// Раздел настройки маршрутов подписки.
    pub subscription_routing: &'static str,
    /// Разрешение поставщику назначать в том числе прямые маршруты.
    pub subscription_use_rules: &'static str,
    /// Группа правил пользователя.
    pub manual_rules: &'static str,
    /// Правила перед всеми группами.
    pub pinned_rules: &'static str,
    /// Закрепить исключение перед всеми группами.
    pub pin_rule: &'static str,
    /// Вернуть правило в личные.
    pub unpin_rule: &'static str,
    /// Применить маршрут подписки для оставшегося трафика.
    pub provider_default: &'static str,
    /// Проверка в службе не учитывает черновик.
    pub probe_saved: &'static str,
    /// Поднять группу на одну позицию.
    pub move_up: &'static str,
    /// Опустить группу на одну позицию.
    pub move_down: &'static str,
    /// Маршрут подписки для трафика без совпадений в обеих группах.
    pub after_all_rules: &'static str,
    /// Источник управляемых правил в таблице.
    pub provider_rules: &'static str,
    /// Набор правил выбранного сервера.
    pub provider_active: &'static str,
    /// Набор правил другого сервера.
    pub provider_inactive: &'static str,
    /// Глобальная блокировка имеет приоритет над правилами поставщика.
    pub provider_blocked: &'static str,
    /// У подписки нет собственного набора правил.
    pub provider_empty: &'static str,
    /// Обновление по таймеру.
    pub subscription_auto: &'static str,
    /// Интервал в часах.
    pub subscription_hours: &'static str,
    /// Использовать интервал, полученный с сервера подписки.
    pub subscription_provider_interval: &'static str,
    /// Краткий заголовок уведомления о завершённой синхронизации.
    pub subscription_notified: &'static str,
    /// Уведомлять о результате.
    pub subscription_notify: &'static str,
    /// Обновление при запуске.
    pub subscription_on_open: &'static str,
    /// Проверка задержки при запуске.
    pub subscription_ping: &'static str,
    /// Подключение при запуске.
    pub subscription_connect: &'static str,
    /// Настройки отображения группы.
    pub subscription_view: &'static str,
    /// Скрыть адреса и редактор серверов.
    pub subscription_hide: &'static str,
    /// Разрешить сворачивать группу.
    pub subscription_collapse: &'static str,
    /// Порядок серверов в группе.
    pub subscription_sort: &'static str,
    /// Порядок источника, по задержке, по имени.
    pub subscription_orders: [&'static str; 3],
    /// Кнопка «обновить по подписке».
    pub subscription_refresh: &'static str,
    /// Журнал: подписка обновлена (дальше число серверов).
    pub subscription_updated: &'static str,
    /// Журнал: подписка не обновлена (дальше причина).
    pub subscription_failed: &'static str,
    /// Журнал: страны серверов не определены (дальше причина).
    pub countries_failed: &'static str,
    /// Заголовок окна «как добавить WireGuard».
    pub wireguard_add: &'static str,
    /// Добавить WireGuard вручную (форма).
    pub wireguard_manual: &'static str,
    /// Добавить WireGuard из файла `.conf`.
    pub wireguard_from_conf: &'static str,
    /// Заголовок окна выбора файла `.conf`.
    pub import_conf_title: &'static str,
    /// Подпись вида файла `.conf` в окне выбора.
    pub wireguard_configs: &'static str,
    /// Журнал: файл `.conf` не разобран (дальше причина).
    pub import_conf_failed: &'static str,
    /// Протокол профиля этой сборке неизвестен.
    pub protocol_unknown: &'static str,

    // --- развёртывание сервера Pingwin ---
    /// Заголовок окна развёртывания.
    pub deploy_server: &'static str,
    /// Отмена.
    pub cancel: &'static str,
    /// Порт SSH.
    pub ssh_port: &'static str,
    /// Пользователь SSH.
    pub ssh_user: &'static str,
    /// Пароль SSH.
    pub ssh_password: &'static str,
    /// Подсказка в поле пароля SSH: пусто — ключ или агент.
    pub ssh_password_hint: &'static str,
    /// Файл ключа SSH.
    pub ssh_key_file: &'static str,
    /// Доменное имя сервера.
    pub deploy_domain: &'static str,
    /// Подсказка под доменом: имя уже указывает на сервер.
    pub deploy_domain_hint: &'static str,
    /// Порт Pingwin.
    pub deploy_port: &'static str,
    /// Подсказка в поле порта Pingwin.
    pub deploy_port_hint: &'static str,
    /// Почта для Let's Encrypt.
    pub deploy_email: &'static str,
    /// Имя пользователя Pingwin.
    pub deploy_user: &'static str,
    /// Не задан адрес сервера SSH.
    pub need_deploy_host: &'static str,
    /// Не задан домен.
    pub need_deploy_domain: &'static str,
    /// Не задан пользователь SSH.
    pub need_ssh_user: &'static str,
    /// Не задано имя пользователя Pingwin.
    pub need_deploy_user: &'static str,
    /// Порт вне 1..65535.
    pub bad_port: &'static str,
    /// Заданы и пароль, и файл ключа.
    pub password_or_key: &'static str,
    /// Развёртывание закончилось без ссылки.
    pub deploy_no_link: &'static str,
    /// Развёртывание не удалось.
    pub deploy_failed: &'static str,
    /// Развёртывание завершено.
    pub deploy_finished: &'static str,
    /// Этапы развёртывания.
    pub stage_inspect: &'static str,
    /// Этап: Docker.
    pub stage_docker: &'static str,
    /// Этап: память под сборку.
    pub stage_memory: &'static str,
    /// Этап: исходники.
    pub stage_source: &'static str,
    /// Этап: сборка образа.
    pub stage_build: &'static str,
    /// Этап: сертификат.
    pub stage_cert: &'static str,
    /// Этап: ключи и пользователи.
    pub stage_keys: &'static str,
    /// Этап: запуск.
    pub stage_start: &'static str,
    /// Этап: брандмауэр.
    pub stage_firewall: &'static str,
    /// Этап: проверка снаружи.
    pub stage_check: &'static str,
    /// Этап: ссылка.
    pub stage_link: &'static str,
    /// Новый сервер.
    pub new_server: &'static str,
    /// Правка сервера.
    pub edit_server: &'static str,
    /// Имя профиля.
    pub server_name: &'static str,
    /// Адрес сервера.
    pub server_address: &'static str,
    /// Пример адреса — подсказкой внутри поля.
    pub server_address_example: &'static str,
    /// Пример полосы приёма.
    pub bandwidth_down_example: &'static str,
    /// Пример полосы отдачи.
    pub bandwidth_up_example: &'static str,
    /// Что вписать в поле имени TLS.
    pub sni_example: &'static str,
    /// Что вписать в поле обфускации.
    pub obfs_example: &'static str,
    /// Пароль.
    pub password: &'static str,
    /// Имя пользователя.
    pub username: &'static str,
    /// Адрес прокси.
    pub proxy_address: &'static str,
    /// Пример адреса прокси SOCKS5.
    pub socks_address_example: &'static str,
    /// Поле можно не заполнять — подсказкой внутри него.
    pub optional_hint: &'static str,
    /// Пускать ли UDP через прокси.
    pub proxy_udp: &'static str,
    /// То же под TLS: датаграммы в него не заворачиваются, DNS уходит открыто.
    pub proxy_udp_plain: &'static str,
    /// Имя для TLS.
    pub sni: &'static str,
    /// Чем переносится поток: голый TCP, gRPC, XHTTP.
    pub transport: &'static str,
    /// Метод шифрования.
    pub method: &'static str,
    /// UUID пользователя.
    pub uuid: &'static str,
    /// Чем шифруется соединение до сервера.
    pub security: &'static str,
    /// Управление перегрузкой у QUIC.
    pub congestion: &'static str,
    /// Чем едут датаграммы.
    pub udp_mode: &'static str,
    /// Не задан UUID.
    pub need_uuid: &'static str,
    /// Значение не разбирается как UUID.
    pub bad_uuid: &'static str,
    /// В ссылке нет UUID.
    pub link_no_uuid: &'static str,
    /// Не задан метод шифрования.
    pub need_method: &'static str,
    /// Путь запроса у переносов поверх HTTP.
    pub path: &'static str,
    /// Пример пути.
    pub path_example: &'static str,
    /// Заголовок `Host` у них же.
    pub http_host: &'static str,
    /// Пароль обфускации.
    pub obfs: &'static str,
    /// Не задано имя пользователя.
    pub need_username: &'static str,
    /// Отдача.
    pub bandwidth_up: &'static str,
    /// Приём.
    pub bandwidth_down: &'static str,
    /// Не проверять сертификат.
    pub insecure: &'static str,
    /// Отпечаток цепочки сертификатов.
    pub chain_fingerprint: &'static str,
    /// Что вписать в поле отпечатка цепочки.
    pub chain_fingerprint_example: &'static str,
    /// Приватный ключ.
    pub private_key: &'static str,
    /// Не задан приватный ключ.
    pub need_private_key: &'static str,
    /// Публичный ключ сервера.
    pub server_public_key: &'static str,
    /// Не задан публичный ключ сервера.
    pub need_server_public_key: &'static str,
    /// Предварительный ключ.
    pub preshared_key: &'static str,
    /// Адрес интерфейса внутри тоннеля.
    pub interface_address: &'static str,
    /// Что вписать в адрес интерфейса.
    pub interface_address_example: &'static str,
    /// Не задан адрес интерфейса.
    pub need_interface_address: &'static str,
    /// Адрес IPv6 интерфейса.
    pub interface_address_v6: &'static str,
    /// Серверы имён внутри тоннеля.
    pub tunnel_dns: &'static str,
    /// Что вписать в серверы имён.
    pub tunnel_dns_example: &'static str,
    /// Наибольший размер пакета.
    pub mtu: &'static str,
    /// Что вписать в MTU.
    pub mtu_example: &'static str,
    /// Как часто напоминать о себе.
    pub keepalive: &'static str,
    /// Что вписать в интервал.
    pub keepalive_example: &'static str,
    /// Учётные данные для заголовка `Authorization`.
    pub authorization: &'static str,
    /// Что вписать в публичный ключ Reality.
    pub reality_public_key_example: &'static str,
    /// Короткий идентификатор Reality.
    pub reality_short_id: &'static str,
    /// Что вписать в короткий идентификатор Reality.
    pub reality_short_id_example: &'static str,
    /// Имя сайта, за который выдаёт себя сервер Reality.
    pub reality_server_name: &'static str,
    /// Что вписать в имя сайта Reality.
    pub reality_server_name_example: &'static str,
    /// Подпись поля `flow` у VLESS.
    pub flow: &'static str,
    /// Что вписать в поле `flow`.
    pub flow_example: &'static str,
    /// Что вписать в ключ сервера Pingwin.
    pub pingwin_key_example: &'static str,
    /// Не задан адрес.
    pub need_server: &'static str,
    /// Не задан пароль.
    pub need_password: &'static str,
    /// Адрес не разбирается.
    pub bad_server: &'static str,
    /// Поле для вставки ссылки-приглашения.
    pub link: &'static str,
    /// Что вписать в поле ссылки.
    pub link_example: &'static str,
    /// Строка не похожа на ссылку-приглашение.
    pub link_not_a_link: &'static str,
    /// В ссылке нет адреса.
    pub link_no_host: &'static str,
    /// Адрес в ссылке не разбирается.
    pub link_bad_host: &'static str,
    /// В ссылке нет пароля.
    pub link_no_password: &'static str,
    /// В ссылке перенос, которого клиент не говорит.
    pub link_unsupported_transport: &'static str,
    /// Идентичность пользователя VMess: UUID или произвольный текст.
    pub vmess_id: &'static str,
    /// Не задана идентичность VMess.
    pub need_vmess_id: &'static str,
    /// Недопустимый режим VMess.
    pub bad_alter_id: &'static str,

    // --- правила ---
    /// Куда идёт всё остальное — полем сводки.
    pub mode: &'static str,
    /// Причина выбора маршрута в журнале, если ни одна группа не подошла.
    pub rest: &'static str,
    /// Подпись выбора маршрута для трафика, не попавшего ни в одну группу.
    pub unmatched_traffic: &'static str,
    /// Общий режим, если у подписок есть собственный маршрут по умолчанию.
    pub global_mode: &'static str,
    /// Правил нет.
    pub no_rules: &'static str,
    /// Заголовок столбца с именем правила.
    pub rule: &'static str,
    /// Заголовок столбца с условием.
    pub condition: &'static str,
    /// Заголовок столбца с действием.
    pub action: &'static str,
    /// Правило выключено — меткой в строке.
    pub rule_off: &'static str,
    /// Как включить или выключить правило — подсказкой у нижнего края таблицы.
    pub toggle_hint: &'static str,
    /// Проверить правило — кнопкой над таблицей.
    pub probe_rule: &'static str,
    /// Проверка правил.
    pub rule_probe: &'static str,
    /// Что покажет проверка — строкой на месте ещё не полученного ответа.
    pub probe_hint: &'static str,
    /// Куда.
    pub destination: &'static str,
    /// Какое приложение.
    pub process: &'static str,
    /// Имя правила.
    pub rule_name: &'static str,
    /// Раздел приложений в окне группы.
    pub apps_section: &'static str,
    /// Раздел сайтов и адресов.
    pub hosts_section: &'static str,
    /// Что можно вписать в строку адресов.
    pub hosts_hint: &'static str,
    /// Раздел портов.
    pub ports_section: &'static str,
    /// Что можно вписать в строку портов.
    pub ports_hint: &'static str,
    /// Пустой раздел не сужает группу.
    pub empty_means_any: &'static str,
    /// Пометка `=домен` в списке адресов.
    pub host_exact: &'static str,
    /// Пометка `*слово*` в списке адресов.
    pub host_keyword: &'static str,
    /// Пометка `.зона` в списке адресов.
    pub host_zone: &'static str,
    /// Пометка кода страны в списке адресов.
    pub host_country: &'static str,
    /// Любой вид трафика.
    pub traffic_any: &'static str,
    /// База GeoIP не дошла до службы.
    pub geoip_not_sent: &'static str,
    /// i2pd не дошёл до службы.
    pub i2pd_not_sent: &'static str,
    /// Окно качает i2pd и передаёт службе.
    pub i2pd_downloading: &'static str,
    /// i2pd дошёл до службы.
    pub i2pd_installed: &'static str,
    /// Задержку I2P мерить не к чему, пока он не подключён.
    pub i2p_probe_after_connect: &'static str,
    /// Поле outproxy I2P: подпись говорит, кто видит трафик.
    pub i2p_outproxy: &'static str,
    /// Подсказка в поле outproxy: пусто — умолчание протокола.
    pub i2p_outproxy_example: &'static str,
    /// Вместо адреса сервера у I2P: адреса нет, есть сеть.
    pub i2p_network: &'static str,
    /// В разделе адресов или портов пусто.
    pub values_empty: &'static str,
    /// Набранного в разделе нет.
    pub values_not_found: &'static str,
    /// Добавить правило.
    pub add_rule: &'static str,
    /// Новое правило.
    pub new_rule: &'static str,
    /// Заголовок окна правки группы.
    pub edit_rule: &'static str,
    /// Имя правила, которое не назвали.
    pub unnamed_rule: &'static str,
    /// Действие «мимо тоннеля».
    pub action_direct: &'static str,
    /// Действие «через тоннель».
    pub action_tunnel: &'static str,
    /// Действие «оборвать».
    pub action_block: &'static str,
    /// Поиск по приложениям.
    pub app_search: &'static str,
    /// Список приложений пуст.
    pub no_apps: &'static str,
    /// Поиск ничего не нашёл.
    pub nothing_found: &'static str,
    /// Показать программу файлом — кнопкой рядом с поиском.
    pub pick_app: &'static str,
    /// Заголовок системного окна выбора файла.
    pub pick_app_title: &'static str,
    /// Как назван вид исполняемых файлов в окне выбора.
    pub programs: &'static str,
    /// Окно выбора файла не открылось.
    pub pick_failed: &'static str,
    /// Кнопка импорта списка правил.
    pub import_rules: &'static str,
    /// Заголовок окна выбора списка правил.
    pub import_title: &'static str,
    /// Как назван вид файлов со списками правил.
    pub rule_lists: &'static str,
    /// Файл списка не прочитался.
    pub import_failed: &'static str,
    /// В списке нет ничего, что набор выразит.
    pub import_empty: &'static str,
    /// Сколько групп добавлено.
    pub imported_groups: &'static str,
    /// Сколько строк пропущено.
    pub skipped_lines: &'static str,
    /// Кнопка выгрузки списка правил.
    pub export_rules: &'static str,
    /// Заголовок окна сохранения списка правил.
    pub export_title: &'static str,
    /// Файл списка не записался.
    pub export_failed: &'static str,
    /// Сколько групп выгружено.
    pub exported_groups: &'static str,
    /// Сколько групп Surge выразил не целиком.
    pub skipped_groups: &'static str,
    /// Плашка журнала: что делают кнопки мыши.
    pub log_hint: &'static str,
    /// Плашка отмотанного журнала: вернуться к новым строкам.
    pub to_tail: &'static str,
    /// Заголовок окна правила по соединению.
    pub flow_rule: &'static str,
    /// Перед нынешним решением.
    pub decided_now: &'static str,
    /// Ловить адрес.
    pub catch_address: &'static str,
    /// Ловить приложение.
    pub catch_app: &'static str,
    /// Путь приложения служба не прислала.
    pub path_unknown: &'static str,
    /// Раздел «в какую группу».
    pub into_group: &'static str,
    /// Пункт новой группы.
    pub new_group: &'static str,
    /// Кнопка окна правила.
    pub add: &'static str,
    /// Строка журнала после добавления.
    pub added_to_group: &'static str,
    /// Предупреждение о применении черновика при сохранении из журнала.
    pub save_all_rules: &'static str,

    // --- журнал ---
    /// Метка ошибки.
    pub level_error: &'static str,
    /// Метка предупреждения.
    pub level_warning: &'static str,

    // --- настройки ---
    /// Переключатель включён — значением у правого края строки.
    pub on: &'static str,
    /// Переключатель выключен.
    pub off: &'static str,
    /// Раздел запуска.
    pub startup: &'static str,
    /// Раздел сети.
    pub network: &'static str,
    /// Раздел обхода DPI.
    pub dpi: &'static str,
    /// Переключатель обработки первой посылки.
    pub dpi_enabled: &'static str,
    /// Ограничение прямыми подключениями.
    pub dpi_direct_only: &'static str,
    /// Стратегия обработки первой посылки.
    pub dpi_strategy: &'static str,
    /// Стратегии в порядке переключения.
    pub dpi_strategies: [&'static str; 3],
    /// Точки разделения.
    pub dpi_split: &'static str,
    /// Подписи наборов точек разреза.
    pub dpi_positions: [&'static str; 4],
    /// Точки, заданные вручную в файле.
    pub dpi_custom: &'static str,
    /// Пауза между частями.
    pub dpi_delay: &'static str,
    /// TTL первой части в режиме disorder.
    pub dpi_ttl: &'static str,
    /// Изменение регистра в заголовке Host.
    pub dpi_http_case: &'static str,
    /// Способы изменения регистра поля и имени узла.
    pub dpi_http_cases: [&'static str; 4],
    /// Раздел журнала.
    pub log: &'static str,
    /// Запускать при входе в систему.
    pub autostart: &'static str,
    /// Подключаться при запуске.
    pub autoconnect: &'static str,
    /// Kill switch.
    pub kill_switch: &'static str,
    /// Локальная сеть мимо тоннеля.
    pub allow_lan: &'static str,
    /// Забирать маршрут IPv4 по умолчанию.
    pub capture_default_route: &'static str,
    /// Перехват запросов имён.
    pub dns_hijack: &'static str,
    /// Подробность журнала службы.
    pub verbose_log: &'static str,
    /// Язык окна.
    pub language: &'static str,
    /// Поддержка IPv6 внутри TUN без установки системных маршрутов.
    pub ipv6: &'static str,
    /// Раздел DNS.
    pub dns: &'static str,
    /// Как отвечать на запросы имён.
    pub dns_mode: &'static str,
    /// Режим DNS: подставные адреса.
    pub dns_fake_ip: &'static str,
    /// Режим DNS: настоящие адреса через свои серверы имён.
    pub dns_resolve: &'static str,
    /// Режим DNS: как решит система.
    pub dns_system: &'static str,
    /// Раздел локальных прокси.
    pub local_proxy: &'static str,
    /// Локальный SOCKS5; адрес дописывается следом.
    pub socks_proxy: &'static str,
    /// Локальный HTTP-прокси; адрес дописывается следом.
    pub http_proxy: &'static str,
    /// Значок в Dock.
    #[cfg(target_os = "macos")]
    pub dock_icon: &'static str,

    // --- обновления ---
    /// Раздел обновлений.
    pub updates: &'static str,
    /// Проверять обновления при запуске.
    pub check_updates: &'static str,
    /// «Версия» в строке «Версия 0.7.2, доступна 0.8.0».
    pub version: &'static str,
    /// «доступна» в той же строке.
    pub update_available: &'static str,
    /// Установлена последняя.
    pub update_latest: &'static str,
    /// Начало строки с причиной отказа.
    pub update_failed: &'static str,
    /// Кнопка проверки.
    pub update_check: &'static str,
    /// Кнопка установки.
    pub update_install: &'static str,
    /// Заголовок окна с предложением обновиться.
    pub update_title: &'static str,

    // --- значок в лотке ---
    /// Пункт меню значка: достать окно из лотка.
    pub tray_show: &'static str,
    /// Пункт меню значка: выйти из программы.
    pub tray_quit: &'static str,
}

/// `true` — английский.
static ENGLISH: AtomicBool = AtomicBool::new(false);

/// Возвращает, нужно ли пересобрать меню.
pub fn set_language(language: Language) -> bool {
    let english = language == Language::En;
    ENGLISH.swap(english, Ordering::Relaxed) != english
}

/// Подписи текущего языка; умолчание — русский.
pub fn s() -> &'static Strings {
    if ENGLISH.load(Ordering::Relaxed) {
        &en::STRINGS
    } else {
        &ru::STRINGS
    }
}

/// Название языка на нём самом: найти свой язык должен и тот, кто не читает текущий.
pub fn language_name(language: Language) -> &'static str {
    match language {
        Language::Ru => "Русский",
        Language::En => "English",
    }
}

/// Подпись режима DNS.
pub fn dns_mode_label(mode: DnsMode) -> &'static str {
    match mode {
        DnsMode::FakeIp => s().dns_fake_ip,
        DnsMode::Resolve => s().dns_resolve,
        DnsMode::System => s().dns_system,
    }
}

/// Подпись режима: те же слова, что у действий групп.
pub fn mode_label(mode: TunnelMode) -> &'static str {
    match mode {
        TunnelMode::Tunnel => s().action_tunnel,
        TunnelMode::Direct => s().action_direct,
        TunnelMode::Block => s().action_block,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Все языки; `Language` себя не перечисляет.
    const TABLES: [(&str, &Strings); 2] = [("ru", &ru::STRINGS), ("en", &en::STRINGS)];

    #[test]
    fn no_label_is_empty_in_any_language() {
        for (name, table) in TABLES {
            let all = [
                table.theme_failed,
                table.daemon_offline,
                table.internet_offline,
                table.internet_restored,
                table.connect,
                table.disconnect,
                table.save,
                table.probe,
                table.probe_stop,
                table.ping,
                table.remove,
                table.select_hint,
                table.edit,
                table.search,
                table.uploaded,
                table.downloaded,
                table.connections,
                table.no_profiles,
                table.no_answer,
                table.millis,
                table.managed,
                table.add_server,
                table.choose_protocol,
                table.protocols_special,
                table.protocols_udp,
                table.protocols_tcp,
                table.subscription_add,
                table.subscription_settings,
                table.subscription_confirm,
                table.subscription_required,
                table.subscription_invalid,
                table.subscription_in_use,
                table.subscription_removed,
                table.subscription_timeout,
                table.subscription_hwid,
                table.subscription_device,
                table.subscription_default_agent,
                table.subscription_saved_agent,
                table.subscription_cookie,
                table.subscription_seconds,
                table.subscription_routing,
                table.subscription_use_rules,
                table.manual_rules,
                table.pinned_rules,
                table.pin_rule,
                table.unpin_rule,
                table.provider_default,
                table.probe_saved,
                table.move_up,
                table.move_down,
                table.after_all_rules,
                table.provider_rules,
                table.provider_active,
                table.provider_inactive,
                table.provider_blocked,
                table.provider_empty,
                table.subscription_auto,
                table.subscription_hours,
                table.subscription_provider_interval,
                table.subscription_notified,
                table.subscription_notify,
                table.subscription_on_open,
                table.subscription_ping,
                table.subscription_connect,
                table.subscription_view,
                table.subscription_hide,
                table.subscription_collapse,
                table.subscription_sort,
                table.subscription_orders[0],
                table.subscription_orders[1],
                table.subscription_orders[2],
                table.subscription_refresh,
                table.subscription_updated,
                table.subscription_failed,
                table.countries_failed,
                table.wireguard_add,
                table.wireguard_manual,
                table.wireguard_from_conf,
                table.import_conf_title,
                table.wireguard_configs,
                table.import_conf_failed,
                table.protocol_unknown,
                table.deploy_server,
                table.cancel,
                table.ssh_port,
                table.ssh_user,
                table.ssh_password,
                table.ssh_password_hint,
                table.ssh_key_file,
                table.deploy_domain,
                table.deploy_domain_hint,
                table.deploy_port,
                table.deploy_port_hint,
                table.deploy_email,
                table.deploy_user,
                table.need_deploy_host,
                table.need_deploy_domain,
                table.need_ssh_user,
                table.need_deploy_user,
                table.bad_port,
                table.password_or_key,
                table.deploy_no_link,
                table.deploy_failed,
                table.deploy_finished,
                table.stage_inspect,
                table.stage_docker,
                table.stage_memory,
                table.stage_source,
                table.stage_build,
                table.stage_cert,
                table.stage_keys,
                table.stage_start,
                table.stage_firewall,
                table.stage_check,
                table.stage_link,
                table.username,
                table.proxy_address,
                table.socks_address_example,
                table.optional_hint,
                table.proxy_udp,
                table.proxy_udp_plain,
                table.vmess_id,
                table.need_vmess_id,
                table.bad_alter_id,
                table.new_server,
                table.edit_server,
                table.server_name,
                table.server_address,
                table.password,
                table.sni,
                table.transport,
                table.method,
                table.uuid,
                table.security,
                table.congestion,
                table.udp_mode,
                table.need_uuid,
                table.bad_uuid,
                table.link_no_uuid,
                table.link_unsupported_transport,
                table.need_method,
                table.path,
                table.path_example,
                table.http_host,
                table.obfs,
                table.need_username,
                table.bandwidth_up,
                table.bandwidth_down,
                table.insecure,
                table.chain_fingerprint,
                table.chain_fingerprint_example,
                table.private_key,
                table.need_private_key,
                table.server_public_key,
                table.need_server_public_key,
                table.preshared_key,
                table.interface_address,
                table.interface_address_example,
                table.need_interface_address,
                table.interface_address_v6,
                table.tunnel_dns,
                table.tunnel_dns_example,
                table.mtu,
                table.mtu_example,
                table.keepalive,
                table.keepalive_example,
                table.authorization,
                table.reality_public_key_example,
                table.reality_short_id,
                table.reality_short_id_example,
                table.reality_server_name,
                table.reality_server_name_example,
                table.flow,
                table.flow_example,
                table.pingwin_key_example,
                table.direct_label,
                table.direct_warning,
                table.need_server,
                table.need_password,
                table.bad_server,
                table.mode,
                table.rest,
                table.unmatched_traffic,
                table.global_mode,
                table.no_rules,
                table.rule,
                table.condition,
                table.action,
                table.rule_off,
                table.toggle_hint,
                table.probe_rule,
                table.rule_probe,
                table.probe_hint,
                table.destination,
                table.process,
                table.rule_name,
                table.apps_section,
                table.hosts_section,
                table.hosts_hint,
                table.ports_section,
                table.ports_hint,
                table.empty_means_any,
                table.host_exact,
                table.host_keyword,
                table.host_zone,
                table.host_country,
                table.traffic_any,
                table.geoip_not_sent,
                table.i2pd_not_sent,
                table.i2pd_downloading,
                table.i2pd_installed,
                table.i2p_probe_after_connect,
                table.i2p_outproxy,
                table.i2p_outproxy_example,
                table.i2p_network,
                table.values_empty,
                table.values_not_found,
                table.add_rule,
                table.new_rule,
                table.edit_rule,
                table.unnamed_rule,
                table.app_search,
                table.no_apps,
                table.nothing_found,
                table.pick_app,
                table.pick_app_title,
                table.programs,
                table.pick_failed,
                table.import_rules,
                table.import_title,
                table.rule_lists,
                table.import_failed,
                table.import_empty,
                table.imported_groups,
                table.skipped_lines,
                table.export_rules,
                table.export_title,
                table.export_failed,
                table.exported_groups,
                table.skipped_groups,
                table.log_hint,
                table.to_tail,
                table.flow_rule,
                table.decided_now,
                table.catch_address,
                table.catch_app,
                table.path_unknown,
                table.into_group,
                table.new_group,
                table.add,
                table.added_to_group,
                table.save_all_rules,
                table.level_error,
                table.level_warning,
                table.on,
                table.off,
                table.startup,
                table.network,
                table.dpi,
                table.dpi_enabled,
                table.dpi_direct_only,
                table.dpi_strategy,
                table.dpi_split,
                table.dpi_custom,
                table.dpi_delay,
                table.dpi_ttl,
                table.dpi_http_case,
                table.log,
                table.autostart,
                table.autoconnect,
                table.kill_switch,
                table.allow_lan,
                table.capture_default_route,
                table.dns_hijack,
                table.verbose_log,
                table.language,
                table.ipv6,
                table.dns,
                table.dns_mode,
                table.dns_fake_ip,
                table.dns_resolve,
                table.dns_system,
                table.local_proxy,
                table.socks_proxy,
                table.http_proxy,
                table.updates,
                table.check_updates,
                table.version,
                table.update_available,
                table.update_latest,
                table.update_failed,
                table.update_check,
                table.update_install,
                table.update_title,
                table.tray_show,
                table.tray_quit,
            ];

            for label in all
                .into_iter()
                .chain(table.screens)
                .chain(table.dpi_strategies)
                .chain(table.dpi_positions)
                .chain(table.dpi_http_cases)
            {
                assert!(!label.trim().is_empty(), "пустая подпись в языке `{name}`");
            }
        }
    }

    #[test]
    fn tunnel_actions_are_told_apart() {
        for (name, table) in TABLES {
            let labels = [table.connect, table.disconnect, table.start_service];
            let unique: std::collections::HashSet<&str> = labels.into_iter().collect();
            assert_eq!(
                unique.len(),
                labels.len(),
                "совпадающие команды в языке `{name}`"
            );
        }
    }

    #[test]
    fn actions_are_told_apart() {
        for (name, table) in TABLES {
            let labels = [table.action_tunnel, table.action_direct, table.action_block];
            let unique: std::collections::HashSet<&str> = labels.into_iter().collect();
            assert_eq!(
                unique.len(),
                labels.len(),
                "совпадающие действия в языке `{name}`"
            );
        }
    }

    #[test]
    fn the_default_language_is_russian() {
        assert_eq!(s().save, ru::STRINGS.save);
    }
}

<div align="center">

<img src="assets/icon.svg" width="80" alt="">

# Penguin

**VPN-клиент с раздельным тоннелированием по приложениям и адресам.**

[![Rust 1.98](https://img.shields.io/badge/Rust-1.98-2563EB?style=flat-square&labelColor=242938&logo=rust&logoColor=white)](rust-toolchain.toml)
[![Windows x64](https://img.shields.io/badge/Windows-x64-2563EB?style=flat-square&labelColor=242938)](crates/platform)
[![macOS arm64 и x64](https://img.shields.io/badge/macOS-arm64%20%7C%20x64-2563EB?style=flat-square&labelColor=242938)](crates/platform)
[![Linux x64](https://img.shields.io/badge/Linux-x64-2563EB?style=flat-square&labelColor=242938)](crates/platform)

[Быстрый старт](#быстрый-старт) · [Возможности](#возможности) · [Технологии](#технологии) · [Сборка](#сборка-из-исходников) · [Документация](#документация)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screens/servers-dark.png">
  <img src="assets/screens/servers-light.png" width="740" alt="Вкладка «Серверы» с личными профилями и серверами из подписки">
</picture>
<br>
<sub>На всех скриншотах профили, подписки, адреса серверов и показатели соединения вымышлены.</sub>

</div>

## Быстрый старт

1. Распакуйте [архив для своей системы](https://github.com/Saviartache/Penguin/releases/latest) и запустите Penguin от обычного пользователя. Для установки или восстановления службы клиент сам запросит права.
2. На вкладке **Серверы** нажмите **Добавить сервер** или **Добавить подписку**. Для [подписки](docs/subscriptions.md) вставьте ссылку от провайдера.
3. Выберите профиль и нажмите **Подключить**. На вкладке **Правила** задайте исключения для приложений и адресов.

## Возможности

Penguin получает трафик через TUN-адаптер и проверяет правила сверху вниз. По первому совпадению клиент направляет трафик **через тоннель**, пропускает его **напрямую** или **блокирует** соединение. Если совпадений нет, действует **Общий режим**.

| Задача | Как это сделать |
| --- | --- |
| **Сменить профиль** | Нажмите на имя профиля в компактном окне или выберите строку на вкладке **Серверы**. Если тоннель уже работает, Penguin переподключится автоматически. |
| **Выбрать приложение** | Укажите имя, путь или шаблон пути к исполняемому файлу. Penguin определяет владельца соединения по локальному порту средствами ОС. |
| **Задать условия маршрутизации** | Используйте домен, суффикс, подстроку, регулярное выражение, CIDR, порт, диапазон, GeoIP, GeoSite или вид трафика. Условия можно объединять через `all`, `any` и `not`. |
| **Проверить маршрут** | Команда `rules explain` показывает сработавшее правило и те, которые сработали бы без него. |
| **Настроить DNS** | Выберите серверы UDP или DNS over TLS. Встроенный DNS поддерживает FakeIP, кеш и `hosts`. |
| **Ограничить доступ** | Включите Kill switch и отдельно настройте доступ к локальной сети. |
| **Запустить прокси** | Используйте локальный SOCKS5 или HTTP-прокси без прав администратора. |

<p align="center">
  <a href="assets/screens/light.png"><img src="assets/screens/light.png" width="46%" alt="Входящий и исходящий трафик в светлой теме"></a>
  &nbsp;
  <a href="assets/screens/dark.png"><img src="assets/screens/dark.png" width="46%" alt="Входящий и исходящий трафик в тёмной теме"></a>
  <br>
  <sub>Компактное окно в светлой и тёмной темах.</sub>
</p>

<details>
<summary>Как читать графики трафика</summary>

Справа от заголовка «Трафик» показано время с момента подключения в формате `ЧЧ:ММ:СС`. Без подключения таймер показывает `00:00:00`.

Верхняя линия показывает скорость приёма, нижняя — скорость передачи. На графиках видны до 60 секундных замеров текущего подключения. Точка справа соответствует числу над графиком. Без подключения обе линии идут по нижнему краю сетки с нулевой скоростью.

Шкала общая для обеих линий. За максимум берётся пик за последнюю минуту, но не меньше 64 КБ/с. Чтобы были видны небольшие скорости, высота линии пропорциональна квадратному корню из скорости.

</details>

### Протоколы

Собственный протокол [Pingwin](protocols/pingwin) работает поверх HTTP/3. Его [сервер](servers/pingwin) входит в репозиторий.

В [`protocols/`](protocols) также есть реализации WireGuard, Hysteria 2, TUIC, Juicity, AnyTLS, VLESS, VMess, Trojan, Shadowsocks, NaiveProxy, MASQUE, TrustTunnel и SOCKS5. Для I2P отдельно установите i2pd. Возможности и ограничения каждого протокола описаны в документации его крейта.

**Настройки → Обход DPI** управляют первой посылкой TCP. Можно разделить
запись TCP, уменьшить TTL первого фрагмента или разделить ClientHello на записи TLS.
На несовместимом транспорте обработка пропускается, маршрут сохраняется.
Для работы без VPN выберите профиль **Direct**. Сайты увидят ваш IP-адрес.
Блокировку по IP эти методы не обходят. [Совместимость и ограничения](docs/dpi.md).

## Технологии

| Часть приложения | Технологии |
| --- | --- |
| Язык | Rust, редакция 2024 |
| Интерфейс | rust-ui-kit, Iced |
| Фоновые задачи | Tokio |
| Транспорт | `quinn`, `rustls`, `h3` |
| Стек TCP/IP | `smoltcp` |

<details>
<summary>Системные компоненты Windows, macOS и Linux</summary>

| Компонент | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Адаптер | `wintun` | `utun` | `/dev/net/tun` |
| Маршруты | IP Helper | `PF_ROUTE` | netlink |
| Kill switch | Windows Firewall | pf | nftables |
| Настройки DNS | `netsh` | `networksetup` | `resolvectl`, `resolv.conf` |
| Владелец соединения | IP Helper | libproc | procfs |
| Служба | SCM | launchd | systemd |
| Права | UAC | Authorization Services | polkit |
| Канал управления | Named pipe | Unix socket | Unix socket |
| Системный слой | `windows-rs` | `nix`, `libc` | `nix`, `libc` |

</details>

<details>
<summary>Устройство клиента и структура репозитория</summary>

Окно, [командная строка](crates/cli/src/args) и служба собраны в одном исполняемом файле.

```text
приложение → penguin-tun → penguin-netstack → penguin-router → Tunnel / Direct / Block
                              │                    ▲
                              ├── penguin-process ─┤  кто владелец: порт → pid → путь
                              ├── penguin-dns ─────┤  fake-IP → домен
                              └── engine::sniff ───┘  SNI из первых байт
```

| Каталог | Назначение |
| --- | --- |
| [`crates/`](crates) | Транспорт, маршрутизация, DNS, служба, GUI и CLI |
| [`protocols/`](protocols) | Реализации протоколов, по крейту на протокол |
| [`servers/`](servers) | Сервер Pingwin для установки на отдельной машине |
| `vendor/rust-ui-kit` | Библиотека компонентов на базе Iced, подключённая как подмодуль |

Протокол открывает соединение по указанному адресу и не зависит от TUN, правил или интерфейса. Контракт описан в [`penguin-proto`](crates/proto).

</details>

## Сборка из исходников

Понадобятся rustup и доступ к репозиторию подмодуля `rust-ui-kit`.

- **Windows x64.** После сборки, перед запуском, положите оригинальную `wintun.dll` версии 0.14.1 рядом с `penguin.exe`. В архиве выпуска она уже есть.
- **Linux.** Для сборки `penguin-gui` нужны заголовки GTK 3. В Debian и Ubuntu установите их командой `sudo apt install libgtk-3-dev`. Для значка в лотке при запуске нужен `libayatana-appindicator3-1` или `libappindicator3-1`. Без него окно работает, но значок не появится.

```sh
git clone --recurse-submodules git@github.com:Saviartache/Penguin.git
cd Penguin
cargo build --locked --workspace
cargo run --locked -p penguin-app
```

Если у вас уже есть копия репозитория без подмодулей, перед сборкой выполните `git submodule update --init --recursive`.

Сборка и `bash scripts/check.sh` используют один каталог Cargo (по умолчанию `target/`).
Для экономии места профили `dev` и `test` отключают отладочные символы и инкрементальную
компиляцию. Для запуска под отладчиком задайте `CARGO_PROFILE_DEV_DEBUG=2`.

### Диагностика

`doctor` проверяет настройки, профили, правила и права. Команда `rules explain` объясняет выбор маршрута для конкретного приложения и адреса.

```sh
cargo run --locked -p penguin-app -- doctor
cargo run --locked -p penguin-app -- rules explain steamcontent.com:443 --process steam.exe
```

В [`config.toml`](assets/config.example.toml) требуется `version = 3`. Автоматического переноса старых профилей нет. Служба хранит рабочие настройки отдельно в защищённом системном каталоге.

> В папке `Documents\Saviartache's Projects\k7m3v9qx` могут храниться ключи подписок. Проверьте настройки облачной синхронизации.

## Документация

| Руководство | Содержание |
| --- | --- |
| [Запуск и диагностика](docs/startup.md) | Права, служба, журналы и проверка в Windows |
| [Подписки](docs/subscriptions.md) | Импорт серверов, обновления и приоритет правил |
| [Обход DPI](docs/dpi.md) | Совместимость и ограничения транспортов |
| [Пример конфигурации](assets/config.example.toml) | Поля и значения `config.toml` |
| [Правила репозитория](AGENTS.md) | Зависимости, структура крейтов и обработка ошибок |
| [База знаний Obsidian](.obsidian-penguin/Penguin.md) | Протокол Pingwin, его сервер и проверка совместимости |

## Лицензия

[MIT](Cargo.toml)

<div align="center">

<img src="assets/icon.svg" width="80" alt="">

# Penguin

**VPN-клиент с раздельным тоннелированием: по приложениям, по адресам и по тому и другому сразу.**

[![Rust](https://img.shields.io/badge/Rust-1.98-000000?logo=rust&logoColor=white)](rust-toolchain.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#лицензия)
[![Windows](https://img.shields.io/badge/Windows-x64-0078D6?logo=windows&logoColor=white)](crates/platform)
[![macOS](https://img.shields.io/badge/macOS-arm64%20%7C%20x64-000000?logo=apple&logoColor=white)](crates/platform)
[![Linux](https://img.shields.io/badge/Linux-x64-FCC624?logo=linux&logoColor=black)](crates/platform)

<br>

<img src="assets/screens/light.png" alt="Активное подключение и график трафика в светлой теме" width="360">
&nbsp;&nbsp;&nbsp;
<img src="assets/screens/dark.png" alt="Активное подключение и график трафика в тёмной теме" width="360">

<br>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screens/servers-dark.png">
  <img src="assets/screens/servers-light.png" alt="Вкладка «Серверы» с личными профилями и серверами из подписки" width="740">
</picture>

<br>
<sub>Профили, адреса серверов и показатели соединения вымышлены.</sub>

</div>

---

## Что он делает

Забирает трафик машины через TUN-адаптер, узнаёт для каждого соединения
приложение-владельца и адрес назначения и решает: **в тоннель**, **напрямую**
или **оборвать**.

- **Правила по владельцу** — путь, имя или шаблон пути к `.exe`. Владелец
  определяется по локальному порту средствами ОС: без своего драйвера.
- **Правила по назначению** — домен, суффикс, подстрока, regex, CIDR, порт,
  диапазон, GeoIP, GeoSite, вид трафика; складываются в `all` / `any` / `not`.
- **`rules explain`** — показывает сработавшее правило и те, что сработали бы
  без него.
- **Свой DNS** — fake-IP, кеш, hosts, апстримы UDP и DoT.
- **Kill switch и доступ к локальной сети** — переключателями.
- **Локальный SOCKS5 и HTTP-прокси** — без прав администратора.
- **Окно, терминал и служба** — в одном исполняемом файле.

В компактном окне зелёная область сверху показывает приём, синяя в середине —
отдачу, фиолетовая снизу — джиттер. Чем выше показатель относительно остальных,
тем больше места занимает его цвет. Небольшая полоса остаётся у каждого цвета
даже при нуле. Верхняя отметка общей шкалы скоростей равна пику за последнюю
минуту, но не опускается ниже 64 КБ/с. Середина шкалы джиттера — 20 мс.
Для оценки джиттера Penguin через активный тоннель отправляет `HEAD /generate_204`
на `cp.cloudflare.com` не чаще раза в 5 секунд. Число в миллисекундах показывает,
насколько различается время до двух соседних ответов. Пока пары нет или выбран
профиль Direct, на месте числа стоит прочерк.

---

## Протоколы

Pingwin (свой, поверх HTTP/3, с сервером в этом же дереве), WireGuard, Hysteria 2, TUIC,
Juicity, AnyTLS, VLESS, VMess, Trojan, Shadowsocks, NaiveProxy, MASQUE,
TrustTunnel, SOCKS5.

Что умеет и чего не умеет каждый — в документе его крейта в
[`protocols/`](protocols).

**Настройки → Обход DPI** управляют первой посылкой TCP. Можно разделить
запись TCP, уменьшить TTL первого фрагмента или разделить ClientHello на записи TLS.
На несовместимом транспорте обработка пропускается, маршрут сохраняется.
Для работы без VPN выберите профиль **Direct**. Сайты увидят ваш IP-адрес.
Блокировку по IP эти методы не обходят. [Совместимость и ограничения](docs/dpi.md).

---

## Стек

| Слой | Windows | Linux | macOS |
|---|---|---|---|
| Транспорт | `quinn`, `rustls`, `h3` | ← | ← |
| Стек TCP/IP | `smoltcp` | ← | ← |
| Адаптер | `wintun` | `/dev/net/tun` | `utun` |
| Маршруты | IP Helper | netlink | `PF_ROUTE` |
| Kill switch | Windows Firewall | nftables | pf |
| Настройки DNS | `netsh` | `resolvectl`, `resolv.conf` | `networksetup` |
| Владелец соединения | IP Helper | procfs | libproc |
| Служба | SCM | systemd | launchd |
| Права | UAC | polkit | Authorization Services |
| Канал управления | named pipe | unix socket | unix socket |
| Системный слой | `windows-rs` | `nix`, `libc` | `nix`, `libc` |

Асинхронность — `tokio`, окно — `iced`. Разбор команд находится в
[`crates/cli/src/args`](crates/cli/src/args).

---

## Устройство

```
приложение → penguin-tun → penguin-netstack → penguin-router → Tunnel / Direct / Block
                              │                    ▲
                              ├── penguin-process ─┤  кто владелец: порт → pid → путь
                              ├── penguin-dns ─────┤  fake-IP → домен
                              └── engine::sniff ───┘  SNI из первых байт
```

| Каталог | Что там |
|---|---|
| `crates/` | инфраструктура клиента: транспорт, маршрутизация, DNS, демон, GUI, CLI |
| `protocols/` | реализации протоколов, по крейту на протокол |
| `servers/` | серверы для другой машины; сейчас один — `pingwin` |
| `vendor/rust-ui-kit` | UI-кит поверх `iced`, подключён submodule'ом |

Протокол не знает ни про TUN, ни про правила, ни про GUI — он умеет только
открыть соединение к адресу. Всё остальное описано контрактом в `penguin-proto`.

---

## Сборка и запуск

```bash
git clone --recurse-submodules git@github.com:Saviartache/penguin.git
cargo build --locked --workspace
cargo run --locked -p penguin-app
```

Запускайте окно от обычного пользователя. Для первой установки и ремонта
службы Penguin сам запросит права. На Windows x64 для установки положите
оригинальную `wintun.dll` 0.14.1 рядом с `penguin.exe`. В архиве выпуска
она уже есть. Подмодули можно получить через `git submodule update --init --recursive`.

Пользовательские файлы лежат в `Documents\Saviartache's Projects\k7m3v9qx`.
В папке могут быть ключи подписок. Проверьте настройки облачной синхронизации.
Служба хранит рабочие настройки отдельно в защищённом системном каталоге.
Для `config.toml` требуется `version = 3`. Автоматического переноса старых профилей нет.

На Linux значку в лотке нужен gtk — без его заголовков `penguin-gui` не
соберётся:

```bash
sudo apt install libgtk-3-dev
```

Сам appindicator в сборке не участвует: он грузится на запуске, и на машине, где
клиент работает, должен стоять `libayatana-appindicator3-1` или
`libappindicator3-1`. Без него окно работает как прежде — не будет только
значка.

```bash
cargo run -p penguin-app -- doctor
cargo run -p penguin-app -- rules explain steamcontent.com:443 --process steam.exe
```

`doctor` проверяет настройки, профили, правила и права. Все поля настроек — в
[`assets/config.example.toml`](assets/config.example.toml).

---

## Документация

| Где | О чём |
|---|---|
| [Запуск и диагностика](docs/startup.md) | права, служба, форматы настроек, журналы и проверка Windows |
| [`AGENTS.md`](AGENTS.md) | правила репозитория: граф зависимостей, раскладка, ошибки |
| [`.obsidian-penguin`](.obsidian-penguin/Penguin.md) | база знаний Obsidian: протокол Pingwin, его сервер, проверка interop |

---

## Лицензия

MIT

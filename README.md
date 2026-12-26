<div align="center">

# L2X Panel

**Веб-панель для Xray-core с мульти-нодами и гибкими outbounds**

Клиенты подключаются к серверу по VLESS / VMess / Trojan / Shadowsocks / Hysteria2,<br>
а трафик уходит в интернет через выбранный outbound (WireGuard, WARP, NordVPN, PIA, node) или напрямую.

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-2.8.50-cyan)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Xray-core](https://img.shields.io/badge/Xray--core-26.x-purple)
![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu-orange)

[Возможности](#возможности) •
[Установка](#установка) •
[Как это работает](#как-это-работает) •
[Подписки и HTTPS](#подписки-и-https) •
[API](docs/API.md) •
[CLI](#cli-l2x)

</div>

---

## Зачем это

Обычные панели выпускают трафик клиентов с IP самого сервера. L2X Panel решает другую задачу: **один сервер — много выходных IP**. Панель поднимает custom outbounds (WARP, WireGuard, NordVPN, PIA, VLESS…) и ноды, и каждый клиент или каждая страна получает свой выход в интернет. Если outbound падает, балансировщики переводят трафик на живые.

```
 Клиент (Happ, v2RayTun, Hiddify, Clash, sing-box)
        │  VLESS Reality / VMess / Trojan / SS / Hysteria2 / WireGuard
        ▼
 ┌────────────── Сервер с L2X Panel ──────────────┐
 │  Xray-core: inbounds → routing → outbounds     │
 │      ├── lb_least_ping (балансировщик) ────────┼──► лучший из пула
 │      ├── warp / wireguard / vless / node … ────┼──► внешние прокси / ноды
 │      └── direct ───────────────────────────────┼──► IP сервера
 └────────────────────────────────────────────────┘
```

## Возможности

### Xray и протоколы
- **Inbounds**: VLESS (Reality, Vision), VMess, Trojan, Shadowsocks (включая 2022), **Hysteria2**, WireGuard, SOCKS, HTTP, dokodemo-door.
- **Транспорты**: RAW, WebSocket, gRPC, HTTPUpgrade, XHTTP, mKCP; TLS и Reality с генерацией ключей.
- Управление версией Xray-core (установка любого релиза из GitHub), обновление geoip/geosite, редактор DNS, policy, логов.
- Автопроверка новых релизов Xray-core (по умолчанию раз в 12 ч): баннер в панели и уведомление в Telegram. Обновление ставится только после подтверждения; если текущий конфиг не проходит `xray -test` или ядро не стартует, возвращается прежняя версия.

### Outbounds
- Форма и JSON-редактор для VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, WireGuard, freedom, blackhole, DNS.
- Импорт по ссылке (`vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`, `http://`, `wireguard://`).
- **Cloudflare WARP** в один клик, **NordVPN** (NordLynx) с выбором страны.
- Генерация ключей WireGuard и вычисление публичного ключа.
- Балансировщики `leastPing` / `leastLoad` с health-check и fallback.
- Статистика по каждому outbound: трафик, текущая, средняя и пиковая скорость, графики за час и сутки.

### Клиенты
- Лимиты трафика, срок действия, старт с первого подключения, автосброс (день / неделя / месяц).
- Лимиты по IP с автобаном лишних адресов, лимиты трафика на отдельные outbounds.
- **HWID-лимиты устройств**, режим «обязательный HWID».
- Массовые операции (выделить все / снять выделение), QR-коды, конфиги WireGuard, страница клиента.

### Подписки
- Форматы: base64, plain, Xray JSON (с Fragment / Noise / Mux), Clash Meta, sing-box, HTML-страница.
- Отдельный HTTPS-сервер подписок; **сертификаты Let's Encrypt на домен или на IP**, без покупки домена.
- Заголовки Happ: `profile-title`, `subscription-userinfo`, `announce`, `providerid`, `subscription-always-hwid-enable`, `new-url` (автоматический перенос клиентов на новый адрес).

### Администрирование
- Дашборд: CPU, RAM, диск, сеть, онлайн, утилизация каждого outbound.
- 2FA (TOTP), секретный путь панели, защита от перебора пароля.
- Telegram-бот: отчёты, онлайн, трафик, бэкапы, перезапуск Xray, уведомления.
- **REST API** с токенами и **вебхуки**.
- **Мульти-ноды**: установка по SSH (domain/login/pass), sync клиентов/inbounds, нода как outbound (`node_…`), зеркало (полная копия мастера), расписание sync, передача роли master с переносом outbounds.
- Обновление панели из UI (Settings → Система) с подтверждением; обновление каждой ноды с мастера.
- Бэкап и восстановление (файл и Telegram), BBR, speedtest, просмотр логов.
- Русский и английский интерфейс, тёмная и светлая темы.

## Установка

### Требования
- VPS с **Debian 12+** или **Ubuntu 22.04+**, x86_64 или arm64, root-доступ.
- 1 vCPU / 512 МБ RAM достаточно для десятков клиентов.

### Panel vs node

Первый вопрос установщика — **роль** (по умолчанию **нода**):

| `L2X_ROLE` | Что ставится |
|---|---|
| `node` (default) | Лёгкий agent: Xray + nginx front + `/agent/*`, **без веб-UI**. Управление и трафик — только с мастера. |
| `panel` | Полная панель (master): UI, клиенты, группы, ядра, подписки. |

Ядра на мастере настраиваются **пресетами протоколов** (Reality TCP/gRPC, gRPC, WS) — см. [docs/THIN_NODE_PRESETS.md](docs/THIN_NODE_PRESETS.md).

### Установка одной командой

```bash
bash <(curl -Ls https://raw.githubusercontent.com/eliot-voodi/l2x-panel/main/install.sh)
```

Установщик задаст несколько вопросов в интерактивном меню. На каждый вопрос можно просто нажать Enter: подставится значение по умолчанию. Для **panel** пароль и секретный путь генерируются случайно и в конце один раз печатаются в консоль.

```
? Что установить?
    1) Нода (agent) — Xray + sync с мастера, без веб-UI (рекомендуется)
    2) Панель (master) — полный UI, клиенты, ядра, подписки
  Выбор [1]:
? IP или домен сервера [203.0.113.10]:
# далее только для panel: логин, пароль, секретный путь, HTTPS подписок…
```

После подтверждения он поставит Xray-core, nginx, wireguard-tools и Python-окружение, создаст systemd-сервисы, при выборе HTTPS выпустит сертификат и включит HTTPS-сервер подписок, а в конце покажет данные для входа:

```
  ════════════════════ L2X Panel установлена ════════════════════

  Панель:   http://203.0.113.10/<путь>/
  HTTPS:    https://203.0.113.10:2053/<путь>/
  Логин:    admin
  Пароль:   <сгенерированный пароль>

  Меню управления на сервере: l2x
  Сохраните пароль — он больше не будет показан (сброс: l2x reset-password).
```

Если на сервере включён `ufw`, установщик предложит открыть нужные порты.

### Обновление и удаление

Повторный запуск той же команды на сервере с установленной панелью откроет меню:

```
➜ L2X Panel уже установлена
? Что сделать?
    1) Обновить панель (данные и настройки сохраняются)
    2) Удалить панель
    0) Выход
```

То же доступно из CLI: `l2x update` и `l2x uninstall`. При удалении данные в `/var/lib/l2xpanel` и `/etc/l2xpanel` сохраняются, и повторная установка подхватит их.

### Автоматическая установка

Для скриптов и Ansible: флаг `--yes` отключает вопросы, ответы берутся из переменных окружения.

```bash
curl -Ls https://raw.githubusercontent.com/eliot-voodi/l2x-panel/main/install.sh | \
  L2X_PATH=mypanel L2X_SSL=ip bash -s -- --yes
```

Пароль и (если не задан `L2X_PATH`) секретный путь будут сгенерированы и выведены в конце установки. Не коммитьте и не публикуйте реальные пароли.

| Переменная | По умолчанию | Описание |
|---|---|---|
| `L2X_ROLE` | `node` | `node` — thin agent без UI; `panel` — master |
| `L2X_AGENT_TOKEN` | случайный | Bearer для node (`/agent/*`) |
| `L2X_HOST` | внешний IPv4 | IP или домен для ссылок и подписок |
| `L2X_ADMIN` | `admin` | Логин администратора (**panel**) |
| `L2X_PASSWORD` | случайный | Пароль ≥ 8 символов (**panel**) |
| `L2X_PATH` | случайный | Секретный путь панели (**panel**), `-` — без пути |
| `L2X_MODE` | `nginx` | `nginx` — панель на :80 за nginx; `direct` — панель сама слушает `L2X_PORT` |
| `L2X_PORT` | `2053` | Порт панели для `L2X_MODE=direct` |
| `L2X_SSL` | `none` | `ip` или `domain` — выпустить сертификат Let's Encrypt и включить HTTPS-подписки |
| `L2X_DOMAIN` | — | Домен для `L2X_SSL=domain` |
| `L2X_EMAIL` | — | E-mail для Let's Encrypt |
| `XRAY_VERSION` | последний релиз | Версия Xray-core, например `v26.10.31` |
| `L2X_REPO`, `L2X_BRANCH` | этот репозиторий, `main` | Откуда брать код |

Флаги: `--yes` — без вопросов, `--update` — обновить, `--uninstall` — удалить.

### Установка из клона

```bash
git clone https://github.com/eliot-voodi/l2x-panel.git
cd l2x-panel
sudo bash install.sh
```

### Docker

```bash
git clone https://github.com/eliot-voodi/l2x-panel.git && cd l2x-panel
# при необходимости задайте L2XPANEL_PUBLIC_HOST в docker-compose.yml
docker compose up -d --build
docker compose logs -f   # пароль администратора печатается при первом старте
```

Панель будет доступна на `http://<IP>:2053/`. Пароль генерируется при первом запуске и пишется в лог и в `./data/initial_credentials.txt`. Контейнеру нужны `network_mode: host` и `privileged: true` (порты Xray, WireGuard). Для продакшена рекомендуется установка на хост: так проще работают автопродление сертификатов.

## Первые шаги

1. **Inbounds → Добавить**: VLESS Reality создаётся в пару кликов, ключи генерируются автоматически. Клиенты подключаются на `:443` через nginx (см. «Публичный вход :443»).
2. **Outbounds → Добавить**: WARP, WireGuard, NordVPN, PIA или свой прокси; при необходимости включите балансировщик.
3. **Клиенты → Добавить**: выберите outbound (custom, балансировщик или `direct`), лимиты и срок.
4. Отдайте клиенту ссылку подписки или QR-код со страницы клиента.

## Подписки и HTTPS

Многие клиенты (например, Happ) принимают подписку только по HTTPS. Домен для этого не обязателен:

1. **Settings → Certificates**: нажмите «IP сервера» → «Выпустить». Let's Encrypt выдаст сертификат на IP (профиль `shortlived`, 6 дней, acme.sh продлевает его автоматически каждые ~3 дня). С доменом получится обычный сертификат на 90 дней.
2. **Settings → Subscriptions**: включите «Отдельный сервер подписок» (порт `2096`), выберите сертификат и укажите тот же IP или домен в поле «Домен в ссылках».
3. Ссылки клиентов: `https://ваш-домен/sub/<token>` (только порт 443).

Для Let's Encrypt порт **80** должен быть открыт снаружи (ACME). nginx отдаёт проверки из `/var/www/l2x-acme`.

## Публичный вход :443 (один домен)

В **Настройки → Панель** задаётся **публичный домен** (меняется в любой момент). Клиентам нужен только он и порт **443**:

- Панель: `https://домен/`
- Подписки: `https://домен/sub/<token>` (порт 2096 больше не используется)
- Коннекты: адрес в ссылках — домен, порт `443`

Xray — только `127.0.0.1`. nginx `:443` (`/etc/nginx/l2x/`): Reality/TLS по SNI → Xray; WS/gRPC/… — TLS на домене → путь в Xray; `:80` — ACME и редирект на HTTPS.

Ограничения (захардкожены): порты **22/80/443** нельзя выбрать для inbound; снаружи inbound-порты и legacy 2096/2053 режет `L2X_PORTBAN`; `nginx -t` и `xray -test` обязательны до apply.

### HWID и Happ

- **Лимит устройств** у клиента ограничивает число устройств, которые могут получать подписку.
- **«Обязательный HWID»** в настройках подписок не выдаёт подписку приложениям, которые не передают `X-HWID`.
- **«Переносить клиентов на текущий адрес»**: если вы сменили домен или порт, приложение при следующем обновлении получит заголовок `new-url` и само перейдёт на новый адрес.
- Happ выполняет команды `subscription-always-hwid-enable` и `new-url` только при заданном **Provider ID** (бесплатно на [happ-proxy.com](https://happ-proxy.com)).

## API

Полная документация — **[docs/API.md](docs/API.md)**: аутентификация, объекты, все эндпоинты с примерами запросов и ответов, подписки, вебхуки, протокол нод.

```bash
TOKEN=l2x_xxxxxxxx   # Settings → API → Создать токен

curl -s -H "Authorization: Bearer $TOKEN" http://203.0.113.10/panelpath/panel/api/clients/list

curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"alice","limit_gb":50,"expire_at":"2026-12-31","outbound":"lb_least_ping","limit_hwid":3}' \
  http://203.0.113.10/panelpath/panel/api/clients/add
```

## CLI `l2x`

На сервере доступно меню `l2x` (или команды напрямую):

| Команда | Действие |
|---|---|
| `l2x` | Интерактивное меню |
| `l2x status` | Состояние сервисов, версия Xray, адрес панели |
| `l2x url` | Адрес панели |
| `l2x restart` | Перезапустить панель и Xray |
| `l2x reset-password` | Сбросить логин и пароль администратора |
| `l2x disable-2fa` | Отключить 2FA |
| `l2x reset-path` | Сбросить секретный путь панели |
| `l2x backup` | Бэкап в `/root` |
| `l2x update` | Обновить панель до последней версии с GitHub |
| `l2x uninstall` | Удалить панель (данные сохраняются) |

В меню также есть выпуск SSL, BBR, открытие портов, speedtest, обновление geo-файлов и логи.

## Как это работает

| Компонент | Где | Роль |
|---|---|---|
| L2X Panel (FastAPI + uvicorn) | `/opt/l2xpanel`, `127.0.0.1:8090` | Веб-интерфейс, API, подписки, генерация конфига Xray, watchdog |
| nginx | `:80`, `:443` | Reverse proxy к панели, webroot Let's Encrypt, публичный вход для inbounds (stream SNI + HTTPS path) |
| Xray-core | `/usr/local/bin/xray` | Inbounds, маршрутизация, outbounds, статистика (gRPC API `127.0.0.1:10085`) |
| acme.sh | `/root/.acme.sh` | Выпуск и продление сертификатов Let's Encrypt |

### Файлы и каталоги

| Путь | Содержимое |
|---|---|
| `/opt/l2xpanel` | Код панели и virtualenv |
| `/etc/l2xpanel/panel.env` | Настройки запуска и секреты ([пример](deploy/panel.env.example)) |
| `/etc/l2xpanel/certs` | Выпущенные сертификаты |
| `/var/lib/l2xpanel/store.json` | База: клиенты, inbounds, outbounds, маршруты, настройки |
| `/var/lib/l2xpanel/admin.json` | Учётная запись администратора (bcrypt) |
| `/etc/xray/config.json` | Конфиг Xray (генерируется панелью, не редактируйте вручную) |

### Порты

| Порт | Назначение |
|---|---|
| 80/tcp | Панель (через nginx) и проверка Let's Encrypt |
| 443/tcp | Все inbounds через nginx (Xray — только 127.0.0.1, порты inbounds закрыты снаружи) |
| 2096/tcp | HTTPS-сервер подписок (если включён) |
| 2053/tcp | Дополнительный HTTPS-listener панели (если включён) |

## Структура репозитория

```
l2x-panel/
├── install.sh            # установщик / обновление / удаление
├── panel/                # приложение
│   ├── app.py            # FastAPI: страницы, REST API, подписки
│   ├── xray_runtime.py   # модель данных, генерация конфига Xray, статистика
│   ├── protocols.py      # протоколы, транспорты, ссылки и форматы подписок
│   ├── ops.py            # Xray, geo, сертификаты, бэкапы, WARP/NordVPN
│   ├── hwid.py           # HWID-лимиты устройств
│   ├── nodes.py          # мульти-ноды
│   ├── webhooks.py       # вебхуки
│   ├── tgbot.py          # Telegram-бот
│   ├── sysmon.py         # метрики сервера и outbounds
│   ├── totp.py           # 2FA
│   └── ui/               # Jinja2-шаблоны интерфейса
├── deploy/               # systemd-юниты, nginx.conf, sysctl
├── docker/               # entrypoint и supervisord для контейнера
├── scripts/l2x.sh        # CLI-меню
├── docs/API.md           # документация API
├── Dockerfile
└── docker-compose.yml
```

## Безопасность

- Сразу после установки смените пароль и включите 2FA (**Settings → Security**).
- Задайте секретный путь панели (**Settings → Panel**): страница входа и REST API доступны только по `http://IP/<путь>/`. Подписки и `/health` остаются на корне.
- API-токены хранятся только в виде хеша; создавайте отдельный токен для каждой интеграции.
- Ограничьте доступ к порту 80 с панелью файрволом, если она нужна только вам, или используйте HTTPS-listener на 2053.

## Лицензия

[MIT](LICENSE)

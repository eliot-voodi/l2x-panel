# Thin node + protocol presets

Ветка: `feature/thin-node-presets` (не мержить в `main`, пока не пройден smoke).

## Panel vs node

| | **panel** (`L2X_ROLE=panel`) | **node** (`L2X_ROLE=node`, default) |
|---|---|---|
| Роль в store | `settings.nodes.role=master` | `role=agent`, `agent_enabled=true` |
| Веб-UI | полный admin | **отключён** (403 «Managed by master») |
| API | UI + `/agent/*` при необходимости | `/agent/apply`, `/pull`, `/report`, `/manage`, `/health` |
| Клиенты / группы / трафик / sub | на мастере | sync с мастера; локального UI нет |
| Xray + nginx front | да | да |

Provision с мастера (`nodes.provision_via_ssh`) всегда ставит `L2X_ROLE=node` и `L2X_AGENT_TOKEN`.

Обновление уже стоящей full-panel agent-ноды: после update при `role=agent` UI автоматически сжимается middleware’ом — переустановка не обязательна.

```bash
# Мастер
L2X_ROLE=panel L2X_HOST=panel.example bash install.sh --yes

# Нода (или default без L2X_ROLE)
L2X_ROLE=node L2X_AGENT_TOKEN=… L2X_HOST=node.example bash install.sh --yes
```

Источник кода при provision: `L2X_PROVISION_BRANCH` / `L2X_BRANCH` (иначе `main`).

## Пресеты ядра

На ядре хранится `protocol_presets`:

```json
{
  "enabled": ["reality-tcp", "ws"],
  "reality-tcp": { "port": 8444, "sni": "…", "direct": false, … },
  "ws": { "port": 2053, "path": "/ws…", "direct": false, … }
}
```

| key | Inbound | nginx front |
|-----|---------|-------------|
| `reality-tcp` | VLESS + Reality + TCP + Vision | SNI passthrough :443 |
| `reality-grpc` | VLESS + Reality + gRPC | SNI passthrough :443 |
| `grpc` | VLESS + gRPC (+ TLS если direct) | path/serviceName на :443 или direct |
| `ws` | VLESS + WS (+ TLS если direct) | path на :443 или direct |

При сохранении пресетов генерируются inbounds с тегом `_preset`; `front.plan` использует уже существующие режимы `sni` / `http` / `direct` (см. `panel/core_presets.py`, `panel/front.py`).

### Legacy inbounds

Inbounds **без** `_preset` считаются legacy: пресеты их не удаляют и не перезаписывают. В UI ядра они в блоке «Legacy»; полный редактор — «открыть расширенный редактор». Новые ядра настраивайте пресетами; произвольный `/inbounds/new` — только для совместимости.

## Smoke checklist

1. **Ветка**: checkout `feature/thin-node-presets` на тестовом мастере; `L2X_BRANCH=feature/thin-node-presets` при update.
2. **Install node**: `L2X_ROLE=node` → `/health` ok; открытие `/` или login → 403 «L2X Node / Управляется мастером»; `/agent/*` отвечает с Bearer.
3. **Provision**: с мастера SSH-provision ноды → remote `role=agent`, токен совпадает с реестром.
4. **Пресеты**: на ядре включить `reality-tcp` + `ws` → Сохранить пресеты → Применить → Sync ноды.
5. **nginx**: на ноде `nginx -T` / front — SNI Reality и path WS на :443; direct-пресет слушает свой порт.
6. **Sub**: ссылка с мастера содержит оба inbound; клиент коннектится.
7. **Legacy**: старый кастомный inbound без `_preset` остаётся после save пресетов.
8. **Трафик**: счётчики и UI только на мастере; agent шлёт `/agent/report`.

Не создавать GitHub Release в `main`, пока checklist не зелёный на одной тестовой ноде.

# Minimal node package

Долгоживущая ветка **`node`** в этом же репозитории. Версия ноды — файл [`NODE_VERSION`](../NODE_VERSION), теги релизов **`node-vX.Y.Z`** (независимо от panel `vX.Y.Z`).

## Panel vs Node

| | **Panel** (`install_kind=panel`) | **Node** (`install_kind=node`, default) |
|---|---|---|
| Инсталлятор | `install.sh` с `main` | `install-node.sh` с ветки `node` |
| Процесс | dual-slot `l2xpanel` / `l2xpanel-next` | один `l2x-node` |
| UI | полный admin (или thin middleware) | **нет** — только `/health` + `/agent/*` |
| Версия | `VERSION` / `panel_version` | `NODE_VERSION` / `node_version` |

Provision с мастера: в форме «Установить ноду по SSH» выбрать **Node** или **Panel**.

```bash
# Ручная установка slim-ноды
L2X_HOST=gm.example.com L2X_AGENT_TOKEN=… bash <(curl -fsSL \
  https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh) --yes
```

## Обновление

- С мастера: кнопка «Обновить» / очередь «Обновить устаревшие» — slim-ноды тянут `install-node.sh --update` из ветки `node`.
- На ноде: `l2x-node update` или `l2x-node update node-v0.1.0`.
- Legacy full-panel agent при update через slim-флаг мигрирует: останавливает `l2xpanel*`, ставит `l2x-node`, сохраняет store/certs/xray.

## Состав slim-ноды

- Xray + nginx front (:80/:443)
- Один uvicorn (`node_app:app`, `L2X_SLIM_NODE=1`)
- Loops: xray sync, watchdog/report, agent pull, xray update, conn prune
- **Нет**: bots, sub servers, dual-slot HA, admin templates, PIA, TSPU, history prune PG import

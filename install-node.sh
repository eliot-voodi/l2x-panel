#!/usr/bin/env bash
# L2X Node — minimal agent (no admin web UI, no dual-slot).
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh)
#
# Flags:
#   --yes, -y           non-interactive
#   --update [TAG]      update slim node (TAG = node-vX.Y.Z or branch/ref)
#   --uninstall         stop slim node (keeps /var/lib/l2xpanel data)
#
# Environment:
#   L2X_HOST / L2X_DOMAIN   public host (domain preferred for LE)
#   L2X_SSL                 domain | none  (default: domain if host is not IP)
#   L2X_AGENT_TOKEN         agent Bearer
#   L2X_REPO / L2X_BRANCH   default eliot-voodi/l2x-panel / node
#   XRAY_VERSION / SKIP_XRAY
set -euo pipefail

REPO_URL=${L2X_REPO:-https://github.com/eliot-voodi/l2x-panel}
BRANCH=${L2X_BRANCH:-node}
APP_DIR=/opt/l2x-node
COMPAT_LINK=/opt/l2xpanel
DATA_DIR=/var/lib/l2xpanel
ETC_DIR=/etc/l2xpanel
ENV_FILE=$ETC_DIR/panel.env
XRAY_BIN=/usr/local/bin/xray
GEO_DIR=/usr/local/share/xray
ACME_WEBROOT=/var/www/l2x-acme
NGINX_SITE=/etc/nginx/sites-available/l2xpanel.conf
PANEL_UPSTREAM_CONF=/etc/nginx/conf.d/l2x-panel-upstream.conf
UNIT=l2x-node
PORT=8090

if [ -t 1 ]; then
  R=$'\033[31m' G=$'\033[32m' Y=$'\033[33m' B=$'\033[36m' W=$'\033[1m' N=$'\033[0m'
else
  R='' G='' Y='' B='' W='' N=''
fi
ok()   { printf '%s✔%s %s\n' "$G" "$N" "$*"; }
info() { printf '%s➜%s %s\n' "$B" "$N" "$*"; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*"; }
die()  { printf '%s✖ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }
step() { printf '\n%s%s%s\n' "$W" "$*" "$N"; }

INTERACTIVE=1
DO_UPDATE=0
DO_UNINSTALL=0
UPDATE_TAG=""
for a in "$@"; do
  case "$a" in
    -y|--yes) INTERACTIVE=0 ;;
    --update) DO_UPDATE=1 ;;
    --uninstall) DO_UNINSTALL=1 ;;
    --update=*) DO_UPDATE=1; UPDATE_TAG=${a#--update=} ;;
    node-v*|v[0-9]*)
      if [ "$DO_UPDATE" = 1 ] && [ -z "${UPDATE_TAG:-}" ]; then UPDATE_TAG=$a; fi
      ;;
  esac
done
# positional tag after --update
args=("$@")
for i in "${!args[@]}"; do
  if [ "${args[$i]}" = "--update" ] && [ -n "${args[$((i+1))]:-}" ]; then
    case "${args[$((i+1))]}" in
      -*) ;;
      *) UPDATE_TAG=${args[$((i+1))]} ;;
    esac
  fi
done
if [ "$INTERACTIVE" = 1 ] && ! (exec </dev/tty) 2>/dev/null; then INTERACTIVE=0; fi

ask() {
  local __var=$1 __q=$2 __def=${3:-} __a=""
  if [ "$INTERACTIVE" = 1 ]; then
    printf '%s?%s %s%s: ' "$B" "$N" "$__q" "${__def:+ ${W}[$__def]${N}}" >/dev/tty
    IFS= read -r __a </dev/tty || true
  fi
  printf -v "$__var" '%s' "${__a:-$__def}"
}
rand() { tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }
is_ip() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || $1 == *:* ]]; }

[ "$(id -u)" = 0 ] || die "Запустите от root"
case "$(uname -m)" in
  x86_64|amd64) XRAY_ASSET=Xray-linux-64.zip ;;
  aarch64|arm64) XRAY_ASSET=Xray-linux-arm64-v8a.zip ;;
  armv7*) XRAY_ASSET=Xray-linux-arm32-v7a.zip ;;
  *) die "Архитектура не поддерживается: $(uname -m)" ;;
esac

fetch_retry() {
  local url=$1 dest=$2 attempt code
  for attempt in 1 2 3 4 5; do
    code=$(curl -sS -L --connect-timeout 20 --max-time 300 \
      -o "$dest" -w '%{http_code}' -H 'User-Agent: L2XNode-Installer/1.0' "$url" || true)
    if [ "$code" = "200" ] && [ -s "$dest" ]; then return 0; fi
    warn "$url → HTTP ${code:-?}, повтор ($attempt/5)" >&2
    rm -f "$dest"
    sleep $((attempt * 3))
  done
  return 1
}

_download_repo_tarball() {
  local dest=$1 owner repo
  owner=$(printf '%s' "$REPO_URL" | sed -E 's|https?://github.com/||;s|/+$||' | cut -d/ -f1)
  repo=$(printf '%s' "$REPO_URL" | sed -E 's|https?://github.com/||;s|/+$||' | cut -d/ -f2)
  [ -n "$owner" ] && [ -n "$repo" ] || die "Некорректный L2X_REPO: $REPO_URL"
  local ref=${UPDATE_TAG:-$BRANCH}
  local urls=(
    "https://codeload.github.com/${owner}/${repo}/tar.gz/refs/heads/${ref}"
    "https://github.com/${owner}/${repo}/archive/refs/heads/${ref}.tar.gz"
    "https://codeload.github.com/${owner}/${repo}/tar.gz/refs/tags/${ref}"
    "https://github.com/${owner}/${repo}/archive/refs/tags/${ref}.tar.gz"
    "https://github.com/${owner}/${repo}/archive/${ref}.tar.gz"
  )
  local url
  for url in "${urls[@]}"; do
    info "tarball $url"
    if fetch_retry "$url" "$dest"; then return 0; fi
  done
  return 1
}

fetch_source() {
  SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)
  if [ -f "$SCRIPT_DIR/panel/node_app.py" ] || [ -f "$SCRIPT_DIR/panel/app.py" ]; then
    SRC=$SCRIPT_DIR
    return
  fi
  command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null; }
  SRC=$(mktemp -d)
  SRC_TARBALL=$(mktemp)
  trap 'rm -rf "${SRC:-}" "${SRC_TARBALL:-}"' EXIT
  info "Загрузка $REPO_URL (${UPDATE_TAG:-$BRANCH})"
  _download_repo_tarball "$SRC_TARBALL" || die "Не удалось скачать исходники (ветка/тег node)"
  tar -xz -C "$SRC" --strip-components=1 -f "$SRC_TARBALL"
  rm -f "$SRC_TARBALL"
  [ -f "$SRC/panel/app.py" ] || die "В архиве нет panel/app.py"
}

xray_latest_tag() {
  local tmp tag=""
  tmp=$(mktemp)
  if fetch_retry https://api.github.com/repos/XTLS/Xray-core/releases/latest "$tmp"; then
    tag=$(jq -r '.tag_name // empty' "$tmp" 2>/dev/null || true)
  fi
  rm -f "$tmp"
  if [ -z "$tag" ]; then
    tag=$(curl -sS -o /dev/null -w '%{redirect_url}' --connect-timeout 20 --max-time 60 \
      https://github.com/XTLS/Xray-core/releases/latest 2>/dev/null | sed -E 's|.*/tag/||' || true)
  fi
  printf '%s' "$tag"
}

_req_hash() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
  else
    cksum "$1" 2>/dev/null | awk '{print $1}'
  fi
}

install_packages() {
  step "Пакеты"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq || apt-get update
  apt-get install -y -qq --no-install-recommends \
    curl ca-certificates unzip jq openssl socat cron kmod iproute2 iptables \
    python3 python3-venv nginx libnginx-mod-stream || \
    apt-get install -y -qq --fix-missing --no-install-recommends \
      curl ca-certificates unzip jq openssl socat cron kmod iproute2 iptables \
      python3 python3-venv nginx libnginx-mod-stream
  if systemctl is-active -q caddy 2>/dev/null; then
    systemctl disable --now caddy || true
  fi
  ok "пакеты + nginx"
}

install_xray() {
  step "Xray-core"
  if [ "${SKIP_XRAY:-}" = "1" ]; then
    [ -x "$XRAY_BIN" ] && ok "SKIP_XRAY=1" || warn "SKIP_XRAY=1, Xray отсутствует"
    return
  fi
  if [ -x "$XRAY_BIN" ] && [ -z "${XRAY_VERSION:-}" ]; then
    ok "уже: $("$XRAY_BIN" version | head -1 | awk '{print $2}')"
  else
    local ver=${XRAY_VERSION:-latest} tmp
    if [ "$ver" = latest ]; then
      ver=$(xray_latest_tag)
      [ -n "$ver" ] || die "Не удалось определить версию Xray"
    fi
    tmp=$(mktemp -d)
    fetch_retry "https://github.com/XTLS/Xray-core/releases/download/$ver/$XRAY_ASSET" "$tmp/xray.zip" \
      || die "Не удалось скачать Xray $ver"
    unzip -qo "$tmp/xray.zip" -d "$tmp"
    install -m 755 "$tmp/xray" "$XRAY_BIN"
    mkdir -p "$GEO_DIR"
    install -m 644 "$tmp"/*.dat "$GEO_DIR/" 2>/dev/null || true
    rm -rf "$tmp"
    ok "$("$XRAY_BIN" version | head -1)"
  fi
  mkdir -p /etc/xray /var/log/xray
  [ -s /etc/xray/config.json ] || cat > /etc/xray/config.json <<'EOF'
{"log": {"loglevel": "warning"}, "inbounds": [], "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]}
EOF
}

stop_legacy_panel() {
  # Migrate off full dual-slot panel if present.
  if systemctl list-unit-files 2>/dev/null | grep -q '^l2xpanel'; then
    info "Останавливаю legacy l2xpanel / l2xpanel-next"
    systemctl disable --now l2xpanel l2xpanel-next 2>/dev/null || true
  fi
}

install_code() {
  step "Код slim-ноды → $APP_DIR"
  mkdir -p "$APP_DIR" "$DATA_DIR" "$ETC_DIR/certs"
  chmod 700 "$DATA_DIR" "$ETC_DIR"
  # Preserve venv across updates when possible
  local keep_venv=""
  if [ -x "$APP_DIR/.venv/bin/uvicorn" ]; then
    keep_venv=$(mktemp -d)
    mv "$APP_DIR/.venv" "$keep_venv/.venv"
  elif [ -x /opt/l2xpanel-live/.venv/bin/uvicorn ]; then
    keep_venv=$(mktemp -d)
    cp -a /opt/l2xpanel-live/.venv "$keep_venv/.venv"
  elif [ -x /opt/l2xpanel/.venv/bin/uvicorn ] && [ ! -L /opt/l2xpanel ]; then
    keep_venv=$(mktemp -d)
    cp -a /opt/l2xpanel/.venv "$keep_venv/.venv" 2>/dev/null || true
  fi
  find "$APP_DIR" -mindepth 1 -maxdepth 1 ! -name '.venv' -exec rm -rf {} + 2>/dev/null || true
  cp -a "$SRC/panel/." "$APP_DIR/"
  if [ -f "$SRC/NODE_VERSION" ]; then
    install -m 644 "$SRC/NODE_VERSION" "$APP_DIR/NODE_VERSION"
    # health/version fallbacks also read VERSION
    install -m 644 "$SRC/NODE_VERSION" "$APP_DIR/VERSION"
  elif [ -f "$SRC/VERSION" ]; then
    install -m 644 "$SRC/VERSION" "$APP_DIR/VERSION"
  fi
  find "$APP_DIR" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  if [ -n "$keep_venv" ] && [ -x "$keep_venv/.venv/bin/uvicorn" ]; then
    rm -rf "$APP_DIR/.venv"
    mv "$keep_venv/.venv" "$APP_DIR/.venv"
    rm -rf "$keep_venv"
  fi
  if [ ! -x "$APP_DIR/.venv/bin/uvicorn" ]; then
    python3 -m venv "$APP_DIR/.venv"
    "$APP_DIR/.venv/bin/pip" install -q --upgrade pip
  fi
  local req=$APP_DIR/requirements.txt
  local hash_file=$APP_DIR/.venv/.req_hash
  local new_hash old_hash=""
  new_hash=$(_req_hash "$req")
  [ -f "$hash_file" ] && old_hash=$(cat "$hash_file" 2>/dev/null || true)
  if [ ! -x "$APP_DIR/.venv/bin/uvicorn" ] || [ "$new_hash" != "$old_hash" ]; then
    info "pip install"
    "$APP_DIR/.venv/bin/pip" install -q -r "$req"
    printf '%s\n' "$new_hash" >"$hash_file"
  else
    ok "pip пропущен"
  fi
  # Compat: provision scripts and PYTHONPATH expect /opt/l2xpanel
  ln -sfn "$APP_DIR" "$COMPAT_LINK"
  if [ -f "$SRC/scripts/l2x-node.sh" ]; then
    install -m 755 "$SRC/scripts/l2x-node.sh" /usr/local/bin/l2x-node
  else
    cat > /usr/local/bin/l2x-node <<'WRAP'
#!/usr/bin/env bash
set -u
INSTALL_URL=${L2X_NODE_INSTALL_URL:-https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh}
case "${1:-}" in
  update) shift || true; curl -fsSL "$INSTALL_URL" | bash -s -- --update "${1:-}" ;;
  health|status) curl -sS http://127.0.0.1:8090/health; echo ;;
  restart) systemctl restart l2x-node ;;
  *) echo "l2x-node update|health|restart" ;;
esac
WRAP
    chmod 755 /usr/local/bin/l2x-node
  fi
  ok "node $(tr -d '[:space:]' <"$APP_DIR/NODE_VERSION" 2>/dev/null || echo '?')"
}

write_upstream() {
  # Name MUST match panel/front.py PANEL_UPSTREAM (= l2x_panel_backend).
  # Writing "l2x_panel" breaks nginx -t when leftover /etc/nginx/l2x/*.conf still
  # proxy_pass to l2x_panel_backend (typical on migrate from full panel).
  mkdir -p "$(dirname "$PANEL_UPSTREAM_CONF")"
  cat > "$PANEL_UPSTREAM_CONF" <<EOF
# managed by l2x-node
upstream l2x_panel_backend {
    server 127.0.0.1:${PORT};
    keepalive 32;
}
EOF
  printf '127.0.0.1:%s\n' "$PORT" >"$ETC_DIR/panel_upstream"
  printf 'node\n' >"$ETC_DIR/panel_slot"
}

_quarantine_broken_front() {
  # Stale Reality/SNI/http front from a previous panel install often fails nginx -t
  # (missing certs, duplicate listen, wrong upstream). Park it; agent apply regenerates.
  local bak="/etc/nginx/l2x.bak-slim-$(date +%Y%m%d%H%M%S)"
  mkdir -p /etc/nginx/l2x "$bak"
  local moved=0
  for f in /etc/nginx/l2x/*.conf /etc/nginx/conf.d/l2x-front.conf; do
    [ -e "$f" ] || continue
    mv "$f" "$bak/" && moved=1
  done
  # Drop duplicate/legacy upstream names that conflict
  if [ -f "$PANEL_UPSTREAM_CONF" ] && grep -q 'upstream l2x_panel {' "$PANEL_UPSTREAM_CONF" 2>/dev/null; then
    write_upstream
  fi
  [ "$moved" = 1 ] && warn "stale nginx front → $bak (will regenerate on sync)"
  return 0
}

install_system() {
  step "systemd + nginx"
  install -m 644 "$SRC/deploy/sysctl.conf" /etc/sysctl.d/99-l2xpanel.conf 2>/dev/null || true
  sysctl -e -p /etc/sysctl.d/99-l2xpanel.conf >/dev/null 2>&1 || true
  install -m 644 "$SRC/deploy/xray.service" /etc/systemd/system/xray.service
  install -m 644 "$SRC/deploy/l2x-node.service" /etc/systemd/system/$UNIT.service
  systemctl daemon-reload
  systemctl enable -q xray 2>/dev/null || true
  systemctl enable -q "$UNIT"

  mkdir -p "$ACME_WEBROOT/.well-known/acme-challenge" /etc/nginx/l2x
  if [ -f "$SRC/deploy/nginx.conf" ]; then
    install -m 644 "$SRC/deploy/nginx.conf" "$NGINX_SITE"
  fi
  write_upstream
  ln -sfn "$NGINX_SITE" /etc/nginx/sites-enabled/l2xpanel.conf
  rm -f /etc/nginx/sites-enabled/default
  mkdir -p /etc/systemd/system/nginx.service.d
  [ -f "$SRC/deploy/nginx-nofile.conf" ] && \
    install -m 644 "$SRC/deploy/nginx-nofile.conf" /etc/systemd/system/nginx.service.d/l2x-nofile.conf
  systemctl daemon-reload
  local nerr
  nerr=$(mktemp)
  if ! nginx -t >"$nerr" 2>&1; then
    warn "nginx -t failed — quarantine stale front and retry"
    cat "$nerr" >&2 || true
    _quarantine_broken_front
    write_upstream
    if ! nginx -t >"$nerr" 2>&1; then
      cat "$nerr" >&2 || true
      rm -f "$nerr"
      die "nginx -t failed"
    fi
  fi
  rm -f "$nerr"
  systemctl enable -q nginx
  systemctl restart nginx
  ok "systemd $UNIT + nginx"
}

write_env() {
  local key
  key=$(sed -n 's/^SECRET_KEY=//p' "$ENV_FILE" 2>/dev/null || true)
  [ -n "$key" ] || key=$(cat "$DATA_DIR/secret_key" 2>/dev/null || true)
  [ -n "$key" ] || key=$(openssl rand -hex 32)
  # Keep admin fields for shared code paths; UI is disabled by slim + role=agent.
  local admin_user=${L2X_ADMIN:-admin}
  local admin_pass=${L2X_PASSWORD:-$(rand 20)}
  cat > "$ENV_FILE" <<EOF
APP_NAME="L2X Node"
PANEL_ADMIN_USER=$admin_user
PANEL_ADMIN_PASSWORD=$admin_pass
SECRET_KEY=$key
L2XPANEL_PUBLIC_HOST=$PUBLIC_HOST
L2XPANEL_DATA=$DATA_DIR
XRAY_BIN=$XRAY_BIN
XRAY_CONFIG=/etc/xray/config.json
XRAY_LOCATION_ASSET=$GEO_DIR
HOST=127.0.0.1
PORT=$PORT
L2X_SLIM_NODE=1
L2X_INSTALL_KIND=node
EOF
  chmod 600 "$ENV_FILE"
  local panel_path=${L2X_PATH:-$(rand 12)}
  panel_path=${panel_path#/}; panel_path=${panel_path%/}
  AGENT_TOKEN=${L2X_AGENT_TOKEN:-${AGENT_TOKEN:-$(rand 32)}}
  python3 - "$DATA_DIR/store.json" "$panel_path" "$PUBLIC_HOST" "$AGENT_TOKEN" <<'PY'
import json, os, secrets, sys
path, base_path, host, agent_tok = sys.argv[1:5]
try:
    d = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError):
    d = {}
d.setdefault("settings", {}).setdefault("panel", {}).update({"base_path": base_path, "public_host": host})
ns = d.setdefault("settings", {}).setdefault("nodes", {})
ns["role"] = "agent"
ns["agent_enabled"] = True
ns["agent_manual_off"] = False
ns["install_kind"] = "node"
ns["slim_node"] = True
if not (ns.get("agent_token") or "").strip():
    ns["agent_token"] = (agent_tok or "").strip() or secrets.token_urlsafe(32)
tmp = path + ".tmp"
json.dump(d, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
os.replace(tmp, path)
os.chmod(path, 0o600)
print(ns["agent_token"][:8], base_path)
PY
}

scrub_env_password() {
  [ -f "$ENV_FILE" ] || return 0
  grep -v '^PANEL_ADMIN_PASSWORD=' "$ENV_FILE" > "$ENV_FILE.tmp" && mv "$ENV_FILE.tmp" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
}

start_node() {
  step "Запуск $UNIT"
  systemctl restart xray || true
  systemctl restart "$UNIT"
  local i
  for i in $(seq 1 45); do
    if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
      scrub_env_password
      ok "health ok :$PORT"
      return 0
    fi
    sleep 1
  done
  journalctl -u "$UNIT" -n 40 --no-pager || true
  die "нода не поднялась (health)"
}

issue_cert_domain() {
  local domain=$1 email=${2:-}
  command -v curl >/dev/null || return 1
  if [ ! -x /root/.acme.sh/acme.sh ]; then
    curl -fsSL https://get.acme.sh | sh -s email="${email:-admin@$domain}" || true
  fi
  [ -x /root/.acme.sh/acme.sh ] || return 1
  /root/.acme.sh/acme.sh --issue -d "$domain" -w "$ACME_WEBROOT" --keylength ec-256 || \
    /root/.acme.sh/acme.sh --issue -d "$domain" -w "$ACME_WEBROOT" || return 1
  mkdir -p "$ETC_DIR/certs"
  /root/.acme.sh/acme.sh --install-cert -d "$domain" --ecc \
    --fullchain-file "$ETC_DIR/certs/fullchain.pem" \
    --key-file "$ETC_DIR/certs/privkey.pem" \
    --reloadcmd "systemctl reload nginx" 2>/dev/null || \
  /root/.acme.sh/acme.sh --install-cert -d "$domain" \
    --fullchain-file "$ETC_DIR/certs/fullchain.pem" \
    --key-file "$ETC_DIR/certs/privkey.pem" \
    --reloadcmd "systemctl reload nginx" || return 1
  ok "cert $domain"
}

do_uninstall() {
  systemctl disable --now "$UNIT" 2>/dev/null || true
  rm -f /etc/systemd/system/$UNIT.service
  systemctl daemon-reload
  ok "unit удалён; данные в $DATA_DIR сохранены"
  exit 0
}

configure() {
  local detected
  detected=$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
  ask PUBLIC_HOST "IP или домен ноды" "${L2X_HOST:-${L2X_DOMAIN:-$detected}}"
  AGENT_TOKEN=${L2X_AGENT_TOKEN:-$(rand 32)}
  SSL=none
  case "${L2X_SSL:-}" in
    domain) SSL=domain ;;
    none) SSL=none ;;
    *)
      if is_ip "$PUBLIC_HOST"; then SSL=none
      else SSL=domain
      fi
      ;;
  esac
  SSL_DOMAIN=""
  if [ "$SSL" = domain ]; then
    SSL_DOMAIN=${L2X_DOMAIN:-$PUBLIC_HOST}
    is_ip "$SSL_DOMAIN" && die "L2X_SSL=domain требует домен, не IP"
    PUBLIC_HOST=$SSL_DOMAIN
  fi
  info "host=$PUBLIC_HOST ssl=$SSL branch=${UPDATE_TAG:-$BRANCH}"
}

# ----- entry -----
if [ "$DO_UNINSTALL" = 1 ]; then
  do_uninstall
fi

if [ "$DO_UPDATE" = 1 ]; then
  INTERACTIVE=0
  PUBLIC_HOST=$(sed -n 's/^L2XPANEL_PUBLIC_HOST=//p' "$ENV_FILE" 2>/dev/null || true)
  [ -n "$PUBLIC_HOST" ] || PUBLIC_HOST=$(hostname -f 2>/dev/null || hostname)
  SSL=none
  SKIP_XRAY=${SKIP_XRAY:-1}
  export SKIP_XRAY
  if [ -n "${UPDATE_TAG:-}" ]; then
    BRANCH=$UPDATE_TAG
  fi
  step "Обновление slim-ноды (${UPDATE_TAG:-$BRANCH})"
  fetch_source
  stop_legacy_panel
  install_code
  install_system
  # refresh slim flags in env without wiping secrets
  if [ -f "$ENV_FILE" ]; then
    grep -q '^L2X_SLIM_NODE=' "$ENV_FILE" || echo 'L2X_SLIM_NODE=1' >>"$ENV_FILE"
    grep -q '^L2X_INSTALL_KIND=' "$ENV_FILE" || echo 'L2X_INSTALL_KIND=node' >>"$ENV_FILE"
    sed -i 's/^L2X_SLIM_NODE=.*/L2X_SLIM_NODE=1/' "$ENV_FILE"
    sed -i 's/^L2X_INSTALL_KIND=.*/L2X_INSTALL_KIND=node/' "$ENV_FILE"
  fi
  start_node
  ok "обновлено"
  exit 0
fi

configure
fetch_source
install_packages
install_xray
stop_legacy_panel
install_code
install_system
write_env
if [ "$SSL" = domain ] && [ -n "${SSL_DOMAIN:-}" ]; then
  issue_cert_domain "$SSL_DOMAIN" "${L2X_EMAIL:-}" || warn "сертификат не выпущен — выдайте с мастера / позже"
fi
start_node
ok "L2X Node установлен (minimal). Управление — только с мастера."

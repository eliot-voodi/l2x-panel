#!/usr/bin/env bash
# L2X Node CLI — install as /usr/local/bin/l2x-node
set -u
INSTALL_URL=${L2X_NODE_INSTALL_URL:-https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh}

need_root() { [ "$(id -u)" = 0 ] || { echo "root required" >&2; exit 1; }; }

case "${1:-}" in
  update)
    need_root
    shift || true
    tag=${1:-}
    export L2X_BRANCH=${L2X_BRANCH:-node}
    export SKIP_XRAY=${SKIP_XRAY:-1}
    if [ -f /opt/l2x-node/../install-node.sh ] && [ -f "$(dirname "$(readlink -f /opt/l2x-node 2>/dev/null || echo /opt/l2x-node)")/../install-node.sh" ]; then
      :
    fi
    # Prefer local tree if present (dev), else curl from node branch
    if [ -f /tmp/l2x-node-src/install-node.sh ]; then
      bash /tmp/l2x-node-src/install-node.sh --update ${tag}
    else
      curl -fsSL "$INSTALL_URL" | bash -s -- --update ${tag}
    fi
    ;;
  status|health)
    curl -sS http://127.0.0.1:8090/health || true
    echo
    systemctl is-active l2x-node 2>/dev/null || true
    ;;
  restart)
    need_root
    systemctl restart l2x-node
    ;;
  *)
    cat <<EOF
l2x-node — slim node helper
  l2x-node update [node-vX.Y.Z]   update from branch/tag
  l2x-node health                 local /health
  l2x-node restart
EOF
    ;;
esac

"""Multi-node registry: SSH provision, sync, promote-to-master, node as outbound."""
from __future__ import annotations

import json
import os
import re
import secrets
import time
import uuid
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def slugify(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_-]+", "_", (name or "node").strip())[:32]
    return s if SLUG_RE.match(s) else f"node_{secrets.token_hex(3)}"


def ensure_list(store: dict) -> list[dict]:
    nodes = store.setdefault("nodes", [])
    for n in nodes:
        n.setdefault("id", str(uuid.uuid4()))
        n.setdefault("name", n.get("url") or "node")
        n.setdefault("url", "")
        n.setdefault("token", "")
        n.setdefault("enabled", True)
        n.setdefault("sync_clients", True)
        n.setdefault("sync_inbounds", True)
        n.setdefault("as_outbound", False)
        # Public (non-NAT) node: clients dial the node host directly; quotas/routes stay on master
        n.setdefault("direct_connect", False)
        # Pasarguard-style core profile id (inbounds/outbounds/routes for this node)
        n.setdefault("core_id", "")
        # Name shown to end users in subscription / share links (falls back to name)
        n.setdefault("user_title", "")
        # Full standby copy of master (clients/outbounds/routes/…) while still acting as outbound
        n.setdefault("mirror", False)
        n.setdefault("domain", "")
        # Cheburcheck / TSPU status for node domain (filled by panel background loop)
        n.setdefault("tspu_status", "")
        n.setdefault("tspu_blocked", None)
        n.setdefault("tspu_detail", "")
        n.setdefault("tspu_checked_at", "")
        n.setdefault("tspu_error", "")
        n.setdefault("tspu_verdicts", [])
        n.setdefault("tspu_counts", {})
        n.setdefault("ssh_user", "")
        n.setdefault("ssh_port", 22)
        n.setdefault("ssh_hostkey_fp", "")
        n.setdefault("bridge_uuid", "")
        n.setdefault("bridge_path", "")
        n.setdefault("base_path", "")
        n.setdefault("last_sync", "")
        n.setdefault("last_error", "")
        n.setdefault("last_ok", False)
        n.setdefault("panel_version", "")
        n.setdefault("xray_version", "")
        n.setdefault("xray_active", None)
        n.setdefault("xray_latest", "")
        n.setdefault("xray_available", False)
        n.setdefault("xray_checked_at", "")
        n.setdefault("last_update", "")
        # Auto-sync interval in minutes; 0 = disabled
        n.setdefault("sync_interval_min", 0)
        n.setdefault("role", "agent")  # on master registry entries are always agents
        # Reachability (master health probes) — online is None until first probe baseline
        n.setdefault("online", None)
        n.setdefault("fail_streak", 0)
        n.setdefault("last_seen", "")
        n.setdefault("last_probe", "")
        n.setdefault("last_probe_error", "")
        # NAT node: no inbound ports; node dials master (reverse tunnel + config pull)
        n.setdefault("nat", False)
        # Reverse outbound on a reachable node: node dials master instead of master → node
        n.setdefault("rv_mode", False)
        # Egress datapath for NAT/reverse: xray_reverse | l2x_udp
        n.setdefault("tunnel_mode", "")
        n.setdefault("tunnel_profile", "no_dpi")
        n.setdefault("last_pull", "")
        if not str(n.get("tunnel_mode") or "").strip() and (n.get("nat") or n.get("rv_mode")):
            # Keep Xray reverse when the node already has reverse identity (promote/sync
            # must not silently flip am/root to l2x_udp and break egress).
            if n.get("rv_uuid") or (n.get("rv_mode") and not n.get("nat")):
                if str(n.get("tunnel_mode") or "") != "l2x_udp":
                    n["tunnel_mode"] = "xray_reverse"
            else:
                n["tunnel_mode"] = "l2x_udp"
        if n.get("nat") and not str(n.get("tunnel_mode") or "").strip():
            n["tunnel_mode"] = "l2x_udp"
        n["tunnel_profile"] = normalize_tunnel_profile(n.get("tunnel_profile"))
        # Direct client→node is impossible behind NAT / reverse-only egress
        if n.get("nat") or n.get("rv_mode") or uses_l2x_tunnel(n):
            n["direct_connect"] = False
        if n.get("direct_connect"):
            n["as_outbound"] = True
            n["sync_clients"] = True
            n["sync_inbounds"] = True
    # Ensure cores exist and every node has a core_id (v2.0)
    try:
        import cores as cores_mod
        cores_mod.ensure_cores(store)
    except Exception:
        pass
    return nodes


def uses_direct_connect(node: dict | None) -> bool:
    """Clients get share links to the node's public host; traffic reported via agent."""
    if not isinstance(node, dict):
        return False
    if not node.get("direct_connect") or not node.get("enabled", True):
        return False
    if node.get("nat") or node.get("rv_mode") or uses_l2x_tunnel(node):
        return False
    return bool(node.get("as_outbound"))


# Routing tag: on Direct agents dials master backhaul; on master resolves to local freedom.
MASTER_EGRESS_TAG = "master"
MASTER_BACKHAUL_TAG = "master-backhaul"
MASTER_BACKHAUL_PORT = 19150


def direct_connect_nodes(store: dict) -> list[dict]:
    return [n for n in ensure_list(store) if uses_direct_connect(n)]


def client_sync_nodes(store: dict) -> list[dict]:
    """Nodes that must receive master client list on every user change.

    Direct-connect, mirror standby, and any agent with ``sync_clients``.
    Tunnel-only (Go agent, no panel apply) is skipped.
    """
    out: list[dict] = []
    for n in ensure_list(store):
        if not isinstance(n, dict) or not n.get("enabled", True) or not n.get("id"):
            continue
        if is_tunnel_only_node(n):
            continue
        if uses_direct_connect(n) or n.get("mirror") or n.get("sync_clients", True):
            out.append(n)
    return out


def ensure_node_master_egress(node: dict) -> dict:
    """Per-node UUID for dialing master's backhaul (Direct → egress via master IP)."""
    if not node.get("master_egress_uuid"):
        node["master_egress_uuid"] = str(uuid.uuid4())
    return node


def ensure_master_backhaul(store: dict) -> dict:
    """Shared VLESS/WS path on master that Direct agents dial for master-IP egress."""
    ns = store.setdefault("settings", {}).setdefault("nodes", {})
    mb = ns.setdefault("master_backhaul", {})
    if not mb.get("path") or not str(mb.get("path") or "").startswith("/"):
        mb["path"] = "/mb-" + secrets.token_urlsafe(8).replace("_", "").replace("-", "")[:12]
    mb["port"] = int(mb.get("port") or MASTER_BACKHAUL_PORT)
    mb["network"] = "ws"
    return mb


def master_egress_outbound(store: dict, node: dict) -> dict | None:
    """Outbound pushed to a Direct agent: dial master backhaul → exit with master IP."""
    if not uses_direct_connect(node):
        return None
    ensure_node_master_egress(node)
    mb = ensure_master_backhaul(store)
    master_host = ""
    try:
        import front as front_mod
        master_host = _normalize_domain(front_mod.public_domain(store) or "")
    except Exception:
        pass
    if not master_host:
        master_host = next(iter(sorted(master_public_domains(store))), "")
    if not master_host:
        return None
    path = str(mb.get("path") or "")
    return {
        "tag": MASTER_EGRESS_TAG,
        "remark": "Мастер",
        "kind": "master_egress",
        "enabled": True,
        "in_sub": False,
        "info": "egress via master IP",
        "config": {
            "protocol": "vless",
            "tag": MASTER_EGRESS_TAG,
            "settings": {
                "vnext": [{
                    "address": master_host,
                    "port": 443,
                    "users": [{
                        "id": node["master_egress_uuid"],
                        "encryption": "none",
                        "flow": "",
                    }],
                }],
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "wsSettings": {"path": path, "headers": {}},
                "tlsSettings": {
                    "serverName": master_host,
                    "allowInsecure": False,
                    "fingerprint": "chrome",
                    "alpn": ["http/1.1"],
                },
                "sockopt": {"tcpCongestion": "bbr", "tcpNoDelay": True, "tcpFastOpen": True},
            },
        },
        "stream": {},
    }


# L2X tunnel profiles for NAT / +Reverse (agent → master datapath).
TUNNEL_PROFILES = {
    "no_dpi": {
        "id": "no_dpi",
        "label": "No DPI (WSS+ChaCha)",
        "transport": "wss",
        "cipher": "chacha20poly1305",
        "hint": "HTTPS camouflage + AEAD — по умолчанию, скрыт от DPI",
    },
    "dpi_lite": {
        "id": "dpi_lite",
        "label": "DPI lite (WSS, TLS only)",
        "transport": "wss",
        # Use "none" (not YAML null keyword). Portal AltCipher must accept it.
        "cipher": "none",
        "hint": "Только TLS (без ChaCha) — меньше CPU, всё ещё WSS",
    },
    "udp": {
        "id": "udp",
        "label": "UDP (max speed)",
        # Agent uses both: WSS fallback (old binaries) + UDP when supported.
        "transport": "both",
        "cipher": "chacha20poly1305",
        "hint": "UDP :4443 + запасной WSS — максимум скорости",
    },
}


def normalize_tunnel_profile(raw) -> str:
    p = str(raw or "").strip().lower().replace("-", "_")
    if p in ("nodpi", "wss", "default", "chacha"):
        return "no_dpi"
    if p in ("dpi", "lite", "null", "tls"):
        return "dpi_lite"
    if p in TUNNEL_PROFILES:
        return p
    return "no_dpi"


def tunnel_profile_spec(node: dict | None = None, profile: str = "") -> dict:
    pid = normalize_tunnel_profile(profile or ((node or {}).get("tunnel_profile")))
    return dict(TUNNEL_PROFILES[pid])


SYNC_INTERVAL_CHOICES = (
    (0, "выкл"),
    (5, "5 мин"),
    (15, "15 мин"),
    (30, "30 мин"),
    (60, "1 ч"),
    (180, "3 ч"),
    (360, "6 ч"),
    (720, "12 ч"),
    (1440, "24 ч"),
)


def normalize_sync_interval(raw) -> int:
    try:
        v = int(raw or 0)
    except (TypeError, ValueError):
        return 0
    allowed = {m for m, _ in SYNC_INTERVAL_CHOICES}
    return v if v in allowed else 0


def sync_interval_label(minutes: int) -> str:
    for m, label in SYNC_INTERVAL_CHOICES:
        if m == int(minutes or 0):
            return label
    return "выкл"


def node_sync_due(node: dict, now: datetime | None = None) -> bool:
    """True if enabled node with sync_interval_min > 0 is past due since last_sync."""
    if not node.get("enabled", True):
        return False
    interval = normalize_sync_interval(node.get("sync_interval_min"))
    if interval <= 0:
        return False
    last = (node.get("last_sync") or "").strip()
    if not last:
        return True
    try:
        ts = datetime.fromisoformat(last.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = now or datetime.now(timezone.utc)
        return (now - ts).total_seconds() >= interval * 60
    except Exception:
        return True


def agent_token(store: dict) -> str:
    s = store.setdefault("settings", {}).setdefault("nodes", {})
    if not s.get("agent_token"):
        tok = secrets.token_urlsafe(32)
        s["agent_token"] = tok
        try:
            import hashlib
            s["agent_token_hash"] = hashlib.sha256(tok.encode()).hexdigest()
        except Exception:
            pass
    elif not s.get("agent_token_hash"):
        try:
            import hashlib
            s["agent_token_hash"] = hashlib.sha256(str(s["agent_token"]).encode()).hexdigest()
        except Exception:
            pass
    s.setdefault("agent_enabled", True)  # Agent API on all nodes (incl. master)
    s.setdefault("role", "master")  # master | agent
    s.setdefault("agent_manual_off", False)
    return s["agent_token"]


def is_master(store: dict) -> bool:
    ns = store.get("settings", {}).get("nodes") or {}
    if ns.get("agent_enabled") and ns.get("role") == "agent":
        return False
    return (ns.get("role") or "master") != "agent"


def wants_demote_to_agent(payload: dict | None) -> bool:
    """Sync payload asks a former master to accept config as an agent (no reinstall)."""
    if not isinstance(payload, dict):
        return False
    v = payload.get("demote_to_agent")
    if v is True or v == 1:
        return True
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def demote_store_to_agent(store: dict) -> dict:
    """Flip this host to agent in-place. Used by /agent/apply and manage demote_to_agent.

    Keeps Agent API on and sets runtime_preserve so live Xray survives until the
    following apply rewrites the store. Respects agent_manual_off (local admin opt-out).
    """
    ns = store.setdefault("settings", {}).setdefault("nodes", {})
    if ns.get("agent_manual_off"):
        return {"ok": False, "error": "agent выключен вручную на этой ноде", "manual_off": True}
    prev = str(ns.get("role") or "master")
    ns["agent_enabled"] = True
    ns["role"] = "agent"
    ns["runtime_preserve"] = True
    ns["agent_manual_off"] = False
    if not ns.get("agent_token"):
        ns["agent_token"] = secrets.token_urlsafe(32)
    return {
        "ok": True,
        "error": "",
        "role": "agent",
        "was_role": prev,
        "demoted": prev != "agent",
    }


def uses_l2x_tunnel(node: dict) -> bool:
    """Egress via l2x-tunneld SOCKS (WSS/UDP agent), not classic master→node bridge.

    Sticky rules (important for +Reverse off):
    - Explicit tunnel_mode=l2x_udp → L2X
    - Explicit xray_reverse / bridge / off / direct → not L2X
    - Empty mode + NAT → L2X
    - Empty mode + tunnel-only Go agent (no panel token) → L2X
    - Empty mode + reachable panel agent (has token, rv_mode off) → classic bridge
      (do NOT re-stick from leftover tunnel_node_id — that trapped nodes after Reverse ✓ off)
    """
    if not node.get("as_outbound") or not node.get("enabled", True):
        return False
    mode = str(node.get("tunnel_mode") or "").strip()
    if mode == "l2x_udp":
        return True
    if mode in ("xray_reverse", "bridge", "off", "direct"):
        return False
    # Prefer Xray reverse when reverse identity exists and mode was never set to L2X.
    if node.get("rv_uuid") or node.get("rv_mode"):
        node["tunnel_mode"] = "xray_reverse"
        return False
    # Tunnel-only Go agent (no panel /agent token): keep L2X via agent id.
    if str(node.get("tunnel_node_id") or "").strip() and not str(node.get("token") or "").strip():
        node["tunnel_mode"] = "l2x_udp"
        return True
    if node.get("nat"):
        node["tunnel_mode"] = "l2x_udp"
        return True
    return False


def clear_l2x_tunnel_mode(node: dict) -> None:
    """Leave L2X datapath: classic master→node bridge (reachable nodes after +Reverse off)."""
    node["rv_mode"] = False
    node["tunnel_mode"] = ""
    node.pop("tunnel_peer_online", None)
    node.pop("tunnel_transport", None)
    # Keep tunnel_node_id so re-enabling Reverse reuses the same SOCKS user / HELLO id.


def is_tunnel_only_node(node: dict) -> bool:
    """Pure Go tunnel agent: no panel /agent/pull, health = l2x-tunneld peer."""
    if str(node.get("tunnel_mode") or "").strip() != "l2x_udp":
        return False
    return not (node.get("token") or "").strip()


def uses_reverse(node: dict) -> bool:
    """Master egress via this node goes through the VLESS reverse tunnel (node dials master)."""
    if uses_l2x_tunnel(node):
        return False
    return bool(node.get("nat") or node.get("rv_mode"))


def ensure_tunnel_settings(store: dict) -> dict:
    """Master settings for l2x-tunneld SOCKS + WSS camouflage path on :443."""
    ns = store.setdefault("settings", {}).setdefault("nodes", {})
    tun = ns.setdefault("tunnel", {})
    tun.setdefault("enabled", True)
    tun.setdefault("transport", "wss")
    tun.setdefault("socks_host", "127.0.0.1")
    tun.setdefault("socks_port", 11080)
    tun.setdefault("ws_listen", "127.0.0.1:11081")
    tun.setdefault("ws_public_port", 8000)
    tun.setdefault("udp_listen", "0.0.0.0:4443")
    tun.setdefault("udp_public_port", 4443)
    if not str(tun.get("ws_path") or "").strip():
        alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        tun["ws_path"] = "/ws-" + "".join(secrets.choice(alphabet) for _ in range(10))
    return tun


def tunnel_public_ws_url(store: dict, master_host: str = "") -> str:
    """Public WSS URL Go tunnel-agents dial (nginx terminates TLS)."""
    tun = ensure_tunnel_settings(store)
    host = _normalize_domain(master_host) or next(iter(sorted(master_public_domains(store))), "")
    if not host:
        return ""
    path = str(tun.get("ws_path") or "/ws-l2x-tunnel").strip() or "/ws-l2x-tunnel"
    if not path.startswith("/"):
        path = "/" + path
    try:
        port = int(tun.get("ws_public_port") or 8000)
    except (TypeError, ValueError):
        port = 8000
    if port in (443, 0):
        return f"wss://{host}{path}"
    return f"wss://{host}:{port}{path}"


def tunnel_public_udp(store: dict, master_host: str = "") -> str:
    """Public UDP endpoint for profile=udp agents (host:port)."""
    tun = ensure_tunnel_settings(store)
    host = _normalize_domain(master_host) or next(iter(sorted(master_public_domains(store))), "")
    if not host:
        return ""
    try:
        port = int(tun.get("udp_public_port") or 4443)
    except (TypeError, ValueError):
        port = 4443
    return f"{host}:{port}"


def tunnel_agent_binary_url(store: dict, master_host: str = "") -> str:
    """HTTPS URL to download l2x-tunnel-agent binary from master front.

    Prefer the dedicated WSS TLS port (nginx serves the asset there reliably).
    Public :443 often terminates in Xray first and may 404 the alias path.
    """
    host = _normalize_domain(master_host) or next(iter(sorted(master_public_domains(store))), "")
    if not host:
        return ""
    try:
        tun = ensure_tunnel_settings(store)
        port = int(tun.get("ws_public_port") or 0)
    except Exception:
        port = 0
    if port and port not in (443, 80):
        return f"https://{host}:{port}/l2x-tunnel-agent"
    return f"https://{host}/l2x-tunnel-agent"


def tunnel_agent_binary_urls(store: dict, master_host: str = "") -> list[str]:
    """Ordered download candidates for l2x-tunnel-agent (master ports, then GitHub)."""
    host = _normalize_domain(master_host) or next(iter(sorted(master_public_domains(store))), "")
    out: list[str] = []
    primary = tunnel_agent_binary_url(store, host)
    if primary:
        out.append(primary)
    if host:
        bare = f"https://{host}/l2x-tunnel-agent"
        if bare not in out:
            out.append(bare)
        try:
            tun = ensure_tunnel_settings(store)
            port = int(tun.get("ws_public_port") or 0)
        except Exception:
            port = 0
        if port and port not in (443, 80):
            alt = f"https://{host}:{port}/l2x-tunnel-agent"
            if alt not in out:
                out.append(alt)
    for gu in tunnel_agent_github_urls():
        if gu not in out:
            out.append(gu)
    return out


def tunnel_agent_github_urls(tag: str = "") -> list[str]:
    """Fallback download URLs from GitHub Release (arch-specific first)."""
    try:
        import ops as ops_mod
        return ops_mod.tunnel_release_asset_urls(tag, kind="agent")
    except Exception:
        return []


def fleet_needs_udp_tunnel(store: dict) -> bool:
    """True when any L2X node uses the UDP profile (portal must listen publicly)."""
    for n in ensure_list(store):
        if not n.get("enabled", True) or not uses_l2x_tunnel(n):
            continue
        if tunnel_profile_spec(n)["transport"] in ("udp", "both"):
            return True
    return False


def portal_supports_alt_cipher() -> bool:
    """True when local l2x-tunneld advertises dpi_lite (none) acceptance."""
    try:
        import json as _json
        import urllib.request
        with urllib.request.urlopen("http://127.0.0.1:9109/health", timeout=1.5) as resp:
            data = _json.loads(resp.read().decode() or "{}")
        return bool(isinstance(data, dict) and data.get("alt_cipher"))
    except Exception:
        return False


def build_tunnel_agent_config(store: dict, node: dict) -> dict | None:
    """Payload block for agent.yaml on NAT / L2X reverse nodes."""
    if not uses_l2x_tunnel(node):
        return None
    bundle = export_tunnel_bundle()
    psk = str(bundle.get("psk") or "").strip()
    token = str(bundle.get("token") or "").strip()
    if not psk or not token:
        return None
    spec = tunnel_profile_spec(node)
    transport = spec["transport"]
    cipher = spec["cipher"]
    # Old tunneld without AltCipher cannot open cipher=none — keep ChaCha until rebuilt.
    if cipher.lower() in ("none", "null", "off") and not portal_supports_alt_cipher():
        cipher = "chacha20poly1305"
    ws_url = tunnel_public_ws_url(store)
    peer_udp = tunnel_public_udp(store)
    # WSS required for no_dpi/dpi_lite/both; UDP peer required for udp/both.
    if transport in ("wss", "both") and not ws_url:
        return None
    if transport in ("udp", "both") and not peer_udp:
        # Fall back to WSS-only rather than shipping a dead UDP-only config.
        if not ws_url:
            return None
        transport = "wss"
    urls = tunnel_agent_binary_urls(store)
    out = {
        "profile": spec["id"],
        "transport": transport,
        "cipher": cipher,
        "psk": psk,
        "token": token,
        "node_id": tunnel_agent_id(node),
        "ws_url": ws_url if transport in ("wss", "both") else "",
        "peer_udp": peer_udp if transport in ("udp", "both") else "",
        "binary_url": urls[0] if urls else tunnel_agent_binary_url(store),
        # Extra master mirrors before GitHub (GitHub assets often lag VERSION tags).
        "github_urls": urls[1:] if len(urls) > 1 else tunnel_agent_github_urls(),
        "force": True,
    }
    return out


def render_agent_tunnel_yaml(cfg: dict) -> str:
    """Render /etc/l2x-tunnel/agent.yaml from profile config."""
    transport = str(cfg.get("transport") or "wss").strip() or "wss"
    cipher = str(cfg.get("cipher") or "chacha20poly1305").strip() or "chacha20poly1305"
    # Never emit bare YAML null/bool keywords.
    if cipher.lower() in ("null", "none", "off"):
        cipher = "none"
    psk = str(cfg.get("psk") or "").strip()
    token = str(cfg.get("token") or "").strip()
    node_id = str(cfg.get("node_id") or "node").strip() or "node"
    lines = [
        "role: agent",
        f"transport: {transport}",
    ]
    if transport in ("wss", "both"):
        ws = str(cfg.get("ws_url") or "").strip()
        lines.append(f"ws_url: {json.dumps(ws)}")
        lines.append("wss_links: 4")
    lines.append("tunnel:")
    lines.append(f"  psk: {json.dumps(psk)}")
    lines.append(f"  token: {json.dumps(token)}")
    lines.append(f"  node_id: {json.dumps(node_id)}")
    lines.append(f"  cipher: {json.dumps(cipher)}")
    lines.append("  max_streams: 4000")
    if transport in ("udp", "both"):
        peer = str(cfg.get("peer_udp") or "").strip()
        lines.append(f"  peer_udp: {json.dumps(peer)}")
        lines.append('  listen_udp: "0.0.0.0:0"')
        lines.append("  path_count: 1")
    lines.extend([
        "metrics:",
        '  listen: "127.0.0.1:9110"',
        "",
    ])
    return "\n".join(lines)


_TUNNEL_AGENT_UNIT = """[Unit]
Description=L2X Tunnel Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStartPre=-/sbin/modprobe tcp_bbr
ExecStartPre=-/bin/bash -c 'command -v sysctl >/dev/null && sysctl -e -p /etc/sysctl.d/99-l2xpanel-perf.conf || true'
ExecStart=/usr/local/bin/l2x-tunnel-agent -config /etc/l2x-tunnel/agent.yaml
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"""


def _download_tunnel_binary(url: str, dest: Path) -> bool:
    """Download a tunnel binary to dest; return True on success."""
    if not url:
        return False
    import subprocess
    tmp = Path(str(dest) + ".new")
    try:
        r = subprocess.run(
            ["curl", "-fsSL", "--connect-timeout", "20", "--max-time", "180", "-o", str(tmp), url],
            capture_output=True, text=True, timeout=200, check=False,
        )
        if r.returncode == 0 and tmp.exists() and tmp.stat().st_size > 1000:
            os.chmod(tmp, 0o755)
            os.replace(tmp, dest)
            return True
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    return False


def ensure_tunnel_binaries(*, publish_agent: bool = True) -> dict:
    """Prefer GitHub Release assets; fall back to local ``go build`` if needed."""
    import subprocess
    import shutil

    out: dict = {"ok": False, "built": False, "published": False, "source": ""}
    # 1) GitHub release assets → /usr/local/bin + /var/www/l2x-public
    try:
        import ops as ops_mod
        gh = ops_mod.install_tunnel_binaries_from_github()
        out["github"] = gh
        if gh.get("ok"):
            out["ok"] = True
            out["source"] = "github"
            out["published"] = True
            out["bins"] = gh.get("installed") or []
            return out
    except Exception as exc:  # noqa: BLE001
        out["github_error"] = str(exc)

    src = Path("/opt/l2xpanel/tunnel")
    if not (src / "go.mod").exists():
        out["error"] = out.get("github", {}).get("error") or "tunnel sources missing"
        return out
    go = shutil.which("go")
    if not go:
        try:
            subprocess.run(
                ["apt-get", "install", "-y", "golang-go"],
                capture_output=True, text=True, timeout=600, check=False,
            )
            go = shutil.which("go")
        except Exception:
            go = None
        if not go:
            out["error"] = out.get("github", {}).get("error") or "go not installed / GitHub assets missing"
            return out
    Path("/usr/local/bin").mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux"}
    built = []
    for name, cmd_dir in (("l2x-tunneld", "cmd/l2x-tunneld"), ("l2x-tunnel-agent", "cmd/l2x-tunnel-agent")):
        dest = Path("/usr/local/bin") / name
        r = subprocess.run(
            [go, "build", "-ldflags=-s -w", "-o", str(dest), f"./{cmd_dir}"],
            cwd=str(src), env=env, capture_output=True, text=True, timeout=300, check=False,
        )
        if r.returncode != 0:
            out["error"] = (r.stderr or r.stdout or "go build failed")[-400:]
            return out
        try:
            os.chmod(dest, 0o755)
        except OSError:
            pass
        built.append(name)
    out["built"] = True
    out["bins"] = built
    out["source"] = "go-build"
    if publish_agent:
        pub = Path("/var/www/l2x-public")
        try:
            pub.mkdir(parents=True, exist_ok=True)
            shutil.copy2("/usr/local/bin/l2x-tunnel-agent", pub / "l2x-tunnel-agent")
            os.chmod(pub / "l2x-tunnel-agent", 0o755)
            out["published"] = True
        except OSError as exc:
            out["publish_error"] = str(exc)
    try:
        subprocess.run(
            ["systemctl", "restart", "l2x-tunneld"],
            capture_output=True, timeout=30, check=False,
        )
        out["restarted"] = True
    except Exception:
        pass
    out["ok"] = True
    return out


def stop_tunnel_agent_local() -> dict:
    """Disable L2X tunnel-agent on this host (after +Reverse off / leave L2X)."""
    import subprocess
    try:
        subprocess.run(
            ["systemctl", "disable", "--now", "l2x-tunnel-agent"],
            capture_output=True, timeout=30, check=False,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:200]}
    # Leave agent.yaml in place for easy re-enable; service must stay stopped.
    return {"ok": True, "stopped": True}


def apply_tunnel_agent_local(cfg: dict | None) -> dict:
    """Write agent.yaml on this host and restart l2x-tunnel-agent (NAT/reverse pull/push)."""
    if not isinstance(cfg, dict):
        return {"ok": False, "error": "tunnel_agent missing"}
    psk = str(cfg.get("psk") or "").strip()
    token = str(cfg.get("token") or "").strip()
    if not psk or not token:
        return {"ok": False, "error": "tunnel_agent missing psk/token"}
    body = render_agent_tunnel_yaml(cfg)
    try:
        Path("/etc/l2x-tunnel").mkdir(parents=True, exist_ok=True)
        path = Path("/etc/l2x-tunnel/agent.yaml")
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        changed = body != old
        path.write_text(body, encoding="utf-8")
        os.chmod("/etc/l2x-tunnel/agent.yaml", 0o600)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    import subprocess

    bin_path = Path("/usr/local/bin/l2x-tunnel-agent")
    if not bin_path.exists():
        urls: list[str] = []
        u = str(cfg.get("binary_url") or "").strip()
        if u:
            urls.append(u)
        for gu in (cfg.get("github_urls") or []):
            g = str(gu or "").strip()
            if g and g not in urls:
                urls.append(g)
        for gu in tunnel_agent_github_urls():
            if gu not in urls:
                urls.append(gu)
        got = False
        for url in urls:
            if _download_tunnel_binary(url, bin_path):
                got = True
                break
        if not got:
            ensure_tunnel_binaries(publish_agent=False)
    unit = Path("/etc/systemd/system/l2x-tunnel-agent.service")
    try:
        unit_created = False
        if not unit.exists():
            unit.write_text(_TUNNEL_AGENT_UNIT, encoding="utf-8")
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30, check=False)
            unit_created = True
        if not bin_path.exists():
            return {
                "ok": False,
                "changed": changed,
                "error": (
                    "l2x-tunnel-agent binary missing — обновите мастер (assets с GitHub Release "
                    "в /var/www/l2x-public/) или дождитесь CI tunnel-binaries"
                ),
                "has_binary": False,
            }
        subprocess.run(
            ["systemctl", "enable", "--now", "l2x-tunnel-agent"],
            capture_output=True, timeout=30, check=False,
        )
        # Restart ONLY when agent.yaml changed or unit was just installed / inactive.
        # Do NOT honor cfg.force here — build_tunnel_agent_config always sets force=True,
        # and unconditional restart was killing WSS every ~5 min (outbound probe →
        # last_test → NAT pull version flip → apply identical yaml → restart).
        inactive = subprocess.run(
            ["systemctl", "is-active", "--quiet", "l2x-tunnel-agent"],
            capture_output=True, timeout=10, check=False,
        ).returncode != 0
        if changed or unit_created or inactive:
            subprocess.run(
                ["systemctl", "restart", "l2x-tunnel-agent"],
                capture_output=True, timeout=30, check=False,
            )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "changed": changed}
    return {"ok": True, "changed": changed, "profile": cfg.get("profile"), "has_binary": bin_path.exists()}


def export_tunnel_bundle() -> dict:
    """PSK/token (+ listen bits) from local l2x-tunneld config for promote handoff."""
    out: dict = {}
    path = Path("/etc/l2x-tunnel/tunneld.yaml")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return out
    import re as _re
    for key in ("psk", "token", "cipher"):
        m = _re.search(rf"(?:^|\n)\s*{key}:\s*\"([^\"]+)\"", text)
        if not m:
            m = _re.search(rf"(?:^|\n)\s*{key}:\s*'([^']+)'", text)
        if not m:
            m = _re.search(rf"(?:^|\n)\s*{key}:\s*(\S+)", text)
        if m:
            out[key] = m.group(1).strip()
    for key in ("socks_listen", "ws_listen", "proxy_listen", "ws_path"):
        m = _re.search(rf"(?:^|\n)\s*{key}:\s*\"([^\"]+)\"", text)
        if not m:
            m = _re.search(rf"(?:^|\n)\s*{key}:\s*'([^']+)'", text)
        if not m:
            m = _re.search(rf"(?:^|\n)\s*{key}:\s*(\S+)", text)
        if m:
            out[key] = m.group(1).strip().strip('"')
    return out


def render_tunnel_yaml(
    bundle: dict | None,
    tun_settings: dict | None = None,
    *,
    enable_udp: bool = False,
) -> str:
    """Render l2x-tunneld.yaml from promote tunnel bundle + settings."""
    bundle = dict(bundle or {})
    tun_settings = dict(tun_settings or {})
    psk = str(bundle.get("psk") or "").strip()
    token = str(bundle.get("token") or "").strip()
    if not psk or not token:
        return ""
    path = str(tun_settings.get("ws_path") or bundle.get("ws_path") or "/ws-l2x-tunnel").strip()
    if not path.startswith("/"):
        path = "/" + path
    socks = str(tun_settings.get("socks_host") or "127.0.0.1").strip() or "127.0.0.1"
    try:
        socks_port = int(tun_settings.get("socks_port") or 11080)
    except (TypeError, ValueError):
        socks_port = 11080
    ws_listen = str(tun_settings.get("ws_listen") or bundle.get("ws_listen") or "127.0.0.1:11081").strip()
    cipher = str(bundle.get("cipher") or "chacha20poly1305").strip() or "chacha20poly1305"
    transport = "both" if enable_udp else "wss"
    listen_udp = str(tun_settings.get("udp_listen") or "0.0.0.0:4443").strip() if enable_udp else "127.0.0.1:0"
    # Single UDP path — multi-port bind (4443..4446) previously killed tunneld if any port busy.
    path_count = 1
    if cipher.lower() in ("null", "none", "off", ""):
        cipher = "chacha20poly1305"
    return (
        "role: portal\n"
        f"transport: {transport}\n"
        "tunnel:\n"
        f"  psk: {json.dumps(psk)}\n"
        f"  token: {json.dumps(token)}\n"
        f"  listen_udp: {json.dumps(listen_udp)}\n"
        f"  path_count: {path_count}\n"
        f"  cipher: {json.dumps(cipher)}\n"
        "  max_streams: 4000\n"
        f"proxy_listen: {json.dumps(str(bundle.get('proxy_listen') or '127.0.0.1:18080'))}\n"
        f"socks_listen: {json.dumps(f'{socks}:{socks_port}')}\n"
        f"ws_listen: {json.dumps(ws_listen)}\n"
        f"ws_path: {json.dumps(path)}\n"
        "metrics:\n"
        "  listen: \"127.0.0.1:9109\"\n"
    )


def sync_tunneld_for_fleet(store: dict, *, ensure_bins: bool = True) -> dict:
    """Rewrite tunneld.yaml when fleet UDP profile requires public UDP listen.

    ``ensure_bins=False`` — only rewrite yaml + restart (use after node delete so we
    never block the panel on a GitHub/apt binary download).
    """
    bins: dict = {"ok": True, "skipped": True}
    if ensure_bins:
        bins = ensure_tunnel_binaries(publish_agent=True)
    bundle = export_tunnel_bundle()
    if not bundle.get("psk") or not bundle.get("token"):
        return {"ok": False, "error": "tunneld.yaml missing psk/token", "skipped": True, "bins": bins}
    tun = ensure_tunnel_settings(store)
    need_udp = fleet_needs_udp_tunnel(store)
    body = render_tunnel_yaml(bundle, tun, enable_udp=need_udp)
    if not body:
        return {"ok": False, "error": "render failed", "bins": bins}
    path = Path("/etc/l2x-tunnel/tunneld.yaml")
    unchanged = False
    try:
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        unchanged = body == old
        if not unchanged:
            Path("/etc/l2x-tunnel").mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
            os.chmod("/etc/l2x-tunnel/tunneld.yaml", 0o600)
    except OSError as exc:
        return {"ok": False, "error": str(exc), "bins": bins}
    try:
        import subprocess
        # Always restart after profile churn so AltCipher / UDP listen pick up.
        subprocess.run(["systemctl", "restart", "l2x-tunneld"], capture_output=True, timeout=30, check=False)
    except Exception:
        pass
    return {"ok": True, "udp": need_udp, "restarted": True, "unchanged": unchanged, "bins": bins}


def apply_tunnel_bundle(bundle: dict | None, tun_settings: dict | None = None) -> dict:
    """Write /etc/l2x-tunnel/tunneld.yaml essentials on a newly promoted master."""
    body = render_tunnel_yaml(bundle, tun_settings, enable_udp=False)
    if not body:
        return {"ok": False, "error": "tunnel bundle missing psk/token"}
    try:
        Path("/etc/l2x-tunnel").mkdir(parents=True, exist_ok=True)
        Path("/etc/l2x-tunnel/tunneld.yaml").write_text(body, encoding="utf-8")
        os.chmod("/etc/l2x-tunnel/tunneld.yaml", 0o600)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        import subprocess
        subprocess.run(["systemctl", "restart", "l2x-tunneld"], capture_output=True, timeout=30, check=False)
    except Exception:
        pass
    path = str((tun_settings or {}).get("ws_path") or (bundle or {}).get("ws_path") or "")
    return {"ok": True, "ws_path": path}


def retarget_tunnel_agent_ssh(
    node: dict,
    *,
    ws_url: str = "",
    psk: str = "",
    token: str = "",
    ssh_password: str = "",
    timeout: int = 60,
    transport: str = "",
    cipher: str = "",
    peer_udp: str = "",
    agent_yaml: str = "",
) -> dict:
    """Point a Go tunnel-only agent at the master (WSS/UDP profile) after promote or profile change."""
    if not uses_l2x_tunnel(node):
        return {"ok": False, "error": "not an L2X tunnel node", "skipped": True}
    if not is_tunnel_only_node(node) and not agent_yaml:
        # Panel agents get tunnel_agent via /agent/pull|apply; SSH retarget is for tunnel-only.
        return {"ok": False, "error": "not a tunnel-only node", "skipped": True}
    domain = node.get("domain") or ""
    user = node.get("ssh_user") or "root"
    port = int(node.get("ssh_port") or 22)
    if not domain or not ssh_password:
        return {"ok": False, "error": "нужны domain и SSH-пароль для retarget L2X agent"}
    aid = tunnel_agent_id(node)
    spec = tunnel_profile_spec(node)
    transport = (transport or spec["transport"]).strip() or "wss"
    cipher = (cipher or spec["cipher"]).strip() or "chacha20poly1305"
    if not agent_yaml:
        if transport == "wss" and not ws_url:
            return {"ok": False, "error": "ws_url required"}
        if transport == "udp" and not peer_udp:
            return {"ok": False, "error": "peer_udp required"}
        agent_yaml = render_agent_tunnel_yaml({
            "transport": transport,
            "cipher": cipher,
            "psk": psk,
            "token": token,
            "node_id": aid,
            "ws_url": ws_url,
            "peer_udp": peer_udp,
        })
    try:
        client, fp = _ssh_connect(
            domain, user, ssh_password, port,
            expected_fp=str(node.get("ssh_hostkey_fp") or ""),
        )
        if fp:
            node["ssh_hostkey_fp"] = fp
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"SSH: {exc}"}
    try:
        remote = (
            "import json,re,subprocess\n"
            "from pathlib import Path\n"
            f"body={agent_yaml!r}; ws={ws_url!r}; psk={psk!r}; tok={token!r}; nid={aid!r}\n"
            "p=Path('/etc/l2x-tunnel/agent.yaml')\n"
            "p.parent.mkdir(parents=True, exist_ok=True)\n"
            "if body.strip():\n"
            "  p.write_text(body); print('retargeted', 'yaml')\n"
            "else:\n"
            "  text=p.read_text() if p.exists() else ''\n"
            "  if not text.strip():\n"
            "    text='role: agent\\ntransport: wss\\nws_url: %s\\ntunnel:\\n'"
            "    '  psk: %s\\n  token: %s\\n  node_id: %s\\n  cipher: chacha20poly1305\\n'"
            "    '  max_streams: 4000\\nmetrics:\\n  listen: 127.0.0.1:9110\\n' % ("
            "ws, json.dumps(psk), json.dumps(tok), json.dumps(nid))\n"
            "  else:\n"
            "    if re.search(r'(?m)^ws_url:\\s*', text):\n"
            "      text=re.sub(r'(?m)^ws_url:\\s*.*$', 'ws_url: '+ws, text, count=1)\n"
            "    else:\n"
            "      text=text.rstrip()+'\\nws_url: '+ws+'\\n'\n"
            "    if psk and re.search(r'(?m)^\\s*psk:\\s*', text):\n"
            "      text=re.sub(r'(?m)^(\\s*psk:\\s*).*$', lambda m: m.group(1)+json.dumps(psk), text, count=1)\n"
            "    if tok and re.search(r'(?m)^\\s*token:\\s*', text):\n"
            "      text=re.sub(r'(?m)^(\\s*token:\\s*).*$', lambda m: m.group(1)+json.dumps(tok), text, count=1)\n"
            "  p.write_text(text); print('retargeted', ws)\n"
            "# network perf even when agent binary is older than netperf.Apply()\n"
            "mem=1024\n"
            "try:\n"
            "  for line in Path('/proc/meminfo').read_text().splitlines():\n"
            "    if line.startswith('MemTotal:'): mem=int(line.split()[1])//1024; break\n"
            "except Exception: pass\n"
            "buf,ct=(67108864,1048576) if mem>=3500 else ((33554432,524288) if mem>=1800 else (16777216,262144))\n"
            "sysbody=('\\n'.join([\n"
            "  f'# managed by l2x-panel retarget — network perf (RAM {mem} MB)',\n"
            "  'net.core.default_qdisc = fq','net.ipv4.tcp_congestion_control = bbr',\n"
            "  f'net.core.rmem_max = {buf}',f'net.core.wmem_max = {buf}',\n"
            "  'net.core.rmem_default = 1048576','net.core.wmem_default = 1048576',\n"
            "  f'net.ipv4.tcp_rmem = 4096 131072 {buf}',f'net.ipv4.tcp_wmem = 4096 65536 {buf}',\n"
            "  'net.ipv4.udp_rmem_min = 16384','net.ipv4.udp_wmem_min = 16384',\n"
            "  'net.core.netdev_max_backlog = 16384','net.core.somaxconn = 65535',\n"
            "  'net.ipv4.tcp_max_syn_backlog = 65535','net.ipv4.ip_local_port_range = 10240 65535',\n"
            "  'net.ipv4.ip_local_reserved_ports = 11080,11081,18080,19100',\n"
            "  'net.ipv4.tcp_notsent_lowat = 16384','net.ipv4.tcp_fastopen = 3',\n"
            "  'net.ipv4.tcp_slow_start_after_idle = 0','net.ipv4.tcp_mtu_probing = 1',\n"
            "  f'-net.netfilter.nf_conntrack_max = {ct}',\n"
            "])+ '\\n')\n"
            "Path('/etc/sysctl.d').mkdir(parents=True, exist_ok=True)\n"
            "Path('/etc/sysctl.d/99-l2xpanel-perf.conf').write_text(sysbody)\n"
            "Path('/etc/modules-load.d').mkdir(parents=True, exist_ok=True)\n"
            "Path('/etc/modules-load.d/l2x-perf.conf').write_text('tcp_bbr\\n')\n"
            "subprocess.run(['modprobe','tcp_bbr'], capture_output=True)\n"
            "subprocess.run(['sysctl','-e','-p','/etc/sysctl.d/99-l2xpanel-perf.conf'], capture_output=True)\n"
            "# force fq on physical NICs (default_qdisc alone leaves eth0 on fq_codel)\n"
            "import os\n"
            "for name in sorted(os.listdir('/sys/class/net')):\n"
            "  if name=='lo' or not os.path.exists(f'/sys/class/net/{name}/device'): continue\n"
            "  show=subprocess.run(['tc','qdisc','show','dev',name], capture_output=True, text=True)\n"
            "  root=next((ln for ln in (show.stdout or '').splitlines() if ' root' in ln), (show.stdout or '').splitlines()[:1] and (show.stdout or '').splitlines()[0] or '')\n"
            "  if 'qdisc fq ' in root and 'fq_codel' not in root: continue\n"
            "  subprocess.run(['tc','qdisc','replace','dev',name,'root','fq'], capture_output=True)\n"
            "# low-RAM swapfile\n"
            "swap_kb=0\n"
            "try:\n"
            "  for line in Path('/proc/meminfo').read_text().splitlines():\n"
            "    if line.startswith('SwapTotal:'): swap_kb=int(line.split()[1]); break\n"
            "except Exception: pass\n"
            "if mem < 1800 and swap_kb == 0:\n"
            "  sp=Path('/swapfile')\n"
            "  if not sp.exists():\n"
            "    r=subprocess.run(['fallocate','-l','2G',str(sp)], capture_output=True)\n"
            "    if r.returncode!=0: subprocess.run(['dd','if=/dev/zero',f'of={sp}','bs=1M','count=2048','status=none'], check=False)\n"
            "  os.chmod(sp, 0o600)\n"
            "  subprocess.run(['mkswap',str(sp)], capture_output=True)\n"
            "  subprocess.run(['swapon',str(sp)], capture_output=True)\n"
            "  fst=Path('/etc/fstab')\n"
            "  try:\n"
            "    t=fst.read_text() if fst.exists() else ''\n"
            "    if '/swapfile' not in t: fst.write_text(t.rstrip()+'\\n/swapfile none swap sw 0 0\\n')\n"
            "  except Exception: pass\n"
            "  Path('/etc/sysctl.d/99-l2xpanel-swap.conf').write_text('vm.swappiness = 10\\n')\n"
            "  subprocess.run(['sysctl','-e','-p','/etc/sysctl.d/99-l2xpanel-swap.conf'], capture_output=True)\n"
            "print('netperf applied', mem)\n"
        )
        sftp = client.open_sftp()
        with sftp.file("/tmp/l2x_retarget_agent.py", "w") as f:
            f.write(remote)
        sftp.close()
        r = _ssh_run(
            client,
            "python3 /tmp/l2x_retarget_agent.py && "
            "systemctl restart l2x-tunnel-agent 2>/dev/null || true; "
            "rm -f /tmp/l2x_retarget_agent.py; "
            "curl -sS --max-time 2 http://127.0.0.1:9110/health || true",
            timeout=timeout,
        )
        out = (r.get("stdout") or "") + (r.get("stderr") or "")
        ok = "retargeted" in out and bool(r.get("ok", True))
        return {"ok": ok, "log": out[-800:], "error": "" if ok else (r.get("stderr") or "retarget failed")}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}
    finally:
        try:
            client.close()
        except Exception:
            pass


def tunnel_socks_addr(store: dict) -> tuple[str, int]:
    """Local SOCKS5 published by l2x-tunneld on the master."""
    tun = ensure_tunnel_settings(store)
    host = str(tun.get("socks_host") or "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = int(tun.get("socks_port") or 11080)
    except (TypeError, ValueError):
        port = 11080
    return host, port


def tunnel_agent_id(node: dict) -> str:
    """Stable agent node_id used in HELLO + SOCKS username."""
    tid = str(node.get("tunnel_node_id") or "").strip()
    if tid:
        return tid
    name = slugify(str(node.get("name") or node.get("id") or "node"))
    node["tunnel_node_id"] = name
    return name


def tunnel_agent_online(health: dict, node: dict) -> bool:
    """Whether l2x-tunneld reports this node's agent connected."""
    if not isinstance(health, dict):
        return False
    agents = health.get("agents")
    aid = tunnel_agent_id(node)
    if isinstance(agents, dict):
        return bool(agents.get(aid))
    # No agents map → unknown (do not mark every L2X node online)
    return False


def refresh_tunnel_only_health(store: dict, nodes: list[dict] | None = None) -> None:
    """Refresh l2x-tunneld peer flags; tunnel-only nodes also get online from /health."""
    try:
        import json
        import urllib.request
        with urllib.request.urlopen("http://127.0.0.1:9109/health", timeout=1.5) as resp:
            data = json.loads(resp.read().decode() or "{}")
    except Exception:
        data = None
    for n in nodes if nodes is not None else ensure_list(store):
        if not uses_l2x_tunnel(n):
            n.pop("tunnel_peer_online", None)
            continue
        tunnel_agent_id(n)
        if data is None:
            # Keep last known peer flag if metrics briefly unreachable
            continue
        peer_ok = tunnel_agent_online(data, n)
        n["tunnel_peer_online"] = peer_ok
        # Panel NAT agents keep online from /agent/pull — do not overwrite from tunneld
        if not is_tunnel_only_node(n):
            if not peer_ok:
                tip = (
                    "tunneld peer offline — egress/outbound мёртв. "
                    "Sync ноды; на ноде: systemctl restart l2x-tunnel-agent; "
                    "или профиль NoDPI (WSS). На мастере: UDP :4443 и WSS path открыты."
                )
                prev = str(n.get("last_warning") or "")
                if "tunneld peer offline" not in prev:
                    n["last_warning"] = tip
            elif str(n.get("last_warning") or "").startswith("tunneld peer offline"):
                n["last_warning"] = ""
            continue
        online = peer_ok
        n["online"] = online
        n["last_probe"] = now_iso()
        n["last_probe_error"] = "" if online else "tunneld peer offline"
        if online:
            n["last_seen"] = now_iso()
            n["last_warning"] = ""
            n["last_ok"] = True
            n["fail_streak"] = 0
        n["tunnel_transport"] = "wss"
        n["panel_version"] = n.get("panel_version") or "l2x-tunnel-agent"


def tunnel_node_outbound_config(store: dict, node: dict) -> dict:
    """Xray socks outbound → l2x-tunneld → agent (TCP CONNECT + UDP ASSOCIATE).

    SOCKS user = agent node_id. UDP (Discord voice, QUIC, etc.) works when
    l2x-tunneld supports ASSOCIATE and agents dial ``udp:host:port`` streams.
    """
    host, port = tunnel_socks_addr(store)
    aid = tunnel_agent_id(node)
    return {
        "protocol": "socks",
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "users": [{"user": aid, "pass": "l2x"}],
            }],
        },
        "streamSettings": {
            "sockopt": {"tcpCongestion": "bbr", "tcpNoDelay": True, "tcpFastOpen": True},
        },
    }


def ensure_bridge(node: dict) -> dict:
    """Allocate VLESS/WS bridge credentials used so the master can egress via this node."""
    if not node.get("bridge_uuid"):
        node["bridge_uuid"] = str(uuid.uuid4())
    if not node.get("bridge_path"):
        node["bridge_path"] = "/nb-" + secrets.token_urlsafe(8).replace("_", "").replace("-", "")[:12]
    return node


REVERSE_PORT_BASE = 19100
# NAT node is online while it keeps pulling (agent pulls every ~20s)
PULL_FRESH_SEC = 120


def _ws_like_path() -> str:
    """Same shape as user WS inbounds (/ws-xxxxxxxxxx) — tunnel path is indistinguishable."""
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "/ws-" + "".join(secrets.choice(alphabet) for _ in range(10))


def _xh_like_path() -> str:
    """Same shape as user XHTTP inbounds (/xh-xxxxxxxxxx)."""
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "/xh-" + "".join(secrets.choice(alphabet) for _ in range(10))


# Parallel reverse dials from each NAT agent (same UUID / reverse.tag → load pool)
REVERSE_DIALS_DEFAULT = 4
REVERSE_DIALS_MAX = 16


def ensure_reverse_master(store: dict) -> dict:
    """Master-wide reverse inbound (XHTTP stream-up behind nginx :443)."""
    ns = store.setdefault("settings", {}).setdefault("nodes", {})
    rv = ns.setdefault("rv", {})
    # Prefer XHTTP over legacy WS for throughput (multi-conn + no WS overhead)
    if rv.get("network") != "xhttp":
        rv["network"] = "xhttp"
        if not rv.get("path") or str(rv.get("path") or "").startswith("/ws-"):
            rv["path"] = _xh_like_path()
    if not rv.get("path"):
        rv["path"] = _xh_like_path()
    dials = int(rv.get("dials") or REVERSE_DIALS_DEFAULT)
    rv["dials"] = max(1, min(REVERSE_DIALS_MAX, dials))
    used = {
        int(i.get("port") or 0) for i in store.get("inbounds") or []
        if i.get("tag") != "rv-in"
    }
    port = int(rv.get("port") or 0)
    if not port or port in used:
        port = REVERSE_PORT_BASE
        while port in used:
            port += 1
        rv["port"] = port
    return rv


def ensure_reverse(node: dict) -> dict:
    """Per-node reverse credentials (VLESS user on master rv inbound + portal domain)."""
    if not node.get("rv_uuid"):
        node["rv_uuid"] = str(uuid.uuid4())
    if not node.get("rv_domain"):
        # Only inside the encrypted mux control stream — never seen on the wire
        node["rv_domain"] = f"{secrets.token_hex(6)}.rv.l2x.internal"
    node["rv_tag"] = node_outbound_tag(node)
    return node


def pull_fresh(node: dict, now: datetime | None = None) -> bool:
    last = (node.get("last_pull") or "").strip()
    if not last:
        return False
    try:
        ts = datetime.fromisoformat(last.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = now or datetime.now(timezone.utc)
        return (now - ts).total_seconds() <= PULL_FRESH_SEC
    except Exception:
        return False


def payload_version(payload: dict) -> str:
    """Stable hash for NAT pull. Strip volatile probe/sync timestamps so the
    5‑min outbound probe does not force a full agent re-apply (and tunnel restart).
    """
    import hashlib

    def _strip(obj):
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in ("pushed_at", "last_test", "last_ok", "last_error", "last_warning",
                         "last_sync", "last_pull", "last_seen", "last_probe", "online",
                         "fail_streak", "tunnel_peer_online"):
                    continue
                out[k] = _strip(v)
            return out
        if isinstance(obj, list):
            return [_strip(x) for x in obj]
        return obj

    body = _strip({k: v for k, v in (payload or {}).items() if k != "pushed_at"})
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:24]


def version_tuple(v: str) -> tuple[int, ...]:
    out = []
    for part in str(v or "").strip().lstrip("v").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)


def apply_pull_seen(
    node: dict, *, version: str = "", status: dict | None = None, master_version: str = "",
) -> list[dict]:
    """Master side: NAT node checked in → online + last apply status from the agent."""
    node["last_pull"] = now_iso()
    events = apply_health_probe(node, {"ok": True, "version": version})
    st = status if isinstance(status, dict) else {}
    warns: list[str] = []
    if st:
        node["last_ok"] = bool(st.get("ok"))
        node["last_error"] = "" if st.get("ok") else str(st.get("error") or "")[:400]
        raw = st.get("warnings") or []
        warns = [raw] if isinstance(raw, str) else [str(w) for w in raw if w]
    if version and master_version and version_tuple(version) < version_tuple(master_version):
        warns.insert(0, (
            f"Нода на v{version}, мастер v{master_version} — обновление через agent pull"
        ))
    if node.get("update_requested"):
        warns.insert(0, "Обновление поставлено в очередь (agent pull ≤20 с)")
    if node.get("xray_update_requested"):
        warns.insert(0, f"Xray {node.get('xray_update_requested')}: в очереди agent pull")
    xv = str(st.get("xray_version") or "").strip()
    if xv:
        node["xray_version"] = xv.lstrip("vV")
    if "xray_active" in st:
        node["xray_active"] = bool(st.get("xray_active"))
    if st.get("reverse_ok") is False and uses_reverse(node) and node.get("as_outbound"):
        warns.append("NAT reverse на ноде не поднят (нет rv-up/rv-direct)")
    elif st.get("reverse_ok") is True:
        node["reverse_ok"] = True
    if isinstance(st.get("rv_conns"), int):
        node["rv_conns"] = st["rv_conns"]
    node["last_warning"] = "; ".join(warns)[:600]
    return events


def pull_wants_update(node: dict, agent_version: str, master_version: str) -> bool:
    """NAT agent should self-update via pull: manual queue, or while behind target version.

    Slim nodes compare against master's ``NODE_VERSION`` (recommended node package),
    not the panel semver.
    """
    manual = bool(node.pop("update_requested", None))
    target = master_version
    slim = bool(node.get("slim_node")) or str(node.get("install_kind") or "") == "node"
    if slim:
        # Prefer explicit node target; fall back to NODE_VERSION shipped on master.
        target = str(node.get("node_update_target") or "").strip() or str(master_version or "").strip()
        try:
            from pathlib import Path
            nv = Path(__file__).resolve().parent.joinpath("NODE_VERSION")
            if not target and nv.is_file():
                target = nv.read_text(encoding="utf-8").strip().splitlines()[0].strip()
        except Exception:
            pass
    if not agent_version or not target:
        return manual
    if version_tuple(agent_version) < version_tuple(target):
        return True
    return manual


def pull_xray_update_tag(node: dict, status: dict | None = None) -> str:
    """NAT Xray update command for /agent/pull.

    Unlike panel update, this must NOT be one-shot: keep re-sending until the agent
    reports an installed version >= requested (missed pull / panel-update early-return
    / failed download must not drop the queue forever).
    """
    requested = str(node.get("xray_update_requested") or "").strip()
    if not requested:
        return ""
    st = status if isinstance(status, dict) else {}
    reported = str(st.get("xray_version") or node.get("xray_version") or "").strip()
    if reported and version_tuple(reported) >= version_tuple(requested):
        node.pop("xray_update_requested", None)
        return ""
    tag = requested if requested.startswith("v") or requested.startswith("V") else f"v{requested}"
    node["xray_update_requested"] = tag
    return tag


def pull_request(master_url: str, token: str, body: dict, timeout: int = 30) -> dict:
    """Agent side: POST /agent/pull on master (plain HTTPS, outbound only)."""
    url = master_url.rstrip("/") + "/agent/pull"
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            parsed = json.loads(exc.read().decode("utf-8", "replace") or "{}")
        except Exception:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        detail = parsed.get("error") or ""
        return {**parsed, "ok": False, "status": exc.code, "error": f"HTTP {exc.code} {detail}".strip()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def report_request(master_url: str, token: str, body: dict, timeout: int = 20) -> dict:
    """Agent side: POST /agent/report — traffic/online snapshot for direct_connect nodes."""
    url = master_url.rstrip("/") + "/agent/report"
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            parsed = json.loads(exc.read().decode("utf-8", "replace") or "{}")
        except Exception:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        detail = parsed.get("error") or ""
        return {**parsed, "ok": False, "status": exc.code, "error": f"HTTP {exc.code} {detail}".strip()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def node_by_outbound_tag(store: dict, tag: str) -> dict | None:
    tag = str(tag or "").strip()
    if not tag:
        return None
    for n in ensure_list(store):
        if node_outbound_tag(n) == tag:
            return n
    for o in store.get("outbounds_custom") or []:
        if o.get("tag") != tag:
            continue
        nid = o.get("node_id")
        if not nid:
            break
        return next((n for n in ensure_list(store) if n.get("id") == nid), None)
    return None


def _accumulate_agent_counters(row: dict, up: int, down: int) -> bool:
    """Merge absolute agent StatsService counters into master by_email row.

    Uses agent_last_* so master's own last_up/last_down (hairpin harvest) stay intact.
    """
    changed = False
    for key, last_key, cur_v in (("up", "agent_last_up", up), ("down", "agent_last_down", down)):
        cur_v = int(cur_v or 0)
        last_v = int(row.get(last_key) or 0)
        delta = cur_v - last_v if cur_v >= last_v else cur_v
        if delta:
            row[key] = int(row.get(key) or 0) + delta
            changed = True
        if cur_v != last_v:
            row[last_key] = cur_v
            changed = True
    return changed


def apply_direct_tag_traffic(
    store: dict,
    tag: str,
    traffic: dict | None,
    online: dict | None = None,
) -> bool:
    """Fold absolute StatsService counters for ``tag`` into client traffic (master-compatible).

    Used on master (from agent reports) and on the Direct agent itself (local count → kick).
    Tracks deltas via ``agent_last_*`` so totals stay consistent across sync.
    """
    tag = str(tag or "").strip()
    if not tag:
        return False
    suffix = f"~{tag}"
    traffic = traffic if isinstance(traffic, dict) else {}
    online = online if isinstance(online, dict) else {}
    changed = False
    try:
        import xray_runtime as xray
    except Exception:
        xray = None  # type: ignore

    for client in store.get("clients") or []:
        if not isinstance(client, dict):
            continue
        if xray:
            try:
                xray.ensure_client(client)
            except Exception:
                pass
        tr = client.setdefault("traffic", {})
        if not isinstance(tr, dict):
            client["traffic"] = {"up": 0, "down": 0, "by_email": {}}
            tr = client["traffic"]
        by = tr.setdefault("by_email", {})
        if not isinstance(by, dict):
            tr["by_email"] = {}
            by = tr["by_email"]
        base = str(client.get("email") or "")
        if not base:
            continue
        default_ob = str(client.get("outbound") or "direct")
        if xray:
            try:
                default_ob = xray.client_default_outbound(store, client)
            except Exception:
                pass

        candidates = {f"{base}{suffix}"}
        if default_ob == tag:
            candidates.add(base)

        daily = None
        if xray:
            try:
                daily = xray._ensure_daily_bucket(client)
            except Exception:
                daily = None

        saw_activity = False
        for email in list(candidates):
            cur = traffic.get(email)
            if not isinstance(cur, dict) and email == base:
                cur = traffic.get(f"{base}{suffix}")
            if not isinstance(cur, dict):
                continue
            store_email = email if email.endswith(suffix) else f"{base}{suffix}"
            row = by.setdefault(store_email, {
                "up": 0, "down": 0, "last_up": 0, "last_down": 0,
                "agent_last_up": 0, "agent_last_down": 0,
            })
            before_up = int(row.get("up") or 0)
            before_down = int(row.get("down") or 0)
            if _accumulate_agent_counters(row, int(cur.get("up") or 0), int(cur.get("down") or 0)):
                changed = True
                d_up = int(row.get("up") or 0) - before_up
                d_down = int(row.get("down") or 0) - before_down
                if d_up or d_down:
                    saw_activity = True
                if daily is not None and (d_up or d_down):
                    daily["up"] = int(daily.get("up") or 0) + max(0, d_up)
                    daily["down"] = int(daily.get("down") or 0) + max(0, d_down)
                    trow = daily.setdefault("by_tag", {}).setdefault(tag, {"up": 0, "down": 0})
                    trow["up"] = int(trow.get("up") or 0) + max(0, d_up)
                    trow["down"] = int(trow.get("down") or 0) + max(0, d_down)

        # Online IPs for this client on this tag (email or email~tag)
        for key in (base, f"{base}{suffix}"):
            ipmap = online.get(key)
            if isinstance(ipmap, dict) and ipmap:
                saw_activity = True
                break

        if by:
            up = sum(int(r.get("up") or 0) for r in by.values() if isinstance(r, dict))
            down = sum(int(r.get("down") or 0) for r in by.values() if isinstance(r, dict))
            if tr.get("up") != up or tr.get("down") != down:
                tr["up"], tr["down"] = up, down
                changed = True

        if saw_activity:
            client["last_online"] = now_iso()
            changed = True

    # None = leave previous online snapshot; {} = everyone offline on this node
    if online is not None:
        bucket = store.setdefault("_agent_online", {})
        before = {k: dict(v) for k, v in bucket.items()
                  if str(k).endswith(suffix) and isinstance(v, dict)}
        for k in list(bucket.keys()):
            if str(k).endswith(suffix):
                bucket.pop(k, None)
        for email, ips in online.items():
            em = str(email or "")
            if not em.endswith(suffix):
                if "~" in em:
                    continue
                em = f"{em}{suffix}"
            if isinstance(ips, dict):
                bucket[em] = {str(k): int(v or 0) for k, v in ips.items()}
            elif isinstance(ips, list):
                bucket[em] = {str(ip): 0 for ip in ips}
        after = {k: dict(v) for k, v in bucket.items()
                 if str(k).endswith(suffix) and isinstance(v, dict)}
        if after != before:
            changed = True

    return changed


def apply_agent_traffic_report(
    store: dict,
    node: dict,
    traffic: dict | None,
    online: dict | None = None,
) -> bool:
    """Merge direct_connect agent stats into master client traffic (+ optional online map)."""
    if not uses_direct_connect(node):
        return False
    changed = apply_direct_tag_traffic(store, node_outbound_tag(node), traffic, online)
    node["last_traffic_report"] = now_iso()
    return changed


def _dc_report_base_email(email: str, *, self_suffix: str) -> str | None:
    """Map a local Xray email to the client base email for Direct traffic reports.

    Multi-inbound Direct cores ship ``email`` + ``email~preset-*`` copies
    (see ``split_dc_clients_per_inbound``). Stats for those must roll up into
    ``email~node_TAG`` or they never reach the master / subscription counters.
    """
    em = str(email or "").strip()
    if not em or em.startswith("bridge@"):
        return None
    if em.endswith(self_suffix):
        base = em[: -len(self_suffix)]
        return base or None
    if "~" not in em:
        return em
    base, _, rest = em.partition("~")
    if not base:
        return None
    # Foreign node_* identity — not this agent's client copy
    if rest.startswith("node_"):
        return None
    # email~preset-* / email~inbound-tag → base
    return base


def collect_direct_connect_stats(store: dict) -> tuple[dict, dict, str] | None:
    """On Direct agent: absolute user traffic/online for this node's tag.

    Returns ``(traffic, online, tag)`` or None.
    """
    ns = (store.get("settings") or {}).get("nodes") or {}
    if not ns.get("direct_connect"):
        return None
    tag = str(ns.get("direct_connect_tag") or "").strip()
    if not tag:
        return None
    try:
        import xray_runtime as xray
        users = xray.query_user_stats()
        online_raw = xray.query_online()
    except Exception:
        return None
    suffix = f"~{tag}"
    traffic: dict[str, dict[str, int]] = {}
    for email, cur in (users or {}).items():
        if not isinstance(cur, dict):
            continue
        base = _dc_report_base_email(str(email or ""), self_suffix=suffix)
        if not base:
            continue
        key = f"{base}{suffix}"
        prev = traffic.get(key) or {"up": 0, "down": 0}
        traffic[key] = {
            "up": int(prev["up"]) + int(cur.get("up") or 0),
            "down": int(prev["down"]) + int(cur.get("down") or 0),
        }
    online: dict[str, dict[str, int]] = {}
    for email, ips in (online_raw or {}).items():
        if not isinstance(ips, dict):
            continue
        base = _dc_report_base_email(str(email or ""), self_suffix=suffix)
        if not base:
            continue
        key = f"{base}{suffix}"
        bucket = online.setdefault(key, {})
        for ip, ts in ips.items():
            ip_s = str(ip)
            try:
                ts_i = int(ts or 0)
            except (TypeError, ValueError):
                ts_i = 0
            prev = int(bucket.get(ip_s) or 0)
            if ts_i >= prev:
                bucket[ip_s] = ts_i
    return traffic, online, tag


def collect_direct_connect_report(store: dict) -> dict | None:
    """On agent: build traffic/online payload for master /agent/report."""
    ns = (store.get("settings") or {}).get("nodes") or {}
    if not ns.get("direct_connect"):
        return None
    node_id = str(ns.get("upstream_node_id") or "").strip()
    if not node_id:
        return None
    stats = collect_direct_connect_stats(store)
    if not stats:
        return None
    traffic, online, tag = stats
    return {
        "node_id": node_id,
        "direct_connect_tag": tag,
        "traffic": traffic,
        "online": online,
        "reported_at": now_iso(),
    }


def apply_master_access_snapshot(store: dict, access: dict | None) -> bool:
    """Apply master ``email → access_ok`` map on Direct agent (flags only)."""
    if not isinstance(access, dict) or not access:
        return False
    try:
        import xray_runtime as xray
    except Exception:
        return False
    changed = False
    by_email = {
        str(c.get("email") or ""): c
        for c in (store.get("clients") or [])
        if isinstance(c, dict) and c.get("email")
    }
    for email, ok in access.items():
        client = by_email.get(str(email or ""))
        if not client:
            continue
        xray.ensure_client(client)
        want_ok = bool(ok)
        if want_ok:
            if client.get("quota_exceeded") and not xray.client_total_exceeded(client):
                client["quota_exceeded"] = False
                changed = True
            if client.get("expired") and not xray.client_is_expired(client):
                client["expired"] = False
                changed = True
            if client.get("daily_exceeded") and not xray.client_daily_exceeded(client):
                client["daily_exceeded"] = False
                changed = True
        else:
            if xray.client_is_expired(client):
                if not client.get("expired"):
                    client["expired"] = True
                    changed = True
            elif xray.client_total_exceeded(client):
                if not client.get("quota_exceeded"):
                    client["quota_exceeded"] = True
                    changed = True
            elif xray.client_daily_exceeded(client):
                if not client.get("daily_exceeded"):
                    client["daily_exceeded"] = True
                    changed = True
            else:
                # Blocked by aggregate traffic counted on other nodes
                if not client.get("quota_exceeded"):
                    client["quota_exceeded"] = True
                    changed = True
    return changed




def node_pull_base(node: dict) -> str:
    """https://host/base_path — what a NAT agent uses as master_url when this node is master."""
    base = (node.get("url") or "").rstrip("/")
    if not base:
        dom = _normalize_domain(node.get("domain") or "")
        base = f"https://{dom}" if dom else ""
    if not base:
        return ""
    bp = (node.get("base_path") or "").strip().strip("/")
    return f"{base}/{bp}" if bp else base


def master_candidates(store: dict, *, self_url: str = "", exclude_id: str = "") -> list[str]:
    """Pull URLs a NAT agent may fail over to: this master first, then mirror peers."""
    out: list[str] = []
    if self_url:
        out.append(self_url.rstrip("/"))
    for n in ensure_list(store):
        if n.get("id") == exclude_id or n.get("nat") or not n.get("enabled", True):
            continue
        if not n.get("mirror"):
            continue
        u = node_pull_base(n)
        if u and u not in out:
            out.append(u)
    return out


def bridge_inbound(node: dict) -> dict:
    """Inbound definition pushed to the remote node for master→node egress."""
    ensure_bridge(node)
    return {
        "id": 9000 + (abs(hash(node["id"])) % 1000),
        "tag": "node-bridge",
        "remark": "L2X node bridge (master egress)",
        "enabled": True,
        "listen": "127.0.0.1",
        "port": 19000,
        "protocol": "vless",
        "settings": {"flow": "", "decryption": "none", "encryption": ""},
        "stream": {
            "network": "ws",
            "security": "none",
            "ws": {"path": node["bridge_path"], "host": "", "accept_proxy_protocol": False},
            "tls": {"server_name": "", "cert_file": "", "key_file": "", "alpn": ["h2", "http/1.1"],
                    "fingerprint": "firefox", "min_version": "1.2", "allow_insecure": False,
                    "reject_unknown_sni": False, "ech_server_keys": ""},
            "reality": {"dest": "ya.ru:443", "server_names": ["ya.ru"], "private_key": "", "public_key": "",
                        "short_ids": [], "fingerprint": "firefox", "spider_x": "/", "show": False, "xver": 0},
            "raw": {"header": "none", "http_host": "", "http_path": "/", "accept_proxy_protocol": False},
            "grpc": {"service_name": "grpc", "multi_mode": False, "authority": ""},
            "httpupgrade": {"path": "/up", "host": "", "accept_proxy_protocol": False},
            "xhttp": {"path": "/xh", "host": "", "mode": "auto", "extra": ""},
            "kcp": {"mtu": 1350, "tti": 20, "uplink": 5, "downlink": 20, "congestion": False, "header": "none", "seed": ""},
            "sockopt": {"enabled": False},
        },
        "sniffing": {"enabled": False, "dest": ["http", "tls", "quic"], "route_only": False, "metadata_only": False},
        "fallbacks": [],
        "outbound": "direct",
    }


def node_outbound_tag(node: dict) -> str:
    return f"node_{slugify(node.get('name') or 'node')}"


def node_user_title(node: dict | None) -> str:
    """Display name for clients (subscription / share). Empty → technical node name."""
    if not isinstance(node, dict):
        return "node"
    title = str(node.get("user_title") or "").strip()
    if title:
        return title
    return str(node.get("name") or "node").strip() or "node"


def node_outbound_config(node: dict) -> dict:
    """Xray outbound on the master that tunnels through the remote node's bridge inbound."""
    ensure_bridge(node)
    domain = (node.get("domain") or "").strip()
    if not domain:
        # derive from URL
        from urllib.parse import urlparse
        domain = urlparse(node.get("url") or "").hostname or ""
    return {
        "protocol": "vless",
        # packetEncoding xudp: Discord/voice UDP over the WS bridge (without it UDP is dropped)
        "settings": {
            "vnext": [{
                "address": domain,
                "port": 443,
                "users": [{"id": node["bridge_uuid"], "encryption": "none", "flow": ""}],
            }],
            "packetEncoding": "xudp",
        },
        "streamSettings": {
            "network": "ws",
            "security": "tls",
            "wsSettings": {"path": node["bridge_path"], "headers": {}},
            "tlsSettings": {"serverName": domain, "allowInsecure": False, "fingerprint": "firefox",
                            "alpn": ["http/1.1"]},
            "sockopt": {"tcpCongestion": "bbr", "tcpNoDelay": True, "tcpFastOpen": True},
        },
    }


def classify_node_egress(node: dict | None) -> str:
    """Egress class for outbound listing: ``l2x_udp`` | ``reverse`` | ``direct`` | ``bridge``.

    Unlike ``uses_l2x_tunnel`` / ``uses_direct_connect``, does **not** require
    ``as_outbound`` — every enabled node appears in Исходящие (disabled until
    enabled manually). Read-only: does not mutate ``tunnel_mode``.
    """
    if not isinstance(node, dict) or not node.get("enabled", True):
        return ""
    mode = str(node.get("tunnel_mode") or "").strip()
    if mode == "l2x_udp":
        return "l2x_udp"
    if mode in ("xray_reverse", "bridge", "off", "direct"):
        if mode == "xray_reverse" or node.get("nat") or node.get("rv_mode"):
            return "reverse"
        if node.get("direct_connect"):
            return "direct"
        return "bridge"
    # Empty mode — same sticky rules as uses_l2x_tunnel (without writes)
    if node.get("rv_uuid") or node.get("rv_mode"):
        return "reverse"
    if str(node.get("tunnel_node_id") or "").strip() and not str(node.get("token") or "").strip():
        return "l2x_udp"
    if node.get("nat"):
        return "l2x_udp"
    if node.get("direct_connect"):
        return "direct"
    return "bridge"


def upsert_node_outbound(store: dict, node: dict, *, force_enabled: bool | None = None) -> None:
    """Sync node → outbounds_custom for every enabled node.

    New entries are created **disabled** (and ``in_sub=False``); manual toggle
    enables them. Sync refreshes config/remark but preserves ``enabled`` / ``in_sub``.
    ``force_enabled`` overrides the preserved flag (core/outbounds power toggle).
    ``as_outbound`` still gates live tunnel/bridge plumbing; enabling an outbound
    in the UI should set ``as_outbound`` (see core/outbounds toggle).
    """
    customs = store.setdefault("outbounds_custom", [])
    tag = node_outbound_tag(node)
    existing = next((o for o in customs if o.get("tag") == tag or o.get("node_id") == node.get("id")), None)
    if not node.get("enabled", True):
        if existing:
            customs.remove(existing)
        return

    kind = classify_node_egress(node)
    if not kind:
        return

    # Live reverse/tunnel/bridge setup only when node is marked as outbound or already enabled
    plumbing = bool(node.get("as_outbound")) or bool(existing and existing.get("enabled"))
    title = node_user_title(node)
    if force_enabled is not None:
        prev_enabled = bool(force_enabled)
    else:
        prev_enabled = bool(existing.get("enabled")) if existing else False
    prev_in_sub = bool(existing.get("in_sub")) if existing else False
    keep_test = existing.get("last_test") if existing else None

    if kind == "l2x_udp":
        entry = {
            "tag": tag,
            "remark": title,
            "kind": "node",
            "reverse": False,
            "tunnel": True,
            "node_id": node.get("id"),
            "enabled": prev_enabled,
            "in_sub": prev_in_sub,
            "info": "L2X tunnel",
            "country": (node.get("country") or "")[:2].upper(),
            "config": tunnel_node_outbound_config(store, node),
        }
    elif kind == "reverse":
        if plumbing:
            ensure_reverse_master(store)
            ensure_reverse(node)
        entry = {
            "tag": tag,
            "remark": title,
            "kind": "node",
            "reverse": True,
            "tunnel": False,
            "node_id": node.get("id"),
            "enabled": prev_enabled,
            "in_sub": prev_in_sub,
            "info": "NAT" if node.get("nat") else "reverse",
            "country": (node.get("country") or "")[:2].upper(),
            "config": {},
        }
    else:
        # bridge or direct — always ensure bridge UUID/path so mesh peers can dial
        ensure_bridge(node)
        domain = (node.get("domain") or "").strip()
        if not domain:
            from urllib.parse import urlparse
            domain = urlparse(node.get("url") or "").hostname or ""
        if not domain and not existing:
            # Cannot build dial config yet — keep a stub so the node still appears
            entry = {
                "tag": tag,
                "remark": title,
                "kind": "node",
                "node_id": node.get("id"),
                "direct_connect": kind == "direct",
                "enabled": prev_enabled,
                "in_sub": prev_in_sub,
                "info": "direct" if kind == "direct" else "bridge",
                "country": (node.get("country") or "")[:2].upper(),
                "config": existing.get("config") if existing else {},
            }
        else:
            cfg = {}
            if domain:
                cfg = node_outbound_config(node)
            elif existing:
                cfg = dict(existing.get("config") or {})
            entry = {
                "tag": tag,
                "remark": title,
                "kind": "node",
                "node_id": node.get("id"),
                "direct_connect": kind == "direct",
                "enabled": prev_enabled,
                "in_sub": prev_in_sub,
                "info": "direct" if kind == "direct" else "bridge",
                "country": (node.get("country") or "")[:2].upper(),
                "config": cfg,
            }

    if existing:
        existing.clear()
        existing.update(entry)
        # New sync never forces enable — keep prior flags (already in entry)
        if isinstance(keep_test, dict) and keep_test.get("ok") is True:
            existing["last_test"] = keep_test
    else:
        # Auto-added: off until the admin enables on Исходящие.
        # Disabled exits are not in Xray; unmatched routing falls through to ``direct``.
        entry["enabled"] = False
        entry["in_sub"] = False
        customs.append(entry)


def sync_all_node_outbounds(store: dict) -> None:
    # Do NOT call ensure_list() here — it runs ensure_cores → ensure_mesh_peer_outbounds
    # → sync_all_node_outbounds again (infinite recursion + 100% CPU deepcopy).
    for n in (store.get("nodes") or []):
        if isinstance(n, dict):
            upsert_node_outbound(store, n)
    # drop stale node_* outbounds whose node was deleted
    ids = {n.get("id") for n in store.get("nodes") or []}
    keep = [
        o for o in (store.get("outbounds_custom") or [])
        if o.get("kind") != "node" or o.get("node_id") in ids
    ]
    # In-place replace — never rebind store["outbounds_custom"].
    # mutate(edit_core_id=…) aliases this key to the core's list; a rebinding would
    # make toggles write to a detached copy that is discarded on mutate exit.
    customs = store.get("outbounds_custom")
    if isinstance(customs, list):
        customs[:] = keep
    else:
        store["outbounds_custom"] = keep


def outbound_enable_error(o: dict | None) -> str | None:
    """If outbound cannot be turned on, return a short Russian error; else None."""
    if not isinstance(o, dict):
        return "Outbound повреждён"
    tag = str(o.get("tag") or "?").strip() or "?"
    # Reverse portals dial via Xray reverse — empty config is OK
    if o.get("reverse") or o.get("kind") == "reverse":
        return None
    cfg = o.get("config") if isinstance(o.get("config"), dict) else {}
    if not cfg:
        return (
            f"{tag}: нет dial-конфига (нода без domain/bridge или не синхронизирована). "
            "Сначала Sync / проверьте domain ноды."
        )
    proto = str(cfg.get("protocol") or "").strip().lower()
    if not proto:
        return f"{tag}: в конфиге нет protocol"
    settings = cfg.get("settings") if isinstance(cfg.get("settings"), dict) else {}
    if proto in ("vless", "vmess"):
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext:
            return f"{tag}: {proto} — пустой vnext (нет адреса сервера)"
        first = vnext[0] if isinstance(vnext[0], dict) else {}
        if not str(first.get("address") or "").strip():
            return f"{tag}: {proto} — пустой address в vnext"
    elif proto in ("trojan", "shadowsocks", "socks", "http"):
        servers = settings.get("servers")
        if not isinstance(servers, list) or not servers:
            return f"{tag}: {proto} — пустой servers"
        first = servers[0] if isinstance(servers[0], dict) else {}
        if not str(first.get("address") or first.get("addr") or "").strip():
            return f"{tag}: {proto} — пустой address в servers"
    elif proto == "wireguard":
        peers = settings.get("peers")
        if not isinstance(peers, list) or not peers:
            return f"{tag}: wireguard — нет peers"
    stream = cfg.get("streamSettings") if isinstance(cfg.get("streamSettings"), dict) else {}
    security = str(stream.get("security") or "").lower()
    if security == "reality":
        rs = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
        if not str(rs.get("publicKey") or rs.get("password") or "").strip():
            return f"{tag}: Reality — нет publicKey"
    return None


def node_inbound_inventory(store: dict, *, core_id: str | None = None) -> list[dict]:
    """Inbounds actually shipped to nodes (per assigned core) + matching node outbound.

    One row per node inbound so the core Outbounds tab shows which config is
    written on which node — not a synthetic ``node_*`` stub mixed with customs.
    """
    try:
        import cores as cores_mod
    except Exception:
        cores_mod = None  # type: ignore
    sys_tags = set(_SYSTEM_INBOUND_TAGS) | {"api"}
    rows: list[dict] = []
    core_names = {}
    if cores_mod:
        try:
            cores_mod.ensure_cores(store)
            core_names = {
                str(c.get("id") or ""): str(c.get("name") or "")
                for c in (store.get("cores") or [])
                if isinstance(c, dict)
            }
        except Exception:
            core_names = {}
    want = str(core_id or "").strip()
    for n in ensure_list(store):
        if not n.get("id"):
            continue
        nid = str(n.get("id"))
        n_core = str(n.get("core_id") or "")
        if want and n_core and n_core != want:
            # Still list nodes of other cores — their inbounds are what is written there.
            pass
        ibs: list[dict] = []
        if cores_mod:
            try:
                view = cores_mod.store_view_for_node(store, n)
                ibs = [
                    i for i in (view.get("inbounds") or [])
                    if isinstance(i, dict)
                    and not i.get("_system")
                    and str(i.get("tag") or "") not in sys_tags
                ]
            except Exception:
                ibs = []
        ob_tag = node_outbound_tag(n)
        # Prefer outbounds embedded in the requested core (independent profiles)
        ob_src = store.get("outbounds_custom") or []
        if want and cores_mod:
            try:
                c_req = cores_mod.core_by_id(store, want)
                if c_req and not c_req.get("inherit_master"):
                    ob_src = c_req.get("outbounds_custom") or []
            except Exception:
                pass
        ob = next(
            (
                o for o in ob_src
                if isinstance(o, dict)
                and (o.get("node_id") == n.get("id") or str(o.get("tag") or "") == ob_tag)
            ),
            None,
        )
        host = node_public_domain(n) or str(n.get("domain") or "")
        base = {
            "node_id": nid,
            "node_name": str(n.get("name") or ""),
            "node_title": node_user_title(n),
            "domain": host,
            "online": n.get("online"),
            "enabled": n.get("enabled", True),
            "last_sync": n.get("last_sync") or "",
            "last_ok": bool(n.get("last_ok")),
            "last_error": str(n.get("last_error") or ""),
            "core_id": n_core,
            "core_name": core_names.get(n_core) or "",
            "this_core": bool(want) and n_core == want,
            "ob_tag": ob_tag,
            "ob_enabled": bool(ob and ob.get("enabled")),
            "ob_in_sub": bool(ob and ob.get("in_sub", True)),
            "direct": bool(n.get("direct_connect")),
            "as_outbound": bool(n.get("as_outbound")),
        }
        if not ibs:
            rows.append({
                **base,
                "ib_tag": "",
                "ib_id": "",
                "protocol": "",
                "port": "",
                "network": "",
                "security": "",
                "ib_enabled": False,
                "empty": True,
            })
            continue
        for ib in ibs:
            stream = ib.get("stream") if isinstance(ib.get("stream"), dict) else {}
            rows.append({
                **base,
                "ib_tag": str(ib.get("tag") or ""),
                "ib_id": ib.get("id") or "",
                "protocol": str(ib.get("protocol") or ""),
                "port": ib.get("port") or "",
                "network": str(stream.get("network") or "raw"),
                "security": str(stream.get("security") or "none"),
                "ib_enabled": ib.get("enabled", True) is not False,
                "empty": False,
            })
    counts: dict[str, int] = {}
    for r in rows:
        t = str(r.get("ib_tag") or "")
        if t:
            counts[t] = counts.get(t, 0) + 1
    for r in rows:
        ib = str(r.get("ib_tag") or "")
        if not ib:
            r["proxy_tag"] = ""
            continue
        if counts.get(ib, 0) > 1:
            slug = re.sub(r"[^A-Za-z0-9]+", "", r.get("node_title") or r.get("node_name") or "")[:16] or "node"
            r["proxy_tag"] = f"{ib}-{slug}"
        else:
            r["proxy_tag"] = ib
    return rows


def balancer_member_choices(store: dict, *, core_id: str | None = None) -> list[dict]:
    """Tags selectable as balancer members / route outbounds.

    Inbound-on-node proxy tags (Happ JSON) plus custom and ``node_*`` exits.
    New inbound tags appear automatically; the UI leaves them unchecked.
    """
    out: list[dict] = []
    seen: set[str] = set()
    for r in node_inbound_inventory(store, core_id=core_id):
        tag = str(r.get("proxy_tag") or r.get("ib_tag") or "").strip()
        if not tag or r.get("empty") or tag in seen:
            continue
        seen.add(tag)
        node = r.get("node_title") or r.get("node_name") or ""
        out.append({
            "tag": tag,
            "label": f"{node} · {r.get('ib_tag')}" if node else tag,
            "kind": "inbound",
            "enabled": False,
        })
    for o in store.get("outbounds_custom") or []:
        if not isinstance(o, dict):
            continue
        tag = str(o.get("tag") or "").strip()
        if not tag or tag in seen:
            continue
        seen.add(tag)
        kind = "node" if o.get("kind") == "node" else "custom"
        out.append({
            "tag": tag,
            "label": str(o.get("remark") or tag),
            "kind": kind,
            "enabled": bool(o.get("enabled", True)),
        })
    return out


def remove_node_from_store(store: dict, node_id: str) -> dict | None:
    """Remove a node locally — no SSH / HTTP to the agent (safe when unreachable).

    Cleans ``outbounds_custom``, balancer members, and remaps dangling route /
    client outbound tags that pointed at this node's exit.
    Returns the removed node dict (or None).
    """
    nodes = ensure_list(store)
    node = next((n for n in nodes if n.get("id") == node_id), None)
    if not node:
        return None
    tag = node_outbound_tag(node)
    nodes[:] = [n for n in nodes if n.get("id") != node_id]

    # Drop this node's outbound stub(s) — in-place (core-slice alias safe)
    customs = store.get("outbounds_custom")
    keep = [
        o for o in (customs or [])
        if not (
            (o.get("kind") == "node" and o.get("node_id") == node_id)
            or str(o.get("tag") or "") == tag
        )
    ]
    if isinstance(customs, list):
        customs[:] = keep
    else:
        store["outbounds_custom"] = keep
    sync_all_node_outbounds(store)

    # Balancer members
    bals = store.get("balancers") or {}
    if isinstance(bals, dict):
        for b in bals.values():
            if not isinstance(b, dict):
                continue
            mem = b.get("members")
            if isinstance(mem, list) and tag in mem:
                b["members"] = [m for m in mem if m != tag]
            fb = str(b.get("fallback") or "").strip()
            if fb == tag:
                b["fallback"] = "direct"

    # Routes / clients that targeted this node → direct (avoid dangling tags)
    for r in store.get("routes") or []:
        if not isinstance(r, dict):
            continue
        if str(r.get("outbound") or r.get("outbound_tag") or "") == tag:
            r["outbound"] = "direct"
            r.pop("outbound_tag", None)
    for c in store.get("clients") or []:
        if not isinstance(c, dict):
            continue
        if str(c.get("outbound") or "") == tag:
            c["outbound"] = "direct"
        ats = c.get("allowed_tags")
        if isinstance(ats, list) and tag in ats:
            c["allowed_tags"] = [t for t in ats if t != tag]

    # Core snapshots may also list the outbound — scrub members only (light touch)
    for core in store.get("cores") or []:
        if not isinstance(core, dict) or core.get("inherit_master"):
            continue
        outs = core.get("outbounds_custom")
        if isinstance(outs, list):
            core["outbounds_custom"] = [
                o for o in outs
                if not (
                    (isinstance(o, dict) and o.get("kind") == "node" and o.get("node_id") == node_id)
                    or (isinstance(o, dict) and str(o.get("tag") or "") == tag)
                )
            ]
        bals_c = core.get("balancers")
        if isinstance(bals_c, dict):
            for b in bals_c.values():
                if not isinstance(b, dict):
                    continue
                mem = b.get("members")
                if isinstance(mem, list) and tag in mem:
                    b["members"] = [m for m in mem if m != tag]
        for r in core.get("routes") or []:
            if isinstance(r, dict) and str(r.get("outbound") or r.get("outbound_tag") or "") == tag:
                r["outbound"] = "direct"
                r.pop("outbound_tag", None)

    return node


def _agent_safe_clients(
    clients: list[dict],
    *,
    keep_node: bool = False,
    keep_tags: set[str] | None = None,
    direct_self_tag: str = "",
) -> list[dict]:
    """Remap dangling legacy/foreign outbound tags on an agent.

    On a Direct-connect agent, balancers / other ``node_*`` tags would steal the
    main identity away from ``local_direct`` — remap them to ``direct_self_tag``.
    """
    keep = {t for t in (keep_tags or set()) if t}
    self_tag = str(direct_self_tag or "").strip()
    if self_tag:
        keep.add(self_tag)
    out = []
    for c in clients or []:
        c = dict(c)
        ob = (c.get("outbound") or "direct").strip()
        if ob.startswith("l2tp_"):
            c["outbound"] = "direct"
        elif self_tag and (ob.startswith("lb_") or (ob.startswith("node_") and ob != self_tag)):
            # Direct agent: main UUID must exit locally (or via master backhaul), not a balancer
            c["outbound"] = self_tag
        elif ob.startswith("node_") and not keep_node and ob not in keep:
            c["outbound"] = "direct"
        # Keep allowed_tags that still resolve; drop foreign node_* not in keep.
        # Do NOT auto-append self_tag — client_identities already registers
        # email~node_* via settings.nodes.direct_connect_tag; appending here
        # duplicated that identity through subscription_entries.
        if self_tag or keep:
            allowed = []
            for t in c.get("allowed_tags") or []:
                ts = str(t or "").strip()
                if not ts:
                    continue
                if ts.startswith("node_") and not keep_node and ts not in keep:
                    continue
                allowed.append(ts)
            c["allowed_tags"] = allowed
        out.append(c)
    return out


def _email_tag_suffix(tag: str, *, index: int = 0) -> str:
    """Safe email suffix from an inbound tag (Xray email charset)."""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", str(tag or "").strip()).strip("-._")
    if not safe:
        safe = f"ib{index or 1}"
    return safe[:48]


def _dc_split_base_email(email: str) -> str:
    """Strip prior split/uniquify suffixes so re-split never nests ``~preset-~preset-``.

    Master ``build_clients_sync_payload`` already splits; agents that apply that
    payload and rebuild must start from the real client email, not
    ``user~preset-xhttp``.
    """
    em = str(email or "").strip() or "user"
    # Walk off known synthetic tails: ~node_*, ~preset-*, ~dup, ~ibN, ~inbound-tag
    while True:
        if "~" not in em:
            return em or "user"
        base, _, rest = em.partition("~")
        if not base:
            return em
        rl = rest.lower()
        if (
            rl.startswith("node_")
            or rl.startswith("preset-")
            or rl.startswith("ib")
            or rl in ("dup", "copy")
            or rl.startswith("dup")
        ):
            em = base
            continue
        # Unknown suffix — keep as-is (could be a real email local-part convention)
        return em


def split_dc_clients_per_inbound(
    store: dict,
    clients: list[dict],
    inbound_tags: list[str],
) -> list[dict]:
    """One client row per inbound on multi-inbound Direct cores.

    Xray requires globally unique emails. ``client_identities`` emits the same
    ``email~node_*`` for every inbound the client can access, so old agents
    (without ``build_config`` uniquify) fail with
    ``User email~node_* already exists``.

    Master-side fix that works without updating agents: pin each copy to a
    single inbound, clear ``group_id`` (groups would re-expand to all core
    inbounds), and suffix emails for 2nd+ inbounds. Same UUID on every copy so
    subscription auth still works on all inbounds.
    """
    tags = [str(t or "").strip() for t in (inbound_tags or []) if str(t or "").strip()]
    # Preserve order, drop dups
    seen: set[str] = set()
    ordered: list[str] = []
    for t in tags:
        tl = t.lower()
        if tl in seen:
            continue
        seen.add(tl)
        ordered.append(t)
    if not ordered:
        return list(clients or [])

    tag_by_l = {t.lower(): t for t in ordered}
    out: list[dict] = []
    # Collapse already-split rows (email / email~preset-*) back to one seed per uuid/email
    seeds: list[dict] = []
    seed_keys: set[str] = set()
    try:
        import xray_runtime as xr
    except Exception:
        xr = None  # type: ignore

    for c in clients or []:
        if not isinstance(c, dict):
            continue
        base_email = _dc_split_base_email(str(c.get("email") or ""))
        key = str(c.get("uuid") or "") + "\0" + base_email.lower()
        if key in seed_keys:
            continue
        seed_keys.add(key)
        seed = dict(c)
        seed["email"] = base_email
        seeds.append(seed)

    for c in seeds:
        c_tags: list[str]
        if xr is not None:
            try:
                wanted = xr.client_effective_inbounds(store, c)
            except Exception:
                wanted = list(c.get("inbounds") or [])
            if not wanted:
                # empty = all capable — on this node that means all shipped tags
                c_tags = list(ordered)
            else:
                want_l = {str(t).strip().lower() for t in wanted if str(t).strip()}
                c_tags = [tag_by_l[tl] for tl in tag_by_l if tl in want_l]
        else:
            personal = [str(t).strip() for t in (c.get("inbounds") or []) if str(t).strip()]
            if not personal:
                c_tags = list(ordered)
            else:
                want_l = {t.lower() for t in personal}
                c_tags = [tag_by_l[tl] for tl in tag_by_l if tl in want_l]
        if not c_tags:
            continue
        base_email = str(c.get("email") or "").strip() or "user"
        for i, tag in enumerate(c_tags):
            cc = dict(c)
            if i == 0:
                cc["email"] = base_email
            else:
                cc["email"] = f"{base_email}~{_email_tag_suffix(tag, index=i)}"
            cc["inbounds"] = [tag]
            cc["ib_mode"] = "select"
            # Groups grant whole cores → all inbounds; clear so personal list sticks.
            cc["group_id"] = ""
            out.append(cc)
    return out


def _agent_safe_routes(
    routes: list[dict], *, keep_node: bool = False, keep_tags: set[str] | None = None,
) -> list[dict]:
    keep = {t for t in (keep_tags or set()) if t}
    keep.add(MASTER_EGRESS_TAG)
    out = []
    for r in routes or []:
        r = dict(r)
        ob = (r.get("outbound") or r.get("outbound_tag") or "direct").strip()
        if ob.startswith("l2tp_"):
            r["outbound"] = "direct"
            r.pop("outbound_tag", None)
        elif ob.startswith("node_") and not keep_node and ob not in keep:
            r["outbound"] = "direct"
            r.pop("outbound_tag", None)
        out.append(r)
    return out


_SYSTEM_INBOUND_TAGS = frozenset({MASTER_BACKHAUL_TAG, "rv-in", "api", "node-bridge"})


def _route_has_selector(r: dict) -> bool:
    """True if the route matches on domain/ip/user/source/protocol (not inbound-only)."""
    for key in ("domain", "ip", "user", "source", "protocol"):
        val = r.get(key)
        if isinstance(val, list) and any(str(x).strip() for x in val):
            return True
        if isinstance(val, str) and val.strip():
            return True
    return False


def sanitize_direct_agent_routes(
    routes: list[dict],
    *,
    self_tag: str,
    balancer_tags: set[str] | list[str] | None = None,
) -> list[dict]:
    """Direct agents: keep master/block/direct/self; never let balancers/other nodes steal traffic.

    Master catch-alls like ``inboundTag → lb_*`` sit in ``routes`` *before*
    ``email~node_* → local_direct``. On a Direct agent they would send clients through
    foreign outbounds (or a balancer) instead of the node IP / master backhaul.
    Inbound-only rules are dropped here; domain/ip/user rules stay (with safe remaps).
    """
    bals = {str(t) for t in (balancer_tags or []) if t}
    self_tag = str(self_tag or "").strip()
    out: list[dict] = []
    for r in routes or []:
        r = dict(r)
        ob = (r.get("outbound") or r.get("outbound_tag") or "direct").strip()
        if ob.startswith("lb_") or ob in bals:
            r["outbound"] = "direct"
            r.pop("outbound_tag", None)
            ob = "direct"
        elif ob.startswith("l2tp_"):
            r["outbound"] = "direct"
            r.pop("outbound_tag", None)
            ob = "direct"
        elif ob.startswith("node_") and ob != self_tag:
            r["outbound"] = "direct"
            r.pop("outbound_tag", None)
            ob = "direct"
        tags = r.get("inbound_tags")
        if isinstance(tags, list) and tags:
            cleaned = [t for t in tags if t and str(t) not in _SYSTEM_INBOUND_TAGS]
            r["inbound_tags"] = cleaned
        # Drop inbound-only catch-alls (and empty shells) — identity + final rules cover default
        if not _route_has_selector(r):
            continue
        out.append(r)
    return out


def _agent_safe_balancers(
    balancers: dict, *, keep_node: bool = False, keep_tags: set[str] | None = None,
) -> dict:
    """Drop legacy l2tp_* and non-mirrored node_* members from balancer pools."""
    keep = {t for t in (keep_tags or set()) if t}
    bals = json.loads(json.dumps(balancers or {}))  # deep copy
    for b in bals.values():
        if not isinstance(b, dict):
            continue
        members = b.get("members") or []
        cleaned = []
        for m in members:
            s = str(m)
            if s.startswith("l2tp_"):
                continue
            if s.startswith("node_") and not keep_node and s not in keep:
                continue
            cleaned.append(m)
        b["members"] = cleaned
    return bals


def _peer_node_export(n: dict) -> dict:
    """Registry fields safe to push to a mirror (no secrets beyond agent token)."""
    keys = (
        "id", "name", "user_title", "url", "token", "enabled", "sync_clients", "sync_inbounds",
        "as_outbound", "direct_connect", "mirror", "domain", "base_path", "ssh_user", "ssh_port",
        "ssh_hostkey_fp", "bridge_uuid", "bridge_path", "role", "panel_version", "nat", "rv_mode",
        "rv_uuid", "rv_domain", "rv_tag", "country", "tunnel_mode", "tunnel_profile", "tunnel_node_id",
    )
    return {k: n.get(k) for k in keys if k in n or n.get(k) is not None}


def agent_runtime_store(store: dict) -> dict:
    """Deep copy for live Xray on an agent.

    - runtime_preserve: keep full config (former master just demoted)
    - mirror: keep peer node_* outbounds
    - direct_connect: keep local_direct stub for this node's tag
    - always drop legacy l2tp_* tags/members (feature removed)
    """
    s = json.loads(json.dumps(store))
    ns = (s.get("settings") or {}).get("nodes") or {}
    if ns.get("runtime_preserve"):
        return s
    keep_node = bool(ns.get("mirror"))
    keep_tags: set[str] = set()
    dc_tag = str(ns.get("direct_connect_tag") or "").strip()
    if ns.get("direct_connect") and dc_tag:
        keep_tags.add(dc_tag)
    if ns.get("direct_connect"):
        keep_tags.add(MASTER_EGRESS_TAG)
    s.pop("l2tp", None)
    s["clients"] = _agent_safe_clients(
        s.get("clients") or [],
        keep_node=keep_node,
        keep_tags=keep_tags,
        direct_self_tag=dc_tag if ns.get("direct_connect") else "",
    )
    routes = _agent_safe_routes(
        s.get("routes") or [], keep_node=keep_node, keep_tags=keep_tags,
    )
    if ns.get("direct_connect"):
        try:
            import xray_runtime as _xray
            bals = set(_xray.balancer_tags(s))
        except Exception:
            bals = {
                str((b or {}).get("tag") or "")
                for b in (s.get("balancers") or {}).values()
                if isinstance(b, dict)
            }
            bals.discard("")
        routes = sanitize_direct_agent_routes(
            routes, self_tag=dc_tag, balancer_tags=bals,
        )
    s["routes"] = routes
    s["balancers"] = _agent_safe_balancers(
        s.get("balancers") or {}, keep_node=keep_node, keep_tags=keep_tags,
    )
    customs = []
    for o in s.get("outbounds_custom") or []:
        tag = str(o.get("tag") or "")
        if tag.startswith("l2tp_") or o.get("kind") == "l2tp":
            continue
        if o.get("kind") in ("local_direct", "master_egress") or tag == MASTER_EGRESS_TAG:
            customs.append(o)
            continue
        if not keep_node and (o.get("kind") == "node" or tag.startswith("node_")):
            if tag in keep_tags:
                customs.append(o)
            continue
        customs.append(o)
    s["outbounds_custom"] = customs
    return s


def probe_role(node: dict, timeout: int = 10) -> dict:
    """Read /health from a node; expects role/master fields when panel ≥1.6.2."""
    h = probe_health(node, timeout=timeout)
    if not h.get("ok"):
        return h
    raw = h.get("raw") or {}
    role = str(raw.get("role") or "").strip().lower()
    agent = raw.get("agent")
    return {
        "ok": True,
        "version": h.get("version") or "",
        "role": role,
        "agent": agent,
        "is_master": role == "master" or (role == "" and agent is False),
        "raw": raw,
    }


def _local_direct_outbound(node: dict) -> dict:
    """Freedom stub on the agent so email~node_tag identities egress locally.

    ``in_sub`` must stay False: on agents ≤2.2.8, ``_agent_safe_clients`` appends
    ``self_tag`` to ``allowed_tags``, and ``client_identities`` already registers
    ``email~node_*`` as the Direct primary. With ``in_sub=True``,
    ``subscription_entries`` would emit the same email again → Xray
    ``User … already exists`` (even on a single-inbound core).
    """
    tag = node_outbound_tag(node)
    return {
        "tag": tag,
        "remark": node_user_title(node),
        "kind": "local_direct",
        "enabled": True,
        "in_sub": False,
        "info": "direct connect",
        "country": (node.get("country") or "")[:2].upper(),
        "config": {
            "protocol": "freedom",
            "tag": tag,
            "settings": {"domainStrategy": "AsIs"},
        },
        "stream": {},
    }


def build_payload(store: dict, node: dict, build_config) -> dict:
    """Config push for a remote agent. mirror=True → full master copy for fast failover.

    Non-mirror agents receive slices from the node's assigned **core** profile
    (Pasarguard-style «Ядро»), while clients still come from the master.
    """
    mirror = bool(node.get("mirror"))
    nat = bool(node.get("nat"))
    rv_on = uses_reverse(node)
    tunnel_on = uses_l2x_tunnel(node)
    dc = uses_direct_connect(node)
    if mirror or dc:
        node["sync_clients"] = True
        node["sync_inbounds"] = True
    # Resolve core view (inbounds/outbounds/routes/…) — master clients stay global.
    # Mirror used to force cfg_store=store and core=None, so a mirror+direct node
    # (node.example.com) never received its assigned core presets — only leftover
    # master/legacy inbounds → Direct :8444 Connection refused while UI looked synced.
    # fi.example.com works because mirror=False. Fix: when the node has a snapshot core,
    # always ship that core's slices even if mirror=True (mirror still copies clients/peers).
    core = None
    use_core_slices = False
    try:
        import cores as cores_mod
        cores_mod.ensure_cores(store)
        core = cores_mod.core_for_node(store, node)
        use_core_slices = bool(
            core
            and not core.get("inherit_master")
            and str(node.get("core_id") or "").strip()
        )
        if mirror and not use_core_slices:
            cfg_store = store
        else:
            cfg_store = cores_mod.store_view_for_node(store, node)
        # Guard: materialize protocol_presets → inbounds before shipping to agent
        if use_core_slices:
            try:
                import core_presets as _cp
                if _cp.ensure_core_inbounds_synced(core):
                    cfg_store = cores_mod.store_view_for_node(store, node)
            except Exception:
                pass
    except Exception:
        cfg_store = store
        core = None
        use_core_slices = False
    # NAT/reverse/l2x tunnel: no bridge inbound — egress is reverse portal or SOCKS tunnel.
    # Public Direct/bridge nodes always get a bridge listener so peer mesh outbounds
    # (node_* on neighboring cores) can dial even while those outbounds stay disabled.
    egress_kind = classify_node_egress(node) if not nat else ""
    bridge_on = (
        not nat and not rv_on and not tunnel_on
        and (bool(node.get("as_outbound")) or egress_kind in ("bridge", "direct"))
    )
    inbounds = list(cfg_store.get("inbounds") or []) if not nat else []
    # Never ship master-only system inbounds (reverse / master-backhaul) to agents
    inbounds = [
        i for i in inbounds
        if isinstance(i, dict)
        and not i.get("_system")
        and i.get("tag") not in (MASTER_BACKHAUL_TAG, "rv-in", "node-bridge")
    ]
    # PasarGuard exclude_inbound_tags (also applied in store_view; re-apply for safety)
    if core and use_core_slices:
        try:
            import cores as _cores
            inbounds = _cores.apply_exclude_inbounds(inbounds, core)
            inbounds = _cores.mark_fallback_inbounds(inbounds, core)
        except Exception:
            pass
    # Path/TLS share domains must be the node hostname, not the master
    node_dom = node_public_domain(node)
    if inbounds and node_dom and (node.get("sync_inbounds", True) or mirror or bridge_on or dc):
        inbounds = remap_inbounds_for_host(
            inbounds,
            new_host=node_dom,
            old_hosts=fleet_public_domains(store),
        )
    # Ensure bridge inbound exists on agent when used as outbound
    if bridge_on:
        ensure_bridge(node)
        inbounds = [i for i in inbounds if i.get("tag") != "node-bridge"]
        inbounds.append(bridge_inbound(node))
    self_tag = node_outbound_tag(node)
    bridge_clients = []
    if bridge_on:
        bridge_clients = [{
            "email": f"bridge@{slugify(node.get('name') or 'node')}",
            "uuid": node["bridge_uuid"], "enabled": True, "inbounds": ["node-bridge"],
            "outbound": "direct", "limit_gb": 0, "limit_ip": 0, "limit_hwid": 0,
            "sub_enabled": False, "comment": "node bridge (auto)",
        }]

    keep_tags = {self_tag, MASTER_EGRESS_TAG} if dc else {MASTER_EGRESS_TAG}
    if mirror:
        # Full copy: keep outbound tags and all custom/node outbounds (except this node itself)
        clients = list(store.get("clients") or [])
        customs = [
            o for o in (cfg_store.get("outbounds_custom") or [])
            if o.get("tag") != self_tag and o.get("kind") != "master_egress" and o.get("tag") != MASTER_EGRESS_TAG
        ]
        routes = list(cfg_store.get("routes") or [])
        balancers = json.loads(json.dumps(cfg_store.get("balancers") or {}))
        peers = [_peer_node_export(n) for n in ensure_list(store) if n.get("id") != node.get("id")]
    else:
        clients = _agent_safe_clients(
            store.get("clients") or [],
            keep_tags=keep_tags,
            direct_self_tag=self_tag if dc else "",
        )
        customs = []
        for o in cfg_store.get("outbounds_custom") or []:
            if not isinstance(o, dict):
                continue
            tag = str(o.get("tag") or "")
            kind = str(o.get("kind") or "")
            # Never ship self / system stubs; DO ship peer kind=node (mesh neighbors)
            if tag in (self_tag, MASTER_EGRESS_TAG) or kind in ("master_egress", "local_direct"):
                continue
            if kind == "node" and str(o.get("node_id") or "") == str(node.get("id") or ""):
                continue
            customs.append(json.loads(json.dumps(o)))
        routes = _agent_safe_routes(cfg_store.get("routes") or [], keep_tags=keep_tags)
        balancers = _agent_safe_balancers(cfg_store.get("balancers") or {}, keep_tags=keep_tags)
        peers = None
    # Strip excluded inbound tags from client assignments (PasarGuard exclude_inbound_tags)
    if core and not mirror:
        excl = set(str(t) for t in (core.get("exclude_inbound_tags") or []) if t)
        if excl:
            cleaned = []
            for c in clients:
                if not isinstance(c, dict):
                    continue
                cc = dict(c)
                ibs = cc.get("inbounds")
                if isinstance(ibs, list):
                    cc["inbounds"] = [t for t in ibs if str(t) not in excl]
                cleaned.append(cc)
            clients = cleaned
    # Direct multi-inbound: split clients so old agents don't emit duplicate emails
    if dc and not mirror and not nat:
        ship_tags = [
            str(i.get("tag") or "").strip()
            for i in inbounds
            if isinstance(i, dict) and str(i.get("tag") or "").strip()
            and str(i.get("tag") or "") not in _SYSTEM_INBOUND_TAGS
        ]
        if len(ship_tags) > 1:
            clients = split_dc_clients_per_inbound(store, clients, ship_tags)
    if dc:
        customs = [o for o in customs if o.get("tag") not in (self_tag, MASTER_EGRESS_TAG)]
        customs.append(_local_direct_outbound(node))
        me = master_egress_outbound(store, node)
        if me:
            customs.append(me)
        # Live Direct traffic: balancers/other nodes must not preempt local_direct / master
        try:
            import xray_runtime as _xray
            bals = set(_xray.balancer_tags(cfg_store))
        except Exception:
            bals = {
                str((b or {}).get("tag") or "")
                for b in (cfg_store.get("balancers") or {}).values()
                if isinstance(b, dict)
            }
            bals.discard("")
        routes = sanitize_direct_agent_routes(
            routes, self_tag=self_tag, balancer_tags=bals,
        )

    settings_out = None
    if mirror:
        # Mirror keeps a copy of master settings (DoH/Pi-hole, TG, sub, …) for fast promote
        settings_out = json.loads(json.dumps(store.get("settings") or {}))
        settings_out.pop("nodes", None)
        # Never ship master public_host/base_path — agent nginx SNI breaks if overwritten
        if isinstance(settings_out.get("panel"), dict):
            settings_out["panel"].pop("public_host", None)
            settings_out["panel"].pop("extra_hosts", None)
            settings_out["panel"].pop("base_path", None)

    # Ship DoH/Pi-hole settings + slim backup (lists/config, not gravity.db)
    # so agents get master Pi-hole policy on Sync — not only mirror nodes.
    # Never push enabled=False: master boot used to auto-disable DoH for /sub
    # perf, and Sync then turned DoH off on every node. Agents keep their own
    # enabled bit unless master explicitly enables (True).
    doh_settings_out = None
    doh_bundle_out: list = []
    doh_gravity_policy_out = None
    try:
        import ops as ops_mod
        doh_src = ((store.get("settings") or {}).get("doh") or {})
        if isinstance(doh_src, dict):
            doh_settings_out = {
                k: doh_src.get(k)
                for k in (
                    "path_prefix", "upstream", "upstream_port",
                    "pihole_web", "pihole_password", "timeout_sec",
                )
            }
            # Only propagate enable, never disable
            if doh_src.get("enabled"):
                doh_settings_out["enabled"] = True
            doh_bundle_out = ops_mod.export_doh_bundle(slim=True)
            doh_gravity_policy_out = ops_mod.export_doh_gravity_policy()
            # Empty / incomplete policy must not DELETE agent adlists
            if isinstance(doh_gravity_policy_out, dict):
                n_ad = len(((doh_gravity_policy_out.get("adlist") or {}).get("rows")) or [])
                if n_ad <= 0:
                    doh_gravity_policy_out = None
    except Exception:
        doh_settings_out = None
        doh_bundle_out = []
        doh_gravity_policy_out = None

    # Hardening + direct-UI flag for this node (master-controlled)
    try:
        h = ((store.get("settings") or {}).get("hardening") or {})
        hardening_out = json.loads(json.dumps(h)) if isinstance(h, dict) else {}
    except Exception:
        hardening_out = {}
    allow_direct_ui = bool(node.get("allow_direct_ui"))

    reverse_bridge = None
    if rv_on and node.get("as_outbound") and node.get("enabled", True):
        rv = ensure_reverse_master(store)
        ensure_reverse(node)
        master_host = ""
        try:
            import front as front_mod
            master_host = _normalize_domain(front_mod.public_domain(store) or "")
        except Exception:
            pass
        if not master_host:
            master_host = next(iter(sorted(master_public_domains(store))), "")
        if master_host:
            reverse_bridge = {
                "master_host": master_host,
                "port": 443,
                "path": rv["path"],
                "uuid": node["rv_uuid"],
                "domain": node["rv_domain"],
                "fingerprint": "chrome",
                "network": rv.get("network") or "xhttp",
                "mode": "stream-up",
                "dials": int(rv.get("dials") or REVERSE_DIALS_DEFAULT),
            }

    master_url = ""
    try:
        import front as front_mod
        pub = _normalize_domain(front_mod.public_domain(store) or "")
        if pub:
            bp = str((((store.get("settings") or {}).get("panel") or {}).get("base_path") or "")).strip().strip("/")
            master_url = f"https://{pub}/{bp}" if bp else f"https://{pub}"
    except Exception:
        pass
    # Groups are required on the agent to resolve client inbound assignments
    # (otherwise personal lists / missing group_id yield empty Xray clients).
    try:
        import xray_runtime as _xray_g
        groups_out = list(_xray_g.ensure_groups(store) or [])
    except Exception:
        groups_out = list(store.get("groups") or [])

    # Ship core profile(s) so agent group.cores resolve and presets stay in sync.
    cores_out: list = []
    try:
        import copy as _copy
        if mirror and not use_core_slices:
            cores_out = _copy.deepcopy([
                c for c in (store.get("cores") or []) if isinstance(c, dict)
            ])
        elif core:
            cores_out = [_copy.deepcopy(core)]
    except Exception:
        cores_out = []

    # Rewrite groups for this node: orphan / other-core refs → this node's core id
    # so clients land on the pushed inbounds (fixes empty Xray clients on agents).
    push_core_id = str((core or {}).get("id") or node.get("core_id") or "").strip()
    if push_core_id and groups_out and use_core_slices:
        fixed_groups = []
        for g in groups_out:
            if not isinstance(g, dict):
                continue
            gg = dict(g)
            gcores = [str(x).strip() for x in (gg.get("cores") or []) if str(x).strip()]
            if gg.get("core_mode") == "select" and gcores:
                # Keep this node's core if listed; otherwise if any core listed, map to push core
                # when this node is the one receiving that group's traffic via its core.
                if push_core_id in gcores:
                    gg["cores"] = [push_core_id]
                else:
                    # Group targets another core — still ship as-is; agent heal remaps unknowns.
                    pass
            fixed_groups.append(gg)
        groups_out = fixed_groups

    out = {
        "mirror": mirror,
        "nat": nat,
        "direct_connect": dc,
        "direct_connect_tag": self_tag if dc else "",
        "master_url": master_url,
        # Former masters accept this push as demotion→agent (no SSH reinstall).
        "demote_to_agent": True,
        "clients": (clients if (node.get("sync_clients", True) or dc) and not nat else []) + bridge_clients,
        "groups": groups_out if (node.get("sync_clients", True) or dc) and not nat else [],
        "inbounds": inbounds if node.get("sync_inbounds", True) or bridge_on or dc else [],
        "cores": cores_out,
        "outbounds_custom": customs,
        "routes": routes,
        "balancers": balancers,
        "dns": cfg_store.get("dns") or {},
        "xray_settings": cfg_store.get("xray_settings") or {},
        "settings": settings_out,
        "doh_settings": doh_settings_out,
        "doh_bundle": doh_bundle_out,
        "doh_gravity_policy": doh_gravity_policy_out,
        "hardening": hardening_out,
        "allow_direct_ui": allow_direct_ui,
        "nodes": peers,
        "pushed_at": now_iso(),
        "node_id": node.get("id"),
        "core_id": (core or {}).get("id") if core else (node.get("core_id") or ""),
        "core_name": (core or {}).get("name") if core else "",
        "core_exclude_inbound_tags": list((core or {}).get("exclude_inbound_tags") or []) if core else [],
        "core_fallbacks_inbound_tags": list((core or {}).get("fallbacks_inbound_tags") or []) if core else [],
        "bridge": {
            "uuid": node.get("bridge_uuid"),
            "path": node.get("bridge_path"),
            "enabled": bool(bridge_on),
        } if bridge_on else None,
    }
    # Include reverse_bridge only when we have a full bridge, or when reverse is off
    # (explicit null clears it). If rv_on but build failed, omit the key so the agent
    # keeps its working reverse_bridge instead of wiping it mid-sync.
    if reverse_bridge:
        out["reverse_bridge"] = reverse_bridge
    elif not rv_on:
        out["reverse_bridge"] = None
    if tunnel_on:
        out["tunnel_mode"] = "l2x_udp"
        tac = build_tunnel_agent_config(store, node)
        if tac:
            out["tunnel_agent"] = tac
    else:
        # Explicit null: agent must stop l2x-tunnel-agent (leave Reverse / leave L2X).
        # Omit key would keep a stale agent dialing forever.
        out["tunnel_mode"] = ""
        out["tunnel_agent"] = None
    return out


def build_clients_sync_payload(store: dict, node: dict, build_config=None) -> dict:
    """Clients+groups only for ``POST /agent/clients`` — no full config sync.

    Does not include inbounds/outbounds/routes/nginx — node hot-applies users only.
    """
    dc = uses_direct_connect(node)
    mirror = bool(node.get("mirror"))
    nat = bool(node.get("nat"))
    self_tag = node_outbound_tag(node)
    keep_tags = {self_tag, MASTER_EGRESS_TAG} if dc else {MASTER_EGRESS_TAG}
    if mirror:
        clients = [dict(c) for c in (store.get("clients") or []) if isinstance(c, dict)]
    else:
        clients = _agent_safe_clients(
            store.get("clients") or [],
            keep_tags=keep_tags,
            direct_self_tag=self_tag if dc else "",
        )
    # Same split as full apply — clients-only must not reintroduce duplicate emails
    if dc and not mirror and not nat:
        ship_tags: list[str] = []
        try:
            import cores as cores_mod
            cores_mod.ensure_cores(store)
            view = cores_mod.store_view_for_node(store, node)
            ship_tags = [
                str(i.get("tag") or "").strip()
                for i in (view.get("inbounds") or [])
                if isinstance(i, dict) and str(i.get("tag") or "").strip()
                and str(i.get("tag") or "") not in _SYSTEM_INBOUND_TAGS
            ]
        except Exception:
            ship_tags = []
        if len(ship_tags) > 1:
            clients = split_dc_clients_per_inbound(store, clients, ship_tags)
    bridge_clients: list[dict] = []
    bridge_on = bool(node.get("as_outbound")) and not uses_reverse(node) and not uses_l2x_tunnel(node) and not nat
    if bridge_on:
        ensure_bridge(node)
        bridge_clients = [{
            "email": f"bridge@{slugify(node.get('name') or 'node')}",
            "uuid": node["bridge_uuid"], "enabled": True, "inbounds": ["node-bridge"],
            "outbound": "direct", "limit_gb": 0, "limit_ip": 0, "limit_hwid": 0,
            "sub_enabled": False, "comment": "node bridge (auto)",
        }]
    try:
        import xray_runtime as _xray_g
        groups_out = list(_xray_g.ensure_groups(store) or [])
    except Exception:
        groups_out = list(store.get("groups") or [])
    master_url = ""
    try:
        import front as front_mod
        pub = _normalize_domain(front_mod.public_domain(store) or "")
        if pub:
            bp = str((((store.get("settings") or {}).get("panel") or {}).get("base_path") or "")).strip().strip("/")
            master_url = f"https://{pub}/{bp}" if bp else f"https://{pub}"
    except Exception:
        pass
    sync_users = (node.get("sync_clients", True) or dc) and not nat
    return {
        "clients": (clients if sync_users else []) + bridge_clients,
        "groups": groups_out if sync_users else [],
        "node_id": node.get("id"),
        "direct_connect": dc,
        "direct_connect_tag": self_tag if dc else "",
        "mirror": mirror,
        "master_url": master_url,
        "pushed_at": now_iso(),
    }


def clients_payload_rev(payload: dict) -> str:
    """Stable hash of a clients-sync payload (clients + groups) for change detection."""
    import hashlib
    try:
        blob = json.dumps(
            {"clients": payload.get("clients") or [], "groups": payload.get("groups") or []},
            sort_keys=True, ensure_ascii=False, default=str,
        ).encode("utf-8")
    except Exception:
        blob = repr(payload).encode("utf-8", "replace")
    return hashlib.sha1(blob).hexdigest()


def agent_endpoint(node: dict, path: str) -> str:
    """Agent API under the node's secret base_path (nginx only proxies that prefix)."""
    base = (node.get("url") or "").rstrip("/")
    bp = (node.get("base_path") or "").strip().strip("/")
    path = (path or "").lstrip("/")
    if bp:
        # url may already include /base_path — do not double it
        if base.endswith("/" + bp) or base.rstrip("/").endswith("/" + bp):
            return f"{base}/{path}"
        return f"{base}/{bp}/{path}"
    return f"{base}/{path}"


def agent_apply_url(node: dict) -> str:
    return agent_endpoint(node, "agent/apply")


def agent_clients_url(node: dict) -> str:
    """Lightweight users API — limits/expiry without full sync."""
    return agent_endpoint(node, "agent/clients")


def agent_update_url(node: dict) -> str:
    return agent_endpoint(node, "agent/update")


def push_clients(node: dict, payload: dict, timeout: int = 8) -> dict:
    """POST /agent/clients — users only, no full /agent/apply sync.

    Falls back to ``/agent/apply`` with ``clients_only_sync`` if the node is on an
    older build that does not yet expose ``/agent/clients`` (HTTP 404).
    """
    token = node.get("token") or ""
    if not token:
        return {"ok": False, "error": "нет token ноды"}
    timeout = max(1, int(timeout or 8))
    data = json.dumps(payload, ensure_ascii=False).encode()

    def _post(url: str) -> dict:
        if not url:
            return {"ok": False, "error": "нет url ноды"}
        req = urllib.request.Request(url, data=data, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "L2XPanel-ClientsSync/1.0",
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
                try:
                    parsed = json.loads(body)
                except json.JSONDecodeError:
                    parsed = {"ok": resp.status < 300, "raw": body[:500]}
                if not isinstance(parsed, dict):
                    parsed = {"ok": False, "error": "bad response"}
                ok = bool(parsed.get("ok", resp.status < 300))
                if not ok and not parsed.get("error"):
                    parsed["error"] = body[:300] or f"HTTP {resp.status}"
                parsed["ok"] = ok
                return parsed
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", "replace")[:500]
            except Exception:
                pass
            try:
                parsed = json.loads(body) if body else {}
            except json.JSONDecodeError:
                parsed = {}
            err = str((parsed or {}).get("error") or body or exc)
            return {"ok": False, "error": err, "status": int(getattr(exc, "code", 0) or 0)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    res = _post(agent_clients_url(node))
    if res.get("ok"):
        return res
    # Older agent / wrong upstream: reuse apply fast-path
    if int(res.get("status") or 0) == 404 or "not found" in str(res.get("error") or "").lower():
        fb = dict(payload)
        fb["clients_only_sync"] = True
        fb["demote_to_agent"] = True
        data = json.dumps(fb, ensure_ascii=False).encode()
        res2 = _post(agent_apply_url(node))
        if res2.get("ok"):
            res2["fallback_apply"] = True
        return res2
    return res


def agent_manage_url(node: dict) -> str:
    return agent_endpoint(node, "agent/manage")


def master_console_ws_url(master_https_base: str, *, session_id: str, base_path: str = "") -> str:
    """Agent dials this WSS URL on the master to attach a remote console PTY."""
    base = (master_https_base or "").rstrip("/")
    bp = (base_path or "").strip().strip("/")
    if bp:
        base = f"{base}/{bp}"
    if base.startswith("https://"):
        ws = "wss://" + base[len("https://"):]
    elif base.startswith("http://"):
        ws = "ws://" + base[len("http://"):]
    elif base.startswith("wss://") or base.startswith("ws://"):
        ws = base
    else:
        ws = "wss://" + base.lstrip("/")
    return f"{ws}/agent/console?session_id={session_id}"


def panel_login_url(node: dict) -> str:
    """Public login URL for a registered node panel."""
    base = (node.get("url") or "").rstrip("/")
    if not base:
        domain = (node.get("domain") or "").strip()
        base = f"https://{domain}" if domain else ""
    if not base:
        return ""
    bp = (node.get("base_path") or "").strip().strip("/")
    return f"{base}/{bp}/login" if bp else f"{base}/login"


def manage_request(node: dict, *, action: str = "", params: dict | None = None, timeout: int = 90) -> dict:
    """Call remote /agent/manage (GET snapshot or POST action). Works on agent and master peers."""
    url = agent_manage_url(node)
    token = node.get("token") or ""
    if not url or not token:
        return {"ok": False, "error": "нет url/token ноды"}
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "L2XPanel-NodeManage/1.0",
        "Accept": "application/json",
    }
    try:
        if action:
            body = json.dumps({"action": action, **(params or {})}, ensure_ascii=False).encode()
            req = urllib.request.Request(url, data=body, method="POST", headers={
                **headers, "Content-Type": "application/json",
            })
        else:
            req = urllib.request.Request(url, method="GET", headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return {"ok": resp.status < 300, "raw": raw[:800]}
            if isinstance(parsed, dict):
                parsed.setdefault("ok", resp.status < 300)
                return parsed
            return {"ok": True, "data": parsed}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:800]
        except Exception:
            pass
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {}
        err = str(parsed.get("error") or body or f"HTTP {exc.code}")
        if exc.code == 404:
            err = "агент без /agent/manage — обновите панель на ноде"
        return {"ok": False, "error": err, "status": exc.code}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def iperf3_pick_port() -> int:
    """Ephemeral high port for a one-shot iperf3 server."""
    import random
    return random.randint(5201, 5299)


def iperf3_bench(
    store: dict,
    node_id: str,
    *,
    master_host: str,
    seconds: int = 8,
    port: int = 0,
    wait_nat_sec: int = 55,
    reload_store=None,
    persist=None,
) -> dict:
    """Measure master↔node throughput with iperf3.

    Master runs the server; the node connects as client (works for NAT via agent pull).
    Reports down_mbps (master→node) and up_mbps (node→master).
    ``reload_store`` — callable → fresh store (NAT wait).
    ``persist`` — callable(fields) to write node fields without a long lock hold.
    """
    import ops

    node = next((n for n in ensure_list(store) if n.get("id") == node_id), None)
    if not node:
        return {"ok": False, "error": "нода не найдена"}
    if is_tunnel_only_node(node):
        return {"ok": False, "error": "tunnel-only нода: нет панели/agent manage для iperf3"}
    host = (master_host or "").strip()
    if not host:
        return {"ok": False, "error": "не задан public_host мастера (Настройки → Панель)"}
    host = host.removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0]
    seconds = max(3, min(20, int(seconds or 8)))
    port = int(port or 0) or iperf3_pick_port()

    ens = ops.ensure_iperf3()
    if not ens.get("ok"):
        return {"ok": False, "error": f"master iperf3: {ens.get('error') or 'install failed'}"}

    nat = bool(node.get("nat"))
    use_manage = not nat

    def _serve(*, one_off: bool) -> dict:
        return ops.iperf3_server_start(port, one_off=one_off)

    def _client_via_manage(*, reverse: bool) -> dict:
        return manage_request(
            node,
            action="iperf3_client",
            params={
                "host": host,
                "port": port,
                "seconds": seconds,
                "reverse": "1" if reverse else "0",
            },
            timeout=seconds + 40,
        )

    def _finish(result: dict) -> dict:
        last = {
            k: result.get(k)
            for k in ("ok", "mode", "up_mbps", "down_mbps", "seconds", "host", "port", "error", "at")
        }
        result["iperf3_last"] = last
        node["iperf3_last"] = last
        return result

    try:
        if use_manage:
            rem = manage_request(node, action="iperf3_ensure", timeout=120)
            if not rem.get("ok"):
                return _finish({
                    "ok": False,
                    "error": f"manage iperf3_ensure: {rem.get('error') or 'fail'} "
                             f"(для NAT-нод замер идёт через agent pull)",
                    "at": now_iso(),
                })

        if use_manage:
            s1 = _serve(one_off=True)
            if not s1.get("ok"):
                return _finish({"ok": False, "error": s1.get("error") or "server start failed", "at": now_iso()})
            up = _client_via_manage(reverse=False)
            s2 = _serve(one_off=True)
            if not s2.get("ok"):
                return _finish({
                    "ok": False, "error": s2.get("error") or "server restart failed",
                    "up": up, "at": now_iso(),
                })
            down = _client_via_manage(reverse=True)
            return _finish({
                "ok": bool(up.get("ok") and down.get("ok")),
                "mode": "manage",
                "host": host,
                "port": port,
                "seconds": seconds,
                "up_mbps": up.get("up_mbps") if up.get("ok") else None,
                "down_mbps": down.get("down_mbps") if down.get("ok") else None,
                "up": up,
                "down": down,
                "error": "" if (up.get("ok") and down.get("ok")) else (
                    ("" if up.get("ok") else f"↑ {up.get('error')}; ")
                    + ("" if down.get("ok") else f"↓ {down.get('error')}")
                ).strip("; "),
                "at": now_iso(),
            })

        # NAT / manage-down: persistent server; agent runs both directions on pull
        s = _serve(one_off=False)
        if not s.get("ok"):
            return _finish({"ok": False, "error": s.get("error") or "server start failed", "at": now_iso()})
        req = {
            "host": host,
            "port": port,
            "seconds": seconds,
            "nonce": secrets.token_hex(8),
            "at": now_iso(),
        }
        if callable(persist):
            persist({"iperf3_requested": req, "iperf3_result": None})
        else:
            node["iperf3_requested"] = req
            node.pop("iperf3_result", None)
        deadline = time.time() + max(25, int(wait_nat_sec or 55))
        got = None
        while time.time() < deadline:
            st = reload_store() if callable(reload_store) else store
            n2 = next((n for n in ensure_list(st) if n.get("id") == node_id), None)
            got = (n2 or {}).get("iperf3_result") if n2 else None
            if isinstance(got, dict) and got.get("nonce") == req["nonce"]:
                break
            time.sleep(1.5)
        return _finish({
            "ok": bool(isinstance(got, dict) and got.get("ok")),
            "mode": "pull",
            "host": host,
            "port": port,
            "seconds": seconds,
            "up_mbps": (got or {}).get("up_mbps"),
            "down_mbps": (got or {}).get("down_mbps"),
            "error": "" if (got or {}).get("ok") else (
                (got or {}).get("error")
                or "NAT: нода не ответила за отведённое время (нужен agent pull ≤20 с)"
            ),
            "at": now_iso(),
            "raw": got,
        })
    finally:
        ops.iperf3_server_stop()
        ops.iperf3_firewall(port, open_=False)


def health_url(node: dict) -> str:
    """Public /health is outside the secret base_path."""
    base = (node.get("url") or "").rstrip("/")
    if base:
        return f"{base}/health"
    domain = (node.get("domain") or "").strip()
    return f"https://{domain}/health" if domain else ""


def probe_health(node: dict, timeout: int = 8) -> dict:
    """Fetch node /health (does not mutate reachability fields — use apply_health_probe).

    Sends Bearer agent token when known so the node returns detail fields
    (version/role/xray). Without a token only ``status=ok`` is public.
    """
    url = health_url(node)
    if not url:
        return {"ok": False, "error": "no url"}
    headers = {"User-Agent": "L2XPanel-NodeProbe/1.0"}
    token = str(node.get("token") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            data = json.loads(body) if body else {}
            ver = str(data.get("version") or "").strip()
            if ver:
                node["panel_version"] = ver
            xv = str(data.get("xray_version") or "").strip()
            if xv:
                node["xray_version"] = xv.lstrip("vV")
            if "xray_active" in data:
                node["xray_active"] = bool(data.get("xray_active"))
            return {"ok": True, "version": ver, "raw": data}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


OFFLINE_FAIL_STREAK = 2  # consecutive probe fails before marking offline


def apply_health_probe(node: dict, probe: dict) -> list[dict]:
    """Update online/last_seen from a probe result.

    Returns Telegram-worthy events:
      {type: online|offline|version, name, ...}
    First successful/failed baseline (online is None) is silent — no spam on master restart.
    """
    events: list[dict] = []
    name = str(node.get("name") or node.get("domain") or node.get("id") or "node")
    ok = bool(probe.get("ok"))
    prev = node.get("online")  # True / False / None
    old_ver = str(node.get("panel_version") or "")
    new_ver = str(probe.get("version") or "").strip()
    node["last_probe"] = now_iso()

    if ok:
        node["fail_streak"] = 0
        node["last_seen"] = node["last_probe"]
        node["last_probe_error"] = ""
        if new_ver:
            if old_ver and new_ver != old_ver and prev is not None:
                events.append({
                    "type": "version", "name": name, "from": old_ver, "to": new_ver,
                    "domain": node.get("domain") or "",
                })
            node["panel_version"] = new_ver
        if prev is False:
            node["online"] = True
            events.append({
                "type": "online", "name": name,
                "version": node.get("panel_version") or "",
                "domain": node.get("domain") or "",
            })
        else:
            node["online"] = True
        return events

    err = str(probe.get("error") or "unreachable")[:300]
    node["fail_streak"] = int(node.get("fail_streak") or 0) + 1
    node["last_probe_error"] = err
    if int(node["fail_streak"]) >= OFFLINE_FAIL_STREAK:
        if prev is True:
            node["online"] = False
            events.append({
                "type": "offline", "name": name, "reason": err,
                "domain": node.get("domain") or "",
            })
        elif prev is None:
            # Baseline: known offline, no notify
            node["online"] = False
        else:
            node["online"] = False
    return events


def probe_all_health(nodes: list[dict], *, timeout: int = 5, store: dict | None = None) -> list[dict]:
    """Probe enabled nodes; mutate each in place; return combined events."""
    from concurrent.futures import ThreadPoolExecutor

    events: list[dict] = []
    http_targets: list[dict] = []
    for n in nodes or []:
        if not n.get("enabled", True):
            continue
        if is_tunnel_only_node(n):
            continue  # health from refresh_tunnel_only_health / tunneld
        if n.get("nat"):
            # Unreachable from master by design — online = recent /agent/pull
            if pull_fresh(n):
                continue  # apply_pull_seen already marked it online
            events.extend(apply_health_probe(n, {
                "ok": False, "error": "нет связи от ноды за NAT (pull не приходит)",
            }))
            continue
        if not (n.get("url") or n.get("domain")):
            continue
        http_targets.append(n)

    def _probe_one(n: dict) -> tuple[dict, dict]:
        try:
            return n, probe_health(n, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            return n, {"ok": False, "error": str(exc)}

    if http_targets:
        workers = max(1, min(8, len(http_targets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for n, probe in pool.map(lambda node: _probe_one(node), http_targets):
                events.extend(apply_health_probe(n, probe))
                raw = probe.get("raw") if isinstance(probe.get("raw"), dict) else {}
                if isinstance(raw.get("rv_conns"), int):
                    n["rv_conns"] = raw["rv_conns"]
                elif not uses_reverse(n):
                    n.pop("rv_conns", None)
                xv = str(raw.get("xray_version") or "").strip()
                if xv:
                    n["xray_version"] = xv.lstrip("vV")
                if "xray_active" in raw:
                    n["xray_active"] = bool(raw.get("xray_active"))
    if store is not None:
        refresh_tunnel_only_health(store, nodes)
    return events


def trigger_update(node: dict, timeout: int = 45) -> dict:
    """Ask the remote agent to run panel self-update (returns after job is queued)."""
    url = agent_update_url(node)
    token = node.get("token") or ""
    data = json.dumps({"confirm": "yes"}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "L2XPanel-NodeUpdate/1.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"ok": resp.status < 300, "raw": body[:500]}
            ok = bool(parsed.get("ok", resp.status < 300))
            if parsed.get("current"):
                node["panel_version"] = str(parsed["current"])
            node["last_update"] = now_iso()
            if not ok:
                node["last_error"] = str(parsed.get("error") or body[:300])
            return parsed if isinstance(parsed, dict) else {"ok": ok}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:500]
        except Exception:
            pass
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {}
        err = str(parsed.get("error") or body or f"HTTP {exc.code}")
        if exc.code == 404:
            err = "агент без /agent/update — укажите SSH-пароль или обновите ноду вручную"
        node["last_error"] = err
        return {"ok": False, "error": err}
    except Exception as exc:  # noqa: BLE001
        node["last_error"] = str(exc)
        return {"ok": False, "error": str(exc)}


def update_via_ssh(node: dict, ssh_password: str, ssh_user: str = "", ssh_port: int = 0) -> dict:
    """Run panel/node update on the node over SSH (works even if agent endpoint is missing)."""
    host = (node.get("domain") or "").strip()
    if not host:
        from urllib.parse import urlparse
        host = urlparse(node.get("url") or "").hostname or ""
    if not host:
        return {"ok": False, "error": "нет domain/url ноды", "log": ""}
    user = (ssh_user or node.get("ssh_user") or "root").strip() or "root"
    port = int(ssh_port or node.get("ssh_port") or 22)
    slim = bool(node.get("slim_node")) or str(node.get("install_kind") or "") == "node"
    log: list[str] = [f"ssh {user}@{host}:{port} update" + (" [slim-node]" if slim else "")]
    client = None
    try:
        client, fp = _ssh_connect(
            host, user, ssh_password, port=port, timeout=45,
            expected_fp=str(node.get("ssh_hostkey_fp") or ""),
        )
        if fp:
            node["ssh_hostkey_fp"] = fp
        if slim:
            # Migrate legacy full-panel agents → slim on first update when flagged,
            # or when l2x-node unit already present.
            cmd = (
                "set -e; "
                "export L2X_BRANCH=node SKIP_XRAY=1; "
                "if [ -x /usr/local/bin/l2x-node ]; then /usr/local/bin/l2x-node update; "
                "elif [ -f /opt/l2x-node/../install-node.sh ]; then bash /opt/l2x-node/../install-node.sh --update; "
                "else curl -fsSL https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh "
                "| bash -s -- --update; fi; "
                "sleep 2; "
                "curl -sS http://127.0.0.1:8090/health || true"
            )
        else:
            cmd = (
                "set -e; "
                "if [ -x /usr/local/bin/l2x-node ] || [ -f /etc/systemd/system/l2x-node.service ]; then "
                "  export L2X_BRANCH=node SKIP_XRAY=1; "
                "  curl -fsSL https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh "
                "| bash -s -- --update; "
                "elif [ -x /usr/local/bin/l2x ]; then /usr/local/bin/l2x update; "
                "else curl -fsSL https://raw.githubusercontent.com/eliot-voodi/l2x-panel/main/install.sh "
                "| bash -s -- --update; fi; "
                "sleep 2; "
                "port=$(tr -d '[:space:]' </etc/l2xpanel/panel_upstream 2>/dev/null | awk -F: '{print $NF}'); "
                "port=${port:-8090}; curl -sS \"http://127.0.0.1:${port}/health\" || true"
            )
        r = _ssh_run(client, cmd, timeout=900)
        log.append((r.get("stdout") or "")[-2500:])
        if r.get("stderr"):
            log.append((r.get("stderr") or "")[-800:])
        # parse version from health json in stdout
        ver = ""
        out = r.get("stdout") or ""
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith("{") and "version" in line:
                try:
                    ver = str(json.loads(line).get("version") or "")
                except json.JSONDecodeError:
                    ver = ""
                if ver:
                    break
        if ver:
            node["panel_version"] = ver
            if slim:
                node["node_version"] = ver
                node["install_kind"] = "node"
                node["slim_node"] = True
            elif "\"slim_node\": true" in out or "\"install_kind\": \"node\"" in out:
                node["node_version"] = ver
                node["install_kind"] = "node"
                node["slim_node"] = True
        node["last_update"] = now_iso()
        ok = bool(r.get("ok"))
        if not ok:
            node["last_error"] = (r.get("stderr") or "ssh update failed")[:400]
        else:
            node["last_error"] = ""
            node["last_ok"] = True
        return {"ok": ok, "log": "\n".join(log), "version": ver,
                "error": "" if ok else (r.get("stderr") or "update failed")}
    except Exception as exc:  # noqa: BLE001
        node["last_error"] = str(exc)
        return {"ok": False, "error": str(exc), "log": "\n".join(log)}
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass


def _push_once(node: dict, payload: dict, timeout: int = 60) -> dict:
    """Single POST /agent/apply attempt."""
    url = agent_apply_url(node)
    token = node.get("token") or ""
    data = json.dumps(payload, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "L2XPanel-NodeSync/1.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode()
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"ok": resp.status < 300, "raw": body[:500]}
            ok = bool(parsed.get("ok", resp.status < 300))
            err = "" if ok else str(parsed.get("error") or body[:300])
            try:
                from xray_runtime import clean_xray_error
                err = clean_xray_error(err) or err
            except Exception:
                pass
            if isinstance(parsed, dict) and err:
                parsed = {**parsed, "error": err}
            return parsed if isinstance(parsed, dict) else {"ok": ok, "error": err}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:500]
        except Exception:
            pass
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {}
        err = str(parsed.get("error") or body or exc)
        try:
            from xray_runtime import clean_xray_error
            err = clean_xray_error(err) or err
        except Exception:
            pass
        if not (exc.code == 403 and "agent" in err.lower()):
            if body and "error" in (parsed or {}):
                err = str(parsed.get("error"))
            else:
                err = f"HTTP {exc.code}: {err}"
        return {"ok": False, "error": err, "status": exc.code}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def push(node: dict, payload: dict, timeout: int = 60, master_host: str = "") -> dict:
    if is_tunnel_only_node(node):
        # Go tunnel-agent has no panel HTTP API — master only wires SOCKS outbound.
        return {"ok": True, "queued": False, "tunnel_only": True, "warnings": [], "error": ""}
    domain = (node.get("domain") or "").strip()
    if not domain:
        from urllib.parse import urlparse
        domain = urlparse(node.get("url") or "").hostname or ""
    if master_host:
        self_err = same_host_as_master(domain, master_host)
        if self_err:
            node["last_sync"] = now_iso()
            node["last_ok"] = False
            node["last_error"] = self_err
            return {"ok": False, "error": self_err}
    # NAT / +Reverse (L2X) nodes: try a short live /agent/apply, then fall back to
    # /agent/pull instead of hard sync err (Errno 110 timeout is common when the
    # public IP flaps while the Go tunnel peer stays online).
    pull_fallback = bool(node.get("nat") or node.get("rv_mode") or uses_l2x_tunnel(node))
    if pull_fallback:
        can_try = bool((node.get("url") or domain) and str(node.get("token") or "").strip())
        mode = "NAT" if node.get("nat") else ("Reverse" if node.get("rv_mode") else "L2X")
        if can_try:
            result = _push_once(node, payload, timeout=min(int(timeout or 60), 15))
            if result.get("ok"):
                # Real apply warnings only — do not stash "live push OK" into last_warning
                # (UI treats last_warning as a yellow warn badge).
                warns = [w for w in (result.get("warnings") or []) if w and "live push OK" not in str(w)]
                result = {**result, "warnings": warns, "queued": False, "nat_live_push": True}
                node["last_sync"] = now_iso()
                node["last_ok"] = True
                node["last_error"] = ""
                node["last_warning"] = "; ".join(str(w) for w in warns)[:600]
                return result
            pull_warn = (
                f"{mode}: конфиг в очереди — нода заберёт через /agent/pull"
                f" ({str(result.get('error') or 'fail')[:80]})"
            )
            node["last_sync"] = now_iso()
            node["last_ok"] = True
            node["last_error"] = ""
            node["last_warning"] = pull_warn[:600]
            return {"ok": True, "queued": True, "warnings": [pull_warn], "error": ""}
        return {"ok": True, "queued": True, "warnings": [], "error": ""}
    result = _push_once(node, payload, timeout=timeout)
    err = str(result.get("error") or "")
    # Transient network / busy agent / nginx reload mid-response: retry.
    # "Remote end closed without response" happens when the agent reloads nginx
    # while the apply JSON is still flushing through that same nginx to us.
    # Keep caller timeout (fast Direct sync must not inflate to 180s).
    _timeout = max(1, int(timeout or 60))
    _retry_timeout = _timeout if _timeout <= 20 else max(_timeout, 180)
    _transient = (
        "timed out", "timeout", "temporarily", "connection reset",
        "remote end closed", "remotdisconnected", "connection aborted",
        "broken pipe", "connection refused",
    )
    _drop = (
        "remote end closed", "remotdisconnected", "connection aborted", "broken pipe",
    )
    if not result.get("ok") and any(x in err.lower() for x in _transient):
        time.sleep(0.4 if _timeout <= 20 else 1.5)
        result = _push_once(node, payload, timeout=_retry_timeout)
        err = str(result.get("error") or "")
    # Still dropped: wait for deferred nginx reload on the agent, then one more try.
    if not result.get("ok") and any(x in err.lower() for x in _drop):
        time.sleep(0.8 if _timeout <= 20 else 2.5)
        result = _push_once(node, payload, timeout=_retry_timeout)
        err = str(result.get("error") or "")
    # Final fallback: /health up ⇒ apply almost certainly committed; silent soft-ok
    # (no warn badge — the cut response is an infrastructure race, not an admin issue).
    if not result.get("ok") and any(x in err.lower() for x in _drop):
        time.sleep(1.0)
        probe = probe_health(node, timeout=8)
        if probe.get("ok"):
            prev_warns = [w for w in (result.get("warnings") or []) if w and "sync оборван" not in str(w)]
            result = {
                "ok": True,
                "soft": True,
                "warnings": prev_warns,
                "error": "",
            }
            err = ""
    # Auto-heal: agent was turned off by update/restart — re-enable via manage API and retry once.
    # Respects remote agent_manual_off (admin unchecked Settings → Nodes).
    if not result.get("ok") and "agent disabled" in err.lower():
        heal = manage_request(node, action="enable_agent", timeout=30)
        if heal.get("ok"):
            result = _push_once(node, payload, timeout=timeout)
            if result.get("ok"):
                err = ""
            else:
                err = str(result.get("error") or err)
        elif heal.get("manual_off"):
            err = "agent выключен вручную на ноде"
            result = {"ok": False, "error": err, "manual_off": True}
        else:
            # Old panel without enable_agent: fall back to manage update_panel path is N/A;
            # surface a clear error so admin can Update (manage) or SSH.
            err = f"agent disabled (auto-enable: {heal.get('error') or 'fail'})"
            result = {"ok": False, "error": err}
    # Former master still has role=master: demote via manage (or apply flag on new panels), then retry.
    # No SSH reinstall — token auth is enough. Does not override agent_manual_off.
    if not result.get("ok") and "master rejects apply" in err.lower():
        heal = manage_request(
            node, action="demote_to_agent", params={"confirm": "yes"}, timeout=30,
        )
        if heal.get("ok"):
            result = _push_once(node, payload, timeout=timeout)
            if result.get("ok"):
                err = ""
                warns = list(result.get("warnings") or [])
                if heal.get("demoted"):
                    warns.append("нода была master — автоматически переключена в agent")
                if warns:
                    result = {**result, "warnings": warns}
            else:
                err = str(result.get("error") or err)
        elif heal.get("manual_off"):
            err = "agent выключен вручную на ноде"
            result = {"ok": False, "error": err, "manual_off": True}
        else:
            err = (
                "master rejects apply; авто-demote: "
                f"{heal.get('error') or 'fail'} — обновите панель на ноде"
            )
            result = {"ok": False, "error": err}
    node["last_sync"] = now_iso()
    node["last_ok"] = bool(result.get("ok"))
    node["last_error"] = "" if result.get("ok") else err
    warns = result.get("warnings") or []
    if isinstance(warns, str):
        warns = [warns]
    node["last_warning"] = "; ".join(str(w) for w in warns if w)[:600]
    # Also surface as soft warning when sync ok but Pi-hole missing
    if result.get("ok") and node["last_warning"] and not node["last_error"]:
        pass  # keep last_ok True — warning only
    if result.get("ok"):
        try:
            probe_health(node, timeout=5)
        except Exception:
            pass
    return result


def apply_agent_payload(store: dict, payload: dict, apply_config) -> dict:
    if payload.get("clients") is not None:
        store["clients"] = payload["clients"]
    if payload.get("groups") is not None:
        store["groups"] = payload["groups"]
    if payload.get("inbounds") is not None:
        inbounds = payload["inbounds"]
        # Safety: force inbound domains to this agent's public host (master may still send its own)
        local_host = ""
        try:
            import front as front_mod
            local_host = _normalize_domain(front_mod.public_domain(store) or "")
        except Exception:
            local_host = ""
        if not local_host:
            local_host = _normalize_domain(
                ((store.get("settings") or {}).get("panel") or {}).get("public_host") or ""
            )
        if local_host:
            # Treat any non-local share_host in the payload as "old" (master)
            old = {
                _normalize_domain(ib.get("share_host") or "")
                for ib in (inbounds or [])
                if isinstance(ib, dict)
            }
            old.discard("")
            old.discard(local_host)
            inbounds = remap_inbounds_for_host(inbounds, new_host=local_host, old_hosts=old)
        store["inbounds"] = inbounds
    # Core profile(s) from master — keeps group.cores resolvable and presets aligned.
    if payload.get("cores") is not None and isinstance(payload.get("cores"), list):
        store["cores"] = [c for c in payload["cores"] if isinstance(c, dict)]
    push_core_id = str(payload.get("core_id") or "").strip()
    if push_core_id:
        ns_pre = store.setdefault("settings", {}).setdefault("nodes", {})
        ns_pre["upstream_core_id"] = push_core_id
    # Safety net: if master sent enabled presets on a core but empty/_partial inbounds,
    # materialize locally then merge missing _preset rows into store.inbounds.
    try:
        import core_presets as _cp
        import copy as _copy
        for c in store.get("cores") or []:
            if not isinstance(c, dict) or c.get("inherit_master"):
                continue
            if not _cp.ensure_core_inbounds_synced(c):
                continue
            have = {
                str(ib.get("tag") or "")
                for ib in (store.get("inbounds") or [])
                if isinstance(ib, dict)
            }
            for ib in c.get("inbounds") or []:
                if not isinstance(ib, dict) or not ib.get("_preset"):
                    continue
                tag = str(ib.get("tag") or "")
                if tag and tag not in have:
                    store.setdefault("inbounds", []).append(_copy.deepcopy(ib))
                    have.add(tag)
    except Exception:
        pass
    if payload.get("outbounds_custom") is not None:
        # Master/core is source of truth; flags are preserved there across Sync
        # (see cores.embed_node_outbound preserve_flags + upsert_node_outbound).
        store["outbounds_custom"] = payload["outbounds_custom"]
    if payload.get("routes") is not None:
        store["routes"] = payload["routes"]
    if payload.get("balancers") is not None:
        store["balancers"] = payload["balancers"]
    if payload.get("dns") is not None:
        store["dns"] = payload["dns"]
    if payload.get("xray_settings") is not None:
        store["xray_settings"] = payload["xray_settings"]
    ns = store.setdefault("settings", {}).setdefault("nodes", {})
    if "reverse_bridge" in payload:
        rb = payload.get("reverse_bridge")
        if isinstance(rb, dict) and rb.get("uuid") and rb.get("path") and rb.get("master_host"):
            ns["reverse_bridge"] = rb
            if payload.get("nat"):
                ns["nat"] = True
            else:
                ns.pop("nat", None)
        elif rb is None or payload.get("nat") is False:
            ns.pop("reverse_bridge", None)
            ns.pop("nat", None)
    # Heal group → core refs after cores/inbounds are in place
    try:
        import xray_runtime as _xr
        _xr.heal_group_core_refs(store, fallback_core_id=push_core_id)
        _xr.ensure_groups(store)
    except Exception:
        pass
    return apply_config(store)


# ---------------------------------------------------------------- SSH provision

def _ssh_connect(
    host: str,
    user: str,
    password: str,
    port: int = 22,
    timeout: int = 30,
    expected_fp: str = "",
) -> tuple:
    """Connect over SSH with host-key pinning.

    Returns (client, fingerprint). On first connect (no expected_fp) the key is
    accepted once and the fingerprint returned for persistence. Later connects
    reject a mismatched key (MITM protection).
    """
    import paramiko
    import security as sec

    class _PinPolicy(paramiko.MissingHostKeyPolicy):
        def __init__(self):
            self.fp = ""

        def missing_host_key(self, client, hostname, key):
            fp = sec.ssh_key_fingerprint(key)
            self.fp = fp
            want = (expected_fp or "").strip()
            if want and not sec.token_eq(fp, want):
                raise paramiko.SSHException(
                    f"SSH host key mismatch for {hostname}: got {fp}, expected {want}"
                )
            client.get_host_keys().add(hostname, key.get_name(), key)

    client = paramiko.SSHClient()
    policy = _PinPolicy()
    client.set_missing_host_key_policy(policy)
    # If we already trust a fingerprint, also seed HostKeys so paramiko does not
    # treat a cached mismatch silently — Reject via policy on missing only.
    client.connect(
        host, port=int(port or 22), username=user, password=password,
        timeout=timeout, banner_timeout=60, auth_timeout=30,
        look_for_keys=False, allow_agent=False,
    )
    fp = policy.fp or (expected_fp or "").strip()
    # When the key was already in an empty HostKeys and paramiko accepted via
    # transport — ensure we still capture fingerprint from the remote key.
    if not fp:
        try:
            tkey = client.get_transport().get_remote_server_key()
            fp = sec.ssh_key_fingerprint(tkey)
            if expected_fp and not sec.token_eq(fp, expected_fp.strip()):
                client.close()
                raise paramiko.SSHException(
                    f"SSH host key mismatch for {host}: got {fp}, expected {expected_fp}"
                )
        except AttributeError:
            pass
    return client, fp


def _ssh_run(client, cmd: str, timeout: int = 600) -> dict:
    _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    code = stdout.channel.recv_exit_status()
    return {"ok": code == 0, "code": code, "stdout": out, "stderr": err}


def _normalize_domain(value: str) -> str:
    return (value or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]


def _local_ip_set() -> set[str]:
    import socket
    import subprocess
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ips.add(info[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    for cmd in (("hostname", "-I"), ("ip", "-4", "-o", "addr", "show", "scope", "global")):
        try:
            out = subprocess.check_output(cmd, text=True, timeout=5, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        for tok in out.replace("/", " ").split():
            if tok.count(".") == 3 and all(p.isdigit() for p in tok.split(".")):
                ips.add(tok)
    return ips


def same_host_as_master(domain: str, master_host: str = "") -> str:
    """Return error text if domain points at this master; empty string if OK."""
    domain = _normalize_domain(domain)
    master = _normalize_domain(master_host)
    if not domain:
        return "некорректный domain"
    if master and domain == master:
        return f"нельзя провиженить сам master ({domain}) — укажите другой сервер"
    import socket
    try:
        remote_ips = {info[4][0] for info in socket.getaddrinfo(domain, 443)}
    except OSError as exc:
        return f"DNS {domain}: {exc}"
    local = _local_ip_set()
    if remote_ips & local:
        return f"{domain} резолвится в IP этого сервера — self-provision запрещён"
    return ""


def provision_via_ssh(
    *,
    domain: str,
    ssh_user: str,
    ssh_password: str,
    ssh_port: int = 22,
    name: str = "",
    master_url: str = "",
    master_token: str = "",
    master_host: str = "",
    as_outbound: bool = True,
    mirror: bool = False,
    admin_password: str = "",
    nat: bool = False,
    master_pull_url: str = "",
    install_kind: str = "node",
) -> dict:
    """Install/configure L2X on a remote host over SSH and return node registry fields.

    install_kind:
      - ``node`` (default): slim package from branch ``node`` (install-node.sh) — no web UI
      - ``panel``: full panel install from ``main`` (legacy dual-slot agent/panel)

    nat=True: host has no open inbound ports except SSH. No Let's Encrypt, no inbounds;
    the agent pulls config from master_pull_url and egress goes through a reverse tunnel.
    """
    domain = _normalize_domain(domain)
    if not domain or " " in domain:
        return {"ok": False, "error": "некорректный domain"}
    if nat and not master_pull_url:
        return {"ok": False, "error": "для ноды за NAT у мастера должен быть публичный домен (Настройки → Панель)"}
    if not master_host and master_url:
        master_host = _normalize_domain(master_url)
    self_err = same_host_as_master(domain, master_host)
    if self_err:
        return {"ok": False, "error": self_err}
    kind = str(install_kind or "node").strip().lower()
    if kind not in ("node", "panel"):
        kind = "node"
    name = slugify(name or domain.split(".")[0])
    admin_password = admin_password or secrets.token_urlsafe(12)
    panel_path = secrets.token_urlsafe(9).replace("_", "").replace("-", "")[:12]
    agent_tok = master_token or secrets.token_urlsafe(32)
    node_id = str(uuid.uuid4())
    mirror = bool(mirror) and not nat
    if mirror or nat:
        as_outbound = True
    node = {
        "id": node_id, "name": name, "domain": domain, "ssh_user": ssh_user, "ssh_port": int(ssh_port or 22),
        "token": agent_tok, "enabled": True,
        "sync_clients": not nat, "sync_inbounds": not nat,
        "as_outbound": bool(as_outbound), "mirror": mirror, "base_path": panel_path, "role": "agent",
        "url": f"https://{domain}", "last_sync": "", "last_error": "", "last_ok": False,
        "nat": bool(nat),
        "tunnel_mode": "l2x_udp" if nat else "",
        "tunnel_profile": "no_dpi",
        "install_kind": kind,
        "slim_node": kind == "node",
    }
    if nat:
        tunnel_agent_id(node)  # egress via l2x-tunneld SOCKS; profile via /agent/pull
    else:
        ensure_bridge(node)
    log: list[str] = [f"provision {name} @ {domain}" + (" [NAT/l2x_udp]" if nat else "")]

    try:
        client, fp = _ssh_connect(domain, ssh_user, ssh_password, int(ssh_port or 22))
        if fp:
            node["ssh_hostkey_fp"] = fp
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"SSH: {exc}", "log": "\n".join(log)}

    try:
        # Hard stop: SSH landed on this same machine (self-provision), even if DNS checks lied.
        local_mid = ""
        try:
            local_mid = Path("/etc/machine-id").read_text(encoding="utf-8").strip()
        except OSError:
            pass
        remote_mid = (_ssh_run(client, "cat /etc/machine-id 2>/dev/null || true").get("stdout") or "").strip()
        if local_mid and remote_mid and local_mid == remote_mid:
            try:
                client.close()
            except Exception:
                pass
            return {
                "ok": False,
                "error": f"SSH к {domain} попал на этот же сервер (machine-id совпал) — укажите другую ноду",
                "log": "\n".join(log),
            }

        sftp = client.open_sftp()
        # Slim node → branch ``node``; full panel → main (or L2X_PROVISION_BRANCH override).
        if kind == "node":
            prov_branch = (
                str(os.environ.get("L2X_NODE_BRANCH") or os.environ.get("L2X_PROVISION_BRANCH") or "node").strip()
                or "node"
            )
            install_script = "install-node.sh"
        else:
            prov_branch = (
                str(os.environ.get("L2X_PROVISION_BRANCH") or os.environ.get("L2X_BRANCH") or "main").strip()
                or "main"
            )
            install_script = "install.sh"
        # Non-interactive install: ensure curl, fail hard on errors (no silent "exit=0").
        role_export = "export L2X_ROLE=panel" if kind == "panel" else "export L2X_ROLE=node"
        env_body = "\n".join([
            "#!/bin/bash",
            "set -euo pipefail",
            "export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}\"",
            "export DEBIAN_FRONTEND=noninteractive",
            f"export L2X_HOST={json.dumps(domain)[1:-1]}",
            *([] if nat else [f"export L2X_DOMAIN={json.dumps(domain)[1:-1]}"]),
            # NAT: :80 unreachable → no Let's Encrypt; node never serves public HTTPS
            "export L2X_SSL=none" if nat else "export L2X_SSL=domain",
            "export L2X_MODE=nginx",
            role_export,
            f"export L2X_BRANCH={json.dumps(prov_branch)[1:-1]}",
            f"export L2X_AGENT_TOKEN={json.dumps(agent_tok)[1:-1]}",
            "export L2X_ADMIN=admin",
            f"export L2X_PASSWORD={json.dumps(admin_password)[1:-1]}",
            f"export L2X_PATH={json.dumps(panel_path)[1:-1]}",
            f"export L2X_INSTALL_KIND={kind}",
            *([ "export L2X_SLIM_NODE=1" ] if kind == "node" else []),
            "",
            "if ! command -v curl >/dev/null 2>&1; then",
            "  if command -v apt-get >/dev/null 2>&1; then",
            "    apt-get update -y",
            "    apt-get install -y curl ca-certificates",
            "  elif command -v dnf >/dev/null 2>&1; then",
            "    dnf install -y curl ca-certificates",
            "  elif command -v yum >/dev/null 2>&1; then",
            "    yum install -y curl ca-certificates",
            "  else",
            "    echo 'curl is required but not installed' >&2",
            "    exit 127",
            "  fi",
            "fi",
            "command -v curl",
            "",
            # Bootstrap installer with retries — raw.githubusercontent.com / GitHub often 503
            "INSTALL_SH=/tmp/l2x_install.sh",
            "ok=0",
            f"BR=\"${{L2X_BRANCH:-{prov_branch}}}\"",
            f"SCRIPT_NAME={install_script}",
            "for u in \\",
            "  \"https://raw.githubusercontent.com/eliot-voodi/l2x-panel/${BR}/${SCRIPT_NAME}\" \\",
            "  \"https://cdn.jsdelivr.net/gh/eliot-voodi/l2x-panel@${BR}/${SCRIPT_NAME}\"",
            "do",
            "  for i in 1 2 3 4 5; do",
            "    echo \"bootstrap $u try $i\"",
            "    if curl -fsSL --connect-timeout 20 --max-time 120 -o \"$INSTALL_SH\" \"$u\" \\",
            "       && [ -s \"$INSTALL_SH\" ] && head -1 \"$INSTALL_SH\" | grep -q bash; then",
            "      ok=1; break 2",
            "    fi",
            "    sleep $((i * 3))",
            "  done",
            "done",
            f"[ \"$ok\" = 1 ] || {{ echo 'не удалось скачать {install_script} с GitHub' >&2; exit 22; }}",
            "chmod +x \"$INSTALL_SH\"",
            "if [ -f /etc/l2xpanel/panel.env ] && { [ -f /opt/l2x-node/node_app.py ] || [ -f /opt/l2xpanel/app.py ]; }; then",
            "  bash \"$INSTALL_SH\" --update",
            "else",
            "  bash \"$INSTALL_SH\" --yes",
            "fi",
            "rm -f \"$INSTALL_SH\"",
            "",
        ])
        with sftp.file("/tmp/l2x_remote_install.sh", "w") as f:
            f.write(env_body)
        # Agent setup: keep existing secret path on re-provision; always re-apply nginx front.
        # Refuse to demote an existing master unless L2X_FORCE_AGENT=1 (set by us for real remotes).
        remote_py = f"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, "/opt/l2xpanel")
TOKEN = {agent_tok!r}
DOMAIN = {domain!r}
PATH_NEW = {panel_path!r}
NAT = {bool(nat)!r}
PULL_URL = {master_pull_url!r}
NODE_ID = {node_id!r}
FORCE = os.environ.get("L2X_FORCE_AGENT") == "1"
store_path = Path("/var/lib/l2xpanel/store.json")
store = json.loads(store_path.read_text()) if store_path.exists() else {{}}
s = store.setdefault("settings", {{}})
ns = s.setdefault("nodes", {{}})
was_master = (ns.get("role") or "master") != "agent" and not ns.get("agent_enabled")
if was_master and not FORCE:
    print("refuse_demote_master")
    raise SystemExit(2)
ns["agent_enabled"] = True
ns["agent_token"] = TOKEN
ns["role"] = "agent"
ns["agent_manual_off"] = False
ns["install_kind"] = {kind!r}
ns["slim_node"] = {bool(kind == "node")!r}
if NAT:
    # Outbound-only control channel: agent polls master (no inbound ports needed)
    ns["pull"] = {{"master_url": PULL_URL, "node_id": NODE_ID}}
else:
    ns.pop("pull", None)
    ns.pop("reverse_bridge", None)
panel = s.setdefault("panel", {{}})
panel["public_host"] = DOMAIN
# Preserve existing base_path so re-provision does not break the admin URL
existing_bp = (panel.get("base_path") or "").strip().strip("/")
panel["base_path"] = existing_bp or PATH_NEW
store_path.parent.mkdir(parents=True, exist_ok=True)
# atomic replace avoids partial reads by a racing panel process
tmp = store_path.with_suffix(".tmp")
tmp.write_text(json.dumps(store, ensure_ascii=False, indent=2))
tmp.replace(store_path)
bp = panel["base_path"]
print("agent_ok", TOKEN[:8], bp, "enabled", ns["agent_enabled"])
try:
    import front
    staged = front.stage(store)
    if staged.get("ok"):
        print("front", front.commit(staged))
    else:
        print("front_stage_fail", staged.get("error"))
except Exception as exc:
    print("front_err", exc)
"""
        with sftp.file("/tmp/l2x_agent_setup.py", "w") as f:
            f.write(remote_py)
        sftp.close()

        r = _ssh_run(client, "bash /tmp/l2x_remote_install.sh; ec=$?; rm -f /tmp/l2x_remote_install.sh; exit $ec", timeout=900)
        log.append(f"install exit={r['code']}")
        log.append((r["stdout"] or "")[-2500:])
        if r["stderr"]:
            log.append("stderr: " + r["stderr"][-1500:])
        if not r.get("ok"):
            return {
                "ok": False,
                "error": f"установка на ноде завершилась с кодом {r.get('code')}",
                "log": "\n".join(log),
                "node": node,
            }
        has_code = _ssh_run(
            client,
            "test -f /opt/l2x-node/node_app.py || test -f /opt/l2x-node/app.py || test -f /opt/l2xpanel/app.py",
        )
        if not has_code.get("ok"):
            return {"ok": False, "error": "установка на ноде не удалась", "log": "\n".join(log), "node": node}

        # Stop agent before writing store so a live process cannot overwrite agent flags,
        # then start, wait for health, re-apply agent once more (beats delayed acme restarts),
        # and verify /agent/apply is not "agent disabled".
        # Slim node uses unit l2x-node @ :8090; legacy dual-slot uses l2xpanel / l2xpanel-next.
        r2 = _ssh_run(
            client,
            "set -a; . /etc/l2xpanel/panel.env; set +a; "
            "export L2X_FORCE_AGENT=1; "
            "if systemctl list-unit-files 2>/dev/null | grep -q '^l2x-node'; then "
            "  _unit=l2x-node; _port=8090; _app=/opt/l2x-node; "
            "else "
            "  _slot=$(tr -d '[:space:]' </etc/l2xpanel/panel_slot 2>/dev/null || echo live); "
            "  case $_slot in next) _unit=l2xpanel-next; _port=8091;; *) _unit=l2xpanel; _port=8090;; esac; "
            "  _app=/opt/l2xpanel; "
            "fi; "
            "systemctl stop $_unit || true; "
            "cd $_app; PYTHONPATH=$_app .venv/bin/python /tmp/l2x_agent_setup.py; "
            "ec=$?; "
            "systemctl start $_unit; "
            "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do "
            "  sleep 1; curl -sf http://127.0.0.1:$_port/health >/dev/null && break; "
            "done; "
            # acme may schedule restart +5s — rewrite agent flags again after settle
            "sleep 6; "
            "systemctl stop $_unit || true; "
            "PYTHONPATH=$_app .venv/bin/python /tmp/l2x_agent_setup.py; "
            "systemctl start $_unit; "
            # CRITICAL: wait for listen after 2nd start (sleep 2 was too short → agent_probe 000)
            "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do "
            "  sleep 1; curl -sf http://127.0.0.1:$_port/health >/dev/null && break; "
            "done; "
            "curl -s http://127.0.0.1:$_port/health || true; echo; "
            # verify agent endpoint (wrong token → 401 means agent is ON; 403 = disabled)
            "bp=$(python3 -c \"import json;from pathlib import Path;s=json.loads(Path('/var/lib/l2xpanel/store.json').read_text());print((s.get('settings') or {}).get('panel',{}).get('base_path') or '')\"); "
            "bp=${bp#/}; bp=${bp%/}; "
            "code=000; "
            "for i in 1 2 3 4 5 6 7 8; do "
            "  code=$(curl -s -o /tmp/l2x_agent_probe.json -w '%{http_code}' --connect-timeout 2 --max-time 8 -X POST "
            "    -H 'Content-Type: application/json' -H 'Authorization: Bearer probe' "
            "    -d '{}' \"http://127.0.0.1:${_port}/${bp}/agent/apply\" || true); "
            "  echo agent_probe_try $i $code $(head -c 120 /tmp/l2x_agent_probe.json 2>/dev/null); "
            "  if [ \"$code\" = \"401\" ] || [ \"$code\" = \"200\" ]; then break; fi; "
            "  sleep 2; "
            "done; "
            "echo agent_probe $code $(cat /tmp/l2x_agent_probe.json 2>/dev/null); "
            "rm -f /tmp/l2x_agent_setup.py /tmp/l2x_agent_probe.json; "
            "test \"$code\" = \"401\" || test \"$code\" = \"200\"; exit $?",
            timeout=180,
        )
        log.append(r2["stdout"][-2000:])
        if "refuse_demote_master" in (r2["stdout"] or ""):
            return {
                "ok": False,
                "error": "удалённый хост уже master — demote запрещён (похоже на self-provision)",
                "log": "\n".join(log),
                "node": node,
            }
        if "agent disabled" in (r2["stdout"] or "") or not r2.get("ok"):
            probe_hint = ""
            for line in reversed((r2["stdout"] or "").splitlines()):
                if line.startswith("agent_probe "):
                    probe_hint = line.strip()
                    break
            err = "agent не включился на ноде — повторите provision"
            if "403" in probe_hint or "agent disabled" in (r2["stdout"] or ""):
                err = "agent не включился на ноде (403 agent disabled) — повторите provision"
            elif "agent_probe 000" in (r2["stdout"] or "") or " 000" in probe_hint:
                err = (
                    "agent_probe не достучался до панели на ноде (http 000) — "
                    "панель не успела подняться после restart; повторите provision"
                )
            elif probe_hint:
                err = f"agent probe failed ({probe_hint}) — повторите provision"
            return {
                "ok": False,
                "error": err,
                "log": "\n".join(log),
                "node": node,
            }
        # Prefer base_path reported by agent_ok
        used_bp = panel_path
        for line in (r2["stdout"] or "").splitlines():
            if line.startswith("agent_ok "):
                parts = line.split()
                if len(parts) >= 3:
                    used_bp = parts[2]
        node["url"] = f"https://{domain}"
        node["base_path"] = used_bp
        node["token"] = agent_tok
        node["install_kind"] = kind
        node["slim_node"] = kind == "node"
        # Parse version from last health JSON in probe stdout
        ver = ""
        for line in reversed((r2.get("stdout") or "").splitlines()):
            line = line.strip()
            if line.startswith("{") and "version" in line:
                try:
                    hj = json.loads(line)
                    ver = str(hj.get("node_version") or hj.get("version") or "")
                except json.JSONDecodeError:
                    ver = ""
                if ver:
                    break
        if ver:
            if kind == "node":
                node["node_version"] = ver.lstrip("vV")
                node["panel_version"] = ver.lstrip("vV")
            else:
                node["panel_version"] = ver.lstrip("vV")
        # On --update the existing admin password is kept; do not pretend we set a new one.
        panel_url = f"https://{domain}/{used_bp}/" if kind == "panel" else ""
        return {
            "ok": True,
            "node": node,
            "admin_password": "(нет UI)" if kind == "node" else "(без изменений, если панель уже была установлена)",
            "panel_url": panel_url,
            "log": "\n".join(log),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "log": "\n".join(log), "node": node}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _remap_outbound_tag(value: str, drop_tags: set[str]) -> str:
    v = (value or "direct").strip() or "direct"
    return "direct" if v in drop_tags else v


def _remap_clients_drop_tags(clients: list[dict], drop_tags: set[str]) -> list[dict]:
    out = []
    for c in clients or []:
        c = dict(c)
        c["outbound"] = _remap_outbound_tag(c.get("outbound") or "direct", drop_tags)
        out.append(c)
    return out


def _remap_routes_drop_tags(routes: list[dict], drop_tags: set[str]) -> list[dict]:
    out = []
    for r in routes or []:
        r = dict(r)
        if "outbound" in r or "outbound_tag" in r:
            tag = r.get("outbound") or r.get("outbound_tag") or "direct"
            r["outbound"] = _remap_outbound_tag(str(tag), drop_tags)
            r.pop("outbound_tag", None)
        out.append(r)
    return out


def _remap_balancers_drop_tags(balancers: dict, drop_tags: set[str]) -> dict:
    bals = json.loads(json.dumps(balancers or {}))
    for b in bals.values():
        if not isinstance(b, dict):
            continue
        members = []
        for m in b.get("members") or []:
            if str(m) in drop_tags:
                continue
            members.append(m)
        b["members"] = members or ["direct"]
    return bals


def _remap_inbounds_drop_tags(inbounds: list[dict], drop_tags: set[str]) -> list[dict]:
    out = []
    for ib in inbounds or []:
        ib = dict(ib)
        if ib.get("outbound"):
            ib["outbound"] = _remap_outbound_tag(str(ib.get("outbound")), drop_tags)
        out.append(ib)
    return out


def promote_snapshot(store: dict, target_node: dict) -> dict:
    """Full master copy for the new master.

    Transfers all outbounds/clients/routes/settings (incl. DoH)/certs/Pi-hole files
    except the outbound that pointed at the target node itself (node_<slug>) — that tag
    is removed and every reference to it is rewritten to ``direct``.
    """
    import ops as ops_mod

    drop = {node_outbound_tag(target_node)}
    # Also drop by node_id match (tag may have been renamed)
    tid = target_node.get("id")
    customs = []
    for o in store.get("outbounds_custom") or []:
        tag = str(o.get("tag") or "")
        if tag in drop or (tid and o.get("node_id") == tid):
            if tag:
                drop.add(tag)
            continue
        if tag.startswith("l2tp_") or o.get("kind") == "l2tp":
            continue
        customs.append(json.loads(json.dumps(o)))  # deep copy
    settings = json.loads(json.dumps(store.get("settings") or {}))
    # Receiving node will force role=master; don't ship old agent flags as truth.
    # Keep tunnel block so L2X WSS portal survives promote.
    nodes_in = settings.pop("nodes", None) or {}
    tunnel_settings = {}
    if isinstance(nodes_in, dict) and isinstance(nodes_in.get("tunnel"), dict):
        tunnel_settings = json.loads(json.dumps(nodes_in.get("tunnel") or {}))
    tunnel_bundle = export_tunnel_bundle()
    certs = ops_mod.export_certs_bundle()
    doh_bundle = ops_mod.export_doh_bundle()
    return {
        "clients": _remap_clients_drop_tags(store.get("clients") or [], drop),
        "inbounds": _remap_inbounds_drop_tags(store.get("inbounds") or [], drop),
        "routes": _remap_routes_drop_tags(store.get("routes") or [], drop),
        "balancers": _remap_balancers_drop_tags(store.get("balancers") or {}, drop),
        "outbounds_custom": customs,
        "dns": json.loads(json.dumps(store.get("dns") or {})),
        "xray_settings": json.loads(json.dumps(store.get("xray_settings") or {})),
        "settings": settings,
        "tunnel_settings": tunnel_settings,
        "tunnel_bundle": tunnel_bundle,
        "ip_bans": json.loads(json.dumps(store.get("ip_bans") or [])),
        "certs": certs,
        "doh_bundle": doh_bundle,
        "drop_outbound_tags": sorted(drop),
        "transferred_custom": len(customs),
        "transferred_certs": len(certs),
        "transferred_doh_files": len(doh_bundle),
        "transferred_tunnel": bool(tunnel_bundle.get("psk") and tunnel_bundle.get("token")),
    }


def slim_assets_for_api(snap: dict, *, max_total_b64: int = 1_500_000) -> dict:
    """Shrink certs/doh for HTTP promote — full trees go via SSH; API keeps essentials.

    Keeps all TLS certs that fit the budget, and DoH ``docker-compose.yml`` / ``.env``
    (plus other small files). Large gravity DB / lists are skipped so nginx/proxy
    timeouts and body limits do not turn promote into a bare 500.
    """
    out = json.loads(json.dumps(snap))
    total = 0
    certs: list[dict] = []
    for it in out.get("certs") or []:
        if not isinstance(it, dict):
            continue
        sz = len(it.get("data_b64") or "")
        if total + sz > max_total_b64:
            out["certs_truncated"] = True
            break
        certs.append(it)
        total += sz
    out["certs"] = certs
    out["transferred_certs"] = len(certs)

    essential = {"docker-compose.yml", ".env"}
    doh: list[dict] = []
    skipped = 0
    for it in out.get("doh_bundle") or []:
        if not isinstance(it, dict):
            continue
        rel = str(it.get("rel") or "").replace("\\", "/").lstrip("./")
        sz = len(it.get("data_b64") or "")
        keep = rel in essential or (sz < 80_000 and not rel.endswith(".db") and "/gravity" not in rel)
        if not keep:
            skipped += 1
            continue
        if total + sz > max_total_b64 and rel not in essential:
            skipped += 1
            out["doh_truncated"] = True
            continue
        doh.append(it)
        total += sz
    out["doh_bundle"] = doh
    out["transferred_doh_files"] = len(doh)
    out["doh_files_skipped"] = skipped
    out["assets_slimmed"] = True
    return out


def promote_payload(master_store_snapshot: dict, old_master_node: dict, extra_nodes: list[dict] | None = None,
                    *, for_api: bool = False) -> dict:
    """Body for /agent/promote — final snapshot + old master as a peer node."""
    peers = list(extra_nodes or [])
    peers = [n for n in peers if n.get("id") != old_master_node.get("id")]
    peers.insert(0, old_master_node)
    snap = master_store_snapshot
    if for_api:
        snap = slim_assets_for_api(snap)
    return {
        "confirm": "yes",
        "clients": snap.get("clients") or [],
        "inbounds": snap.get("inbounds") or [],
        "routes": snap.get("routes") or [],
        "balancers": snap.get("balancers") or {},
        "outbounds_custom": snap.get("outbounds_custom") or [],
        "dns": snap.get("dns") or {},
        "xray_settings": snap.get("xray_settings") or {},
        "settings": snap.get("settings") or {},
        "tunnel_settings": snap.get("tunnel_settings") or {},
        "tunnel_bundle": snap.get("tunnel_bundle") or {},
        "ip_bans": snap.get("ip_bans") or [],
        "certs": snap.get("certs") or [],
        "doh_bundle": snap.get("doh_bundle") or [],
        "assets_slimmed": bool(snap.get("assets_slimmed")),
        "doh_files_skipped": int(snap.get("doh_files_skipped") or 0),
        "nodes": peers,
        "old_master": old_master_node,
    }


def apply_promoted_settings(store: dict, incoming: dict | None) -> None:
    """Merge master settings onto the new master; keep local panel host/base_path."""
    if not isinstance(incoming, dict) or not incoming:
        return
    local = store.setdefault("settings", {})
    local_panel = dict(local.get("panel") or {})
    keep_bp = local_panel.get("base_path")
    keep_host = local_panel.get("public_host")
    keep_extras = local_panel.get("extra_hosts")
    # Preserve local DoH enable — mirror sync used to copy master's enabled=False
    keep_doh_on = bool(((local.get("doh") or {}).get("enabled")))
    merged = json.loads(json.dumps(incoming))
    merged.pop("nodes", None)  # role forced by caller
    # Incoming panel must never clobber this host's identity (mirror sync / promote)
    if isinstance(merged.get("panel"), dict):
        merged["panel"] = dict(merged["panel"])
        merged["panel"].pop("public_host", None)
        merged["panel"].pop("extra_hosts", None)
        merged["panel"].pop("base_path", None)
    # Deep-ish replace of known sections
    for key, val in merged.items():
        if isinstance(val, dict) and isinstance(local.get(key), dict):
            local[key] = {**local.get(key, {}), **val}
        else:
            local[key] = val
    panel = local.setdefault("panel", {})
    if keep_bp:
        panel["base_path"] = keep_bp
    if keep_host:
        panel["public_host"] = keep_host
    if isinstance(keep_extras, list):
        panel["extra_hosts"] = list(keep_extras)
    if keep_doh_on:
        local.setdefault("doh", {})["enabled"] = True


def node_public_domain(node: dict) -> str:
    """Hostname clients use for this node (panel domain / URL host)."""
    domain = _normalize_domain(node.get("domain") or "")
    if domain:
        return domain
    from urllib.parse import urlparse
    return _normalize_domain(urlparse(node.get("url") or "").hostname or "")


def master_node_row(store: dict, *, panel_version: str = "", xray_version: str = "") -> dict:
    """Synthetic row for the Nodes table — master host with default core selected."""
    try:
        import cores as cores_mod
        cores_mod.ensure_cores(store)
        dc = cores_mod.default_core(store) or {}
    except Exception:
        dc = {}
    domain = ""
    try:
        import front as front_mod
        domain = _normalize_domain(front_mod.public_domain(store) or "")
    except Exception:
        pass
    if not domain:
        domain = next(iter(sorted(master_public_domains(store))), "") or "master"
    bp = str((((store.get("settings") or {}).get("panel") or {}).get("base_path") or "")).strip().strip("/")
    return {
        "id": "_master",
        "_is_master": True,
        "name": "Мастер",
        "user_title": "Мастер",
        "domain": domain,
        "url": f"https://{domain}/{bp}/" if bp else f"https://{domain}/",
        "base_path": bp,
        "core_id": str(dc.get("id") or ""),
        "enabled": True,
        "online": True,
        "direct_connect": False,
        "mirror": False,
        "as_outbound": False,
        "panel_version": panel_version or "",
        "xray_version": xray_version or "",
        "last_ok": True,
        "last_sync": "",
        "sync_interval_min": 0,
        "tspu_status": "",
    }


def master_public_domains(store: dict) -> set[str]:
    """Domains that identify the master — rewritten to the node domain on sync."""
    out: set[str] = set()
    settings = store.get("settings") or {}
    panel = settings.get("panel") or {}
    for raw in (
        panel.get("public_host"),
        (settings.get("sub") or {}).get("domain"),
    ):
        d = _normalize_domain(str(raw or ""))
        if d:
            out.add(d)
    extras = panel.get("extra_hosts")
    if isinstance(extras, str):
        extras = [x.strip() for x in extras.replace(",", "\n").splitlines()]
    if isinstance(extras, list):
        for raw in extras:
            d = _normalize_domain(str(raw or ""))
            if d:
                out.add(d)
    try:
        import front as front_mod
        for d in front_mod.panel_domains(store):
            dn = _normalize_domain(d or "")
            if dn:
                out.add(dn)
    except Exception:
        pass
    return out


def fleet_public_domains(store: dict) -> set[str]:
    """Master + every node's public hostname — rewrite these to the target node domain."""
    out = master_public_domains(store)
    for n in store.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        d = node_public_domain(n)
        if d:
            out.add(d)
    return out


def remap_inbounds_for_host(
    inbounds: list | None,
    *,
    new_host: str,
    old_hosts: set[str] | list[str] | None = None,
) -> list:
    """Deep-copy inbounds with share_host / TLS SNI / transport Host pointed at new_host.

    Used when syncing master → node so Path/TLS inbounds advertise the node domain,
    not the master. Reality camouflage SNIs that are not in old_hosts are left alone.
    """
    new_host = _normalize_domain(new_host)
    if not new_host:
        return json.loads(json.dumps(inbounds or []))
    old = {_normalize_domain(h) for h in (old_hosts or []) if h}
    for ib in inbounds or []:
        if not isinstance(ib, dict):
            continue
        sh = _normalize_domain(ib.get("share_host") or "")
        if sh and sh != new_host:
            old.add(sh)
        stream = ib.get("stream") if isinstance(ib.get("stream"), dict) else {}
        for key in ("ws", "httpupgrade", "xhttp", "splithttp"):
            cfg = stream.get(key)
            if isinstance(cfg, dict):
                h = _normalize_domain(cfg.get("host") or "")
                if h and h != new_host:
                    old.add(h)
        grpc = stream.get("grpc")
        if isinstance(grpc, dict):
            h = _normalize_domain(grpc.get("authority") or "")
            if h and h != new_host:
                old.add(h)
        for key in ("raw", "tcp"):
            cfg = stream.get(key)
            if isinstance(cfg, dict):
                for p in str(cfg.get("http_host") or "").split(","):
                    h = _normalize_domain(p.strip())
                    if h and h != new_host:
                        old.add(h)
    old.discard("")
    old.discard(new_host)

    def _swap(val: str) -> str:
        dn = _normalize_domain(val)
        return new_host if dn and dn in old else val

    def _fill(val: str) -> str:
        """Empty or another panel/node host → this node. Keep camouflage (ya.ru, …)."""
        raw = str(val or "").strip()
        if not raw:
            return new_host
        return _swap(raw)

    out = json.loads(json.dumps(inbounds or []))
    src_by_tag = {x.get("tag"): x for x in (inbounds or []) if isinstance(x, dict)}
    for ib in out:
        if not isinstance(ib, dict):
            continue
        # Always publish the node domain in share links / nginx Path sites
        ib["share_host"] = new_host
        stream = ib.get("stream")
        if not isinstance(stream, dict):
            continue
        tls = stream.get("tls")
        if isinstance(tls, dict):
            if (stream.get("security") or "none") == "tls":
                tls["server_name"] = _fill(str(tls.get("server_name") or ""))
            elif tls.get("server_name"):
                tls["server_name"] = _swap(str(tls.get("server_name") or ""))
            # Absolute cert paths often embed the master domain
            # (/etc/l2xpanel/certs/node.example.com.crt) — rewrite for the node or nginx -t fails.
            for ckey in ("cert_file", "key_file"):
                cpath = str(tls.get(ckey) or "")
                if not cpath:
                    continue
                new_path = cpath
                for oh in old:
                    if oh and oh in new_path:
                        new_path = new_path.replace(oh, new_host)
                # Still references a foreign host → drop so cert_for(share_host) fills local files
                if any(h and h != new_host and h in new_path for h in old):
                    new_path = ""
                tls[ckey] = new_path
            if not tls.get("cert_file"):
                tls["key_file"] = ""
        # Reality dest/serverNames are CDN camouflage — never rewrite to the node
        # domain on push (that made subscription SNI=node.example.com → Happ n/a while
        # shallow health still looked green against the panel certificate).
        for key in ("ws", "httpupgrade", "xhttp", "splithttp"):
            cfg = stream.get(key)
            if isinstance(cfg, dict):
                cfg["host"] = _fill(str(cfg.get("host") or ""))
        for key in ("raw", "tcp"):
            cfg = stream.get(key)
            if isinstance(cfg, dict):
                parts = [p.strip() for p in str(cfg.get("http_host") or "").split(",")]
                if any(parts):
                    cfg["http_host"] = ",".join(_fill(p) if p else p for p in parts)
                elif (cfg.get("header") or "none") == "http":
                    cfg["http_host"] = new_host
        grpc = stream.get("grpc")
        if isinstance(grpc, dict):
            grpc["authority"] = _fill(str(grpc.get("authority") or ""))
        orig_share = _normalize_domain(
            str((src_by_tag.get(ib.get("tag")) or {}).get("share_host") or "")
        )
        for ep in ib.get("external_proxies") or []:
            if not isinstance(ep, dict) or not ep.get("address"):
                continue
            addr = str(ep["address"])
            host_part, sep, rest = addr.partition(":")
            hp = _normalize_domain(host_part)
            if hp in old:
                # CDN / edge aliases (cdn.*) must not become the origin dial host
                if orig_share and hp != orig_share and hp != new_host:
                    continue
                ep["address"] = new_host + (sep + rest if sep else "")
    return out


def remap_inbound_share_hosts(store: dict, *, new_host: str, old_hosts: list[str] | None = None) -> int:
    """Point inbound share_host (+ related domain fields) at the new master domain after promote.

    Without this, subscriptions keep advertising the old master (n/a after cutover).
    """
    new_host = _normalize_domain(new_host)
    if not new_host:
        return 0
    before = json.dumps(store.get("inbounds") or [], sort_keys=True)
    store["inbounds"] = remap_inbounds_for_host(
        store.get("inbounds") or [],
        new_host=new_host,
        old_hosts=old_hosts,
    )
    after = json.dumps(store.get("inbounds") or [], sort_keys=True)
    return 0 if before == after else sum(1 for _ in store.get("inbounds") or [])


def promote_via_api(node: dict, payload: dict, timeout: int = 180) -> dict:
    """Promote a mirrored agent to master over HTTP (no SSH). Uses already-synced store + final delta."""
    # Best-effort: re-enable agent API if a previous sync left agent_enabled=false.
    # New panels accept promote via manage-auth anyway; this helps older nodes.
    heal = manage_request(node, action="enable_agent", timeout=20)
    if heal.get("manual_off"):
        return {"ok": False, "error": "agent выключен вручную на ноде — включите в Settings → Nodes", "manual_off": True}

    url = agent_endpoint(node, "agent/promote")
    token = node.get("token") or ""
    data = json.dumps(payload, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "L2XPanel-NodePromote/1.0",
        "Content-Length": str(len(data)),
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"ok": resp.status < 300, "raw": body[:500]}
            ok = bool(parsed.get("ok", resp.status < 300))
            return parsed if isinstance(parsed, dict) else {"ok": ok, "log": body[:500]}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:800]
        except Exception:
            pass
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {}
        err = str(parsed.get("error") or "")
        # Retry once after force-enable if still on old panel that gates promote on agent_enabled
        if "agent disabled" in err.lower() and not heal.get("ok"):
            heal2 = manage_request(node, action="enable_agent", timeout=20)
            if heal2.get("ok"):
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        body2 = resp.read().decode("utf-8", "replace")
                        parsed2 = json.loads(body2)
                        return parsed2 if isinstance(parsed2, dict) else {"ok": True, "raw": body2[:500]}
                except Exception as retry_exc:  # noqa: BLE001
                    err = f"agent disabled; retry after enable_agent: {retry_exc}"
            elif heal2.get("manual_off"):
                return {"ok": False, "error": "agent выключен вручную на ноде", "manual_off": True}
        if not err:
            low = body.lower()
            if "413" in str(exc.code) or "request entity too large" in low:
                err = f"HTTP {exc.code}: тело promote слишком большое — повторите с SSH-паролем или обновите ноду"
            elif "504" in str(exc.code) or "timeout" in low or "gateway" in low:
                err = f"HTTP {exc.code}: таймаут на ноде (Pi-hole/docker) — обновите панель на ноде и повторите"
            elif "internal server error" in low:
                err = (
                    f"HTTP {exc.code}: Internal Server Error на ноде — "
                    "обычно старая панель / таймаут docker при импорте DoH. "
                    "Обновите ноду и повторите promote (или укажите SSH)."
                )
            else:
                err = f"HTTP {exc.code}: {(body or '')[:300]}"
        if exc.code == 404:
            err = "агент без /agent/promote — обновите ноду или укажите SSH-пароль"
        # Connection may die after remote already flipped — verify by /health role.
        soft = _promote_verify_remote_master(node, reason=err)
        if soft:
            return soft
        return {"ok": False, "error": err, "log": body, "status": exc.code}
    except Exception as exc:  # noqa: BLE001
        soft = _promote_verify_remote_master(node, reason=str(exc))
        if soft:
            return soft
        return {"ok": False, "error": str(exc), "log": ""}


def _promote_verify_remote_master(node: dict, *, reason: str = "") -> dict | None:
    """If promote HTTP dies mid-flight but the peer already reports role=master, treat as OK."""
    try:
        probe = probe_role(node, timeout=12)
    except Exception:
        return None
    if probe.get("ok") and probe.get("is_master"):
        return {
            "ok": True,
            "soft": True,
            "error": "",
            "role": "master",
            "version": probe.get("version") or "",
            "log": f"promote response lost ({reason[:160]}); verified role=master via /health",
        }
    return None


def promote_via_ssh(
    node: dict,
    *,
    ssh_password: str,
    master_store_snapshot: dict,
    old_master_node: dict,
) -> dict:
    """Make remote node the new master: push store snapshot, disable agent, register old master as node."""
    domain = node.get("domain") or ""
    user = node.get("ssh_user") or "root"
    port = int(node.get("ssh_port") or 22)
    if not domain or not ssh_password:
        return {"ok": False, "error": "нужны domain и SSH-пароль ноды"}
    log = [f"promote {node.get('name')} → master"]
    try:
        client, fp = _ssh_connect(
            domain, user, ssh_password, port,
            expected_fp=str(node.get("ssh_hostkey_fp") or ""),
        )
        if fp:
            node["ssh_hostkey_fp"] = fp
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"SSH: {exc}"}

    try:
        # Merge snapshot into remote store (clients/inbounds/routes/balancers/settings/certs/doh/nodes)
        snap = {
            "clients": master_store_snapshot.get("clients") or [],
            "inbounds": master_store_snapshot.get("inbounds") or [],
            "routes": master_store_snapshot.get("routes") or [],
            "balancers": master_store_snapshot.get("balancers") or {},
            "outbounds_custom": master_store_snapshot.get("outbounds_custom") or [],
            "dns": master_store_snapshot.get("dns") or {},
            "xray_settings": master_store_snapshot.get("xray_settings") or {},
            "settings": master_store_snapshot.get("settings") or {},
            "ip_bans": master_store_snapshot.get("ip_bans") or [],
            "certs": master_store_snapshot.get("certs") or [],
            "doh_bundle": master_store_snapshot.get("doh_bundle") or [],
            "tunnel_settings": master_store_snapshot.get("tunnel_settings") or {},
            "nodes": [old_master_node],
            "old_master_domain": old_master_node.get("domain") or "",
        }
        sftp = client.open_sftp()
        with sftp.file("/tmp/l2x_promote.json", "w") as f:
            f.write(json.dumps(snap, ensure_ascii=False))
        tun_yaml = render_tunnel_yaml(
            master_store_snapshot.get("tunnel_bundle"),
            master_store_snapshot.get("tunnel_settings"),
        )
        if tun_yaml:
            with sftp.file("/tmp/l2x_tunneld.yaml", "w") as f:
                f.write(tun_yaml)
        promote_py = """
import base64, json, os, subprocess
from pathlib import Path
snap = json.loads(Path('/tmp/l2x_promote.json').read_text())
store_path = Path('/var/lib/l2xpanel/store.json')
store = json.loads(store_path.read_text()) if store_path.exists() else {}
local_panel = dict((store.get('settings') or {}).get('panel') or {})
keep_bp = local_panel.get('base_path')
keep_host = local_panel.get('public_host')
for k in ('clients','inbounds','routes','balancers','outbounds_custom','dns','xray_settings','nodes','ip_bans'):
    if k in snap:
        store[k] = snap[k]
store.pop('l2tp', None)
incoming = snap.get('settings') or {}
if isinstance(incoming, dict) and incoming:
    cur = store.setdefault('settings', {})
    for key, val in incoming.items():
        if key == 'nodes':
            continue
        if isinstance(val, dict) and isinstance(cur.get(key), dict):
            cur[key] = {**cur.get(key, {}), **val}
        else:
            cur[key] = val
    panel = cur.setdefault('panel', {})
    if keep_bp:
        panel['base_path'] = keep_bp
    if keep_host:
        panel['public_host'] = keep_host
# Remap subscription share_host from old master domain to this host
new_host = ((store.get('settings') or {}).get('panel') or {}).get('public_host') or keep_host or ''
old_hosts = set()
om = snap.get('old_master_domain') or ''
if om: old_hosts.add(str(om).strip().lower())
inc = ((snap.get('settings') or {}).get('panel') or {}).get('public_host') or ''
if inc: old_hosts.add(str(inc).strip().lower())
nh = str(new_host or '').strip().lower()
if nh:
    for ib in store.get('inbounds') or []:
        sh = str(ib.get('share_host') or '').strip().lower()
        if (not sh) or (sh != nh and (not old_hosts or sh in old_hosts)):
            ib['share_host'] = nh
ns = store.setdefault('settings', {}).setdefault('nodes', {})
# Keep Agent API online on the new master (role alone defines master)
if not ns.get('agent_manual_off'):
    ns['agent_enabled'] = True
ns['role'] = 'master'
ns['mirror'] = False
ns['runtime_preserve'] = False
ns.pop('master_pull_url', None)
ns.pop('pull', None)
ns.pop('reverse_bridge', None)
ns.pop('upstream_master_url', None)
tun = snap.get('tunnel_settings') or {}
if isinstance(tun, dict) and tun:
    ns['tunnel'] = tun
tmp = store_path.with_suffix('.tmp')
tmp.write_text(json.dumps(store, ensure_ascii=False, indent=2))
tmp.replace(store_path)
# Tunnel yaml is uploaded separately to /tmp/l2x_tunneld.yaml by promote_via_ssh
_ty = Path('/tmp/l2x_tunneld.yaml')
if _ty.exists():
    Path('/etc/l2x-tunnel').mkdir(parents=True, exist_ok=True)
    Path('/etc/l2x-tunnel/tunneld.yaml').write_text(_ty.read_text())
    try:
        os.chmod('/etc/l2x-tunnel/tunneld.yaml', 0o600)
    except OSError:
        pass
    print('tunnel_yaml_installed')
# TLS certs
cert_dir = Path(os.environ.get('L2XPANEL_CERT_DIR', '/etc/l2xpanel/certs'))
n_certs = 0
for it in snap.get('certs') or []:
    if not isinstance(it, dict):
        continue
    rel = str(it.get('rel') or '').replace('\\\\', '/')
    if not rel or rel.startswith('/') or '..' in rel.split('/'):
        continue
    try:
        raw = base64.b64decode(it.get('data_b64') or '')
    except Exception:
        continue
    target = cert_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    if rel.endswith('.key'):
        try: os.chmod(target, 0o600)
        except OSError: pass
    n_certs += 1
# DoH / Pi-hole files
doh_dir = Path(os.environ.get('L2XPANEL_DOH_DIR', '/opt/l2xpanel/doh'))
n_doh = 0
for it in snap.get('doh_bundle') or []:
    if not isinstance(it, dict):
        continue
    rel = str(it.get('rel') or '').replace('\\\\', '/')
    if not rel or rel.startswith('/') or '..' in rel.split('/'):
        continue
    try:
        raw = base64.b64decode(it.get('data_b64') or '')
    except Exception:
        continue
    target = doh_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    if rel.endswith('.env'):
        try: os.chmod(target, 0o600)
        except OSError: pass
    n_doh += 1
if n_doh and (doh_dir / 'docker-compose.yml').is_file():
    for cmd in (
        ['docker', 'compose', '-f', str(doh_dir / 'docker-compose.yml'), 'up', '-d', '--force-recreate'],
        ['docker-compose', '-f', str(doh_dir / 'docker-compose.yml'), 'up', '-d', '--force-recreate'],
    ):
        try:
            r = subprocess.run(cmd, cwd=str(doh_dir), capture_output=True, text=True, timeout=180)
            if r.returncode == 0:
                break
        except Exception:
            pass
print('promoted', 'custom', len(store.get('outbounds_custom') or []),
      'certs', n_certs, 'doh_files', n_doh, 'doh_enabled', bool((store.get('settings') or {}).get('doh', {}).get('enabled')))
"""
        with sftp.file("/tmp/l2x_promote.py", "w") as f:
            f.write(promote_py)
        sftp.close()
        r = _ssh_run(
            client,
            "set -a; . /etc/l2xpanel/panel.env; set +a; "
            "_slot=$(tr -d '[:space:]' </etc/l2xpanel/panel_slot 2>/dev/null || echo live); "
            "case $_slot in next) _unit=l2xpanel-next; _port=8091;; *) _unit=l2xpanel; _port=8090;; esac; "
            "cd /opt/l2xpanel; .venv/bin/python /tmp/l2x_promote.py; "
            "systemctl restart $_unit; "
            "for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; "
            "  curl -sf http://127.0.0.1:$_port/health >/dev/null && break; done; "
            "curl -s http://127.0.0.1:$_port/health; echo; "
            "rm -f /tmp/l2x_promote.py /tmp/l2x_promote.json",
            timeout=300,
        )
        log.append(r["stdout"][-800:])
        out = r.get("stdout") or ""
        health_ok = '"status"' in out and "ok" in out
        ok = bool(r.get("ok")) and "promoted" in out and health_ok
        return {"ok": ok, "log": "\n".join(log), "error": "" if ok else (r.get("stderr") or "promote failed")}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "log": "\n".join(log)}
    finally:
        try:
            client.close()
        except Exception:
            pass

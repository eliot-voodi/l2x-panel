"""Zvire / Yandex CDN — VLESS XHTTP packet-up (central settings + apply)."""
from __future__ import annotations

import json
import subprocess
import urllib.request
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Published defaults use the example.com zone. Live hosts stay in the server store.
EXAMPLE_ORIGIN = "origin.example.com"
EXAMPLE_CDN = "cdn.example.com"
# Hosts that shipped as defaults in v2.8.48; assembled so the live zone is not a repo literal.
_LEGACY_ZONE = ".".join(("zvire", "cc"))
_PUBLISHED_ORIGIN = "origin." + _LEGACY_ZONE
_PUBLISHED_CDN = "cdn." + _LEGACY_ZONE

DEFAULT_EXTRA: dict[str, Any] = {
    "scMaxBufferedPosts": 30,
    "xPaddingBytes": "100-1000",
    "xPaddingObfsMode": True,
    "xPaddingKey": "_ts",
    "xPaddingHeader": "X-Cache-Status",
    "xPaddingPlacement": "queryInHeader",
    "xPaddingMethod": "tokenish",
    "sessionPlacement": "header",
    "sessionKey": "X-Visitor-Id",
    "sessionIDKey": "X-Visitor-Id",
    "sessionIDPlacement": "header",
    "seqPlacement": "query",
    "seqKey": "chunk",
    "uplinkHTTPMethod": "GET",
    "uplinkDataPlacement": "header",
    "uplinkDataKey": "X-Media-Data",
    "serverMaxHeaderBytes": 65536,
}


def default_settings() -> dict[str, Any]:
    return {
        "enabled": False,
        "origin_domain": EXAMPLE_ORIGIN,
        "cdn_domain": EXAMPLE_CDN,
        "inbound_tag": "cdn-xhttp-zvire",
        "inbound_remark": "zvire CDN XHTTP",
        "path": "/video/download",
        "port": 9001,
        "fingerprint": "firefox",
        "alpn": "h2",
        "extra": deepcopy(DEFAULT_EXTRA),
        "external_proxies_text": f"{EXAMPLE_CDN}|443|CDN\n{EXAMPLE_ORIGIN}|443|ORIGIN",
        "sub_use_origin": True,
        "hide_unhealthy_sub": False,
        "happ_sub_format": "json",
        "operators_enabled": True,
        "operators_title": "Все операторы",
        "operators_use_bs_prefix": False,
        "operators_simple_names": True,
        "bs_group_prefix": "БС",
        "operators_hide_standalone_cdn": True,
        "operators_hide_global_auto": False,
        "cdn_chain_exit": True,
        "cdn_profile_use_chain": True,
        "cdn_exit_remarks_text": "# по строке — подстрока в remark ноды для выхода через CDN\n# пусто = все ноды из AUTO\nnode-a.example.com\nnode-b.example.com",
        "operators_require_bs_group": True,
        "bs_group_id": "",
        "bs_profiles": ["main", "auto", "cdn"],
        "bs_profile_main": True,
        "bs_profile_auto": True,
        "bs_profile_cdn": True,
        "bs_exclusive_sub": True,
        # True = exclusive sub только если у клиента одна группа «БС»
        "sub_announce": (
            "Zvire: профиль «Все операторы» — сначала AUTO, при недоступности CDN. CDN с зарубежным выходом — внутри группы."
        ),
        "last_check_at": "",
        "last_origin_code": 0,
        "last_cdn_code": 0,
        "last_e2e_ip": "",
        "last_error": "",
        "patches_ok": {"front_packet_up": False, "nodes_cdn_remap": False},
    }


def ensure_settings(store: dict) -> dict:
    s = store.setdefault("settings", {})
    z = s.setdefault("zvire_cdn", {})
    if not isinstance(z, dict):
        z = {}
        s["zvire_cdn"] = z
    base = default_settings()
    for k, v in base.items():
        if k not in z:
            z[k] = deepcopy(v) if isinstance(v, (dict, list)) else v
    if isinstance(z.get("extra"), str):
        try:
            z["extra"] = json.loads(z["extra"])
        except Exception:
            z["extra"] = deepcopy(DEFAULT_EXTRA)
    migrate_published_hosts(store, z)
    return z


def _cdn_zone(host: str) -> str:
    parts = [p for p in str(host or "").strip().lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return ""


def _host_in_cdn_zone(host: str, origin: str, cdn: str) -> bool:
    hs = str(host or "").strip().lower()
    if not hs:
        return False
    for dom in (origin, cdn):
        d = str(dom or "").strip().lower()
        if not d:
            continue
        if hs == d:
            return True
        zone = _cdn_zone(d)
        if zone and (hs == zone or hs.endswith("." + zone)):
            return True
    return False


def _live_cdn_configured(store: dict, origin: str, cdn: str) -> bool:
    """True when this server already serves the CDN hosts (do not rewrite its store)."""
    panel = ((store.get("settings") or {}).get("panel") or {})
    hosts = [str(panel.get("public_host") or "").strip().lower()]
    hosts.extend(str(h).strip().lower() for h in (panel.get("extra_hosts") or []))
    if any(_host_in_cdn_zone(h, origin, cdn) for h in hosts if h):
        return True
    tag = str(((store.get("settings") or {}).get("zvire_cdn") or {}).get("inbound_tag") or "cdn-xhttp-zvire")
    for ib in store.get("inbounds") or []:
        if not isinstance(ib, dict) or str(ib.get("tag") or "") != tag:
            continue
        share = str(ib.get("share_host") or "").strip().lower()
        if share and _host_in_cdn_zone(share, origin, cdn):
            return True
    return False


def migrate_published_hosts(store: dict, z: dict | None = None) -> bool:
    """Replace leaked v2.8.48 CDN hosts with example.com unless this server uses them."""
    s = store.setdefault("settings", {})
    z = z if isinstance(z, dict) else s.get("zvire_cdn")
    if not isinstance(z, dict):
        return False
    origin = str(z.get("origin_domain") or "").strip().lower()
    cdn = str(z.get("cdn_domain") or "").strip().lower()
    leaked = origin in (_PUBLISHED_ORIGIN, "") and cdn in (_PUBLISHED_CDN, "")
    leaked = leaked or origin == _PUBLISHED_ORIGIN or cdn == _PUBLISHED_CDN
    proxies = str(z.get("external_proxies_text") or "")
    if _PUBLISHED_ORIGIN in proxies or _PUBLISHED_CDN in proxies:
        leaked = True
    if not leaked:
        return False
    if _live_cdn_configured(store, _PUBLISHED_ORIGIN, _PUBLISHED_CDN):
        return False
    z["origin_domain"] = EXAMPLE_ORIGIN
    z["cdn_domain"] = EXAMPLE_CDN
    z["external_proxies_text"] = f"{EXAMPLE_CDN}|443|CDN\n{EXAMPLE_ORIGIN}|443|ORIGIN"
    z["enabled"] = False
    panel = s.setdefault("panel", {})
    extra = []
    for h in panel.get("extra_hosts") or []:
        hs = str(h).strip().lower()
        if hs and not _host_in_cdn_zone(hs, _PUBLISHED_ORIGIN, _PUBLISHED_CDN):
            extra.append(hs)
    panel["extra_hosts"] = extra
    sub = s.setdefault("sub", {})
    if str(sub.get("domain") or "").strip().lower() in (_PUBLISHED_ORIGIN, _PUBLISHED_CDN):
        sub["domain"] = ""
    return True


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_extra(extra: Any) -> dict:
    if isinstance(extra, dict):
        return extra
    if isinstance(extra, str) and extra.strip():
        return json.loads(extra)
    return deepcopy(DEFAULT_EXTRA)


def parse_external_proxies_text(text: str) -> list[dict]:
    out: list[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if not parts[0]:
            continue
        addr = parts[0]
        port = 443
        remark = ""
        if len(parts) > 1 and parts[1].isdigit():
            port = int(parts[1])
        if len(parts) > 2:
            remark = parts[2]
        elif len(parts) == 2 and not parts[1].isdigit():
            remark = parts[1]
        out.append(
            {
                "address": addr,
                "port": port,
                "force_tls": "same",
                "remark": remark or addr.split(".")[0].upper(),
            }
        )
    return out


def format_external_proxies_text(proxies: list[dict] | None) -> str:
    lines: list[str] = []
    for ep in proxies or []:
        if not isinstance(ep, dict):
            continue
        addr = str(ep.get("address") or "").strip()
        if not addr:
            continue
        port = int(ep.get("port") or 443)
        remark = str(ep.get("remark") or "").strip()
        lines.append(f"{addr}|{port}|{remark}" if remark else f"{addr}|{port}")
    return "\n".join(lines)


def sync_from_inbound(store: dict) -> dict:
    """Pull live inbound + panel/sub fields into zvire_cdn settings."""
    z = ensure_settings(store)
    tag = str(z.get("inbound_tag") or "cdn-xhttp-zvire")
    ib = next((x for x in (store.get("inbounds") or []) if x.get("tag") == tag), None)
    if ib:
        xh = (ib.get("stream") or {}).get("xhttp") or {}
        z["path"] = xh.get("path") or z["path"]
        z["port"] = int(ib.get("port") or z["port"])
        z["share_origin"] = ib.get("share_host") or z.get("origin_domain")
        if ib.get("share_host"):
            z["origin_domain"] = str(ib["share_host"]).split(":")[0]
        z["extra"] = parse_extra(xh.get("extra")) if xh.get("extra") else {
            k: xh[k] for k in xh if k not in ("path", "host", "mode", "headers", "xmux")
        }
        z["external_proxies_text"] = format_external_proxies_text(ib.get("external_proxies"))
    panel = (store.get("settings") or {}).get("panel") or {}
    extras = panel.get("extra_hosts") or []
    for host in extras:
        h = str(host).strip().lower()
        if h.startswith("cdn."):
            z["cdn_domain"] = h
        elif h.startswith("origin."):
            z["origin_domain"] = h
    sub = (store.get("settings") or {}).get("sub") or {}
    if sub.get("domain"):
        z["origin_domain"] = str(sub["domain"]).split(":")[0]
    z["hide_unhealthy_sub"] = not bool(sub.get("hide_unhealthy", True))
    return z


def _find_or_create_inbound(store: dict, tag: str) -> dict:
    inbounds = store.setdefault("inbounds", [])
    for ib in inbounds:
        if ib.get("tag") == tag:
            return ib
    import uuid

    nid = f"ib_{uuid.uuid4().hex[:12]}"
    ib = {
        "id": nid,
        "tag": tag,
        "remark": "zvire CDN XHTTP",
        "enabled": True,
        "protocol": "vless",
        "listen": "127.0.0.1",
        "port": 9001,
        "share_host": "",
        "external_proxies": [],
        "settings": {"clients": [], "decryption": "none"},
        "stream": {
            "network": "xhttp",
            "security": "none",
            "fingerprint": "firefox",
            "xhttp": {"path": "/video/download", "mode": "packet-up", "extra": deepcopy(DEFAULT_EXTRA)},
        },
        "sniffing": {"enabled": True},
    }
    inbounds.append(ib)
    return ib


def client_in_bs_group(store: dict, client: dict) -> bool:
    """Клиент в группе БС (по имени или bs_group_id)."""
    try:
        import xray_runtime as xray
    except Exception:
        return False
    z = ensure_settings(store)
    cfg_gid = str(z.get("bs_group_id") or "").strip()
    for gid in xray.client_group_ids(client):
        g = xray.get_group(store, gid)
        if not isinstance(g, dict):
            continue
        if str(g.get("name") or "").strip() == "БС" or g.get("zvire_bs_group"):
            return True
        if cfg_gid and str(g.get("id") or "") == cfg_gid:
            return True
    if cfg_gid and cfg_gid in xray.client_group_ids(client):
        return True
    return False


def client_needs_zvire_inbound(store: dict, client: dict) -> bool:
    if not client_in_bs_group(store, client):
        return False
    if not ensure_settings(store).get("enabled", True):
        return False
    return True


def zvire_inbound_tag(store: dict) -> str:
    return str(ensure_settings(store).get("inbound_tag") or "cdn-xhttp-zvire").strip().lower()


def _client_stub(group_ids: list[str]) -> dict:
    gids = [str(x or "").strip() for x in (group_ids or []) if str(x or "").strip()]
    return {"group_ids": gids, "group_id": gids[0] if gids else ""}


def zvire_inbound_membership_changed(store: dict, prev_gids: list[str], new_gids: list[str]) -> bool:
    """True если после смены групп клиенту нужен/не нужен Zvire inbound (не только hot-sync)."""
    prev = _client_stub(prev_gids)
    new = _client_stub(new_gids)
    return client_needs_zvire_inbound(store, prev) != client_needs_zvire_inbound(store, new)


def reconcile_client_bs(store: dict, client: dict) -> None:
    """Клиент уже в группе БС — подтянуть bs_group_id и профили из его группы в settings."""
    try:
        import xray_runtime as xray
    except Exception:
        return
    z = ensure_settings(store)
    for gid in xray.client_group_ids(client):
        g = xray.get_group(store, gid)
        if not isinstance(g, dict):
            continue
        if not (g.get("zvire_bs_group") or str(g.get("name") or "").strip() == "БС"):
            continue
        z["bs_group_id"] = str(g.get("id") or "")
        prof = [str(x) for x in (g.get("zvire_bs_profiles") or []) if str(x)]
        if prof:
            z["bs_profiles"] = prof
            z["bs_profile_main"] = "main" in prof
            z["bs_profile_auto"] = "auto" in prof
            z["bs_profile_cdn"] = "cdn" in prof
        return


def client_bs_group(store: dict, client: dict) -> dict | None:
    """Группа БС клиента (zvire_bs_group или имя «БС»)."""
    try:
        import xray_runtime as xray
    except Exception:
        return None
    z = ensure_settings(store)
    cfg_gid = str(z.get("bs_group_id") or "").strip()
    found: dict | None = None
    for gid in xray.client_group_ids(client):
        g = xray.get_group(store, gid)
        if not isinstance(g, dict):
            continue
        if g.get("zvire_bs_group") or str(g.get("name") or "").strip() == "БС":
            found = g
            if cfg_gid and str(g.get("id") or "") == cfg_gid:
                return g
    return found


def ensure_bs_group(store: dict, z: dict | None = None) -> dict:
    """L2X group «БС»: у клиентов в группе в подписке профили Zvire."""
    z = z or ensure_settings(store)
    try:
        import xray_runtime as xray
    except Exception:
        return {}
    groups = xray.ensure_groups(store)
    g = None
    gid = str(z.get("bs_group_id") or "").strip()
    if gid:
        g = xray.get_group(store, gid)
    if not g:
        g = next((x for x in groups if str(x.get("name") or "").strip() == "БС"), None)
    if not g:
        import uuid

        g = {
            "id": f"g_{uuid.uuid4().hex[:12]}",
            "name": "БС",
            "comment": "Zvire: профили «Все операторы»",
            "sub_json_auto": False,
            "core_mode": "all",
            "cores": [],
            "inbounds": [],
            "ib_mode": "all",
            "zvire_bs_group": True,
            "zvire_bs_profiles": [],
        }
        groups.append(g)
    g["name"] = "БС"
    g["zvire_bs_group"] = True
    g["sub_json_auto"] = False
    g["core_mode"] = "all"
    g["cores"] = []
    g["inbounds"] = []
    g["ib_mode"] = "all"
    prof: list[str] = []
    if z.get("bs_profile_main", True):
        prof.append("main")
    if z.get("bs_profile_auto", True):
        prof.append("auto")
    if z.get("bs_profile_cdn", True):
        prof.append("cdn")
    g["zvire_bs_profiles"] = prof
    z["bs_profiles"] = list(prof)
    z["bs_group_id"] = str(g.get("id") or "")
    return g


def apply_to_store(store: dict) -> None:
    z = ensure_settings(store)
    origin = str(z.get("origin_domain") or EXAMPLE_ORIGIN).strip().lower()
    cdn = str(z.get("cdn_domain") or EXAMPLE_CDN).strip().lower()
    tag = str(z.get("inbound_tag") or "cdn-xhttp-zvire")
    path = str(z.get("path") or "/video/download").strip() or "/video/download"
    port = int(z.get("port") or 9001)
    extra = parse_extra(z.get("extra"))
    proxies = parse_external_proxies_text(str(z.get("external_proxies_text") or ""))

    ib = _find_or_create_inbound(store, tag)
    ib["enabled"] = bool(z.get("enabled", True))
    ib["remark"] = str(z.get("inbound_remark") or ib.get("remark") or "zvire CDN XHTTP")
    ib["listen"] = "127.0.0.1"
    ib["port"] = port
    ib["share_host"] = origin
    ib["external_proxies"] = proxies
    stream = ib.setdefault("stream", {})
    stream["network"] = "xhttp"
    stream.setdefault("security", "none")
    stream["fingerprint"] = str(z.get("fingerprint") or "firefox")
    xh = stream.setdefault("xhttp", {})
    xh["path"] = path
    xh["mode"] = "packet-up"
    # L2X store must not keep extra as a dict (str(dict) breaks xray). Flatten into xhttp fields.
    for k, v in extra.items():
        if k in ("path", "mode"):
            continue
        xh[k] = v
    xh.pop("extra", None)

    panel = store.setdefault("settings", {}).setdefault("panel", {})
    hosts = [origin, cdn]
    for h in panel.get("extra_hosts") or []:
        hs = str(h).strip().lower()
        if hs and hs not in hosts and not _host_in_cdn_zone(hs, origin, cdn):
            hosts.append(hs)
    panel["extra_hosts"] = hosts

    sub = store.setdefault("settings", {}).setdefault("sub", {})
    if z.get("sub_use_origin", True):
        sub["domain"] = origin
    sub["hide_unhealthy"] = not bool(z.get("hide_unhealthy_sub", False))
    ann = str(z.get("sub_announce") or "").strip()
    if ann:
        sub["announce"] = ann
    ensure_bs_group(store, z)


def patch_status() -> dict[str, bool]:
    front_ok = False
    nodes_ok = False
    try:
        t = Path("/opt/l2xpanel-next/front.py").read_text(encoding="utf-8")
        front_ok = "l2x_xhttp_packet_up_http" in t and "packet-up" in t
    except Exception:
        pass
    try:
        t = Path("/opt/l2xpanel-next/nodes.py").read_text(encoding="utf-8")
        nodes_ok = "CDN / edge aliases" in t or "must not become the origin dial host" in t
    except Exception:
        pass
    return {"front_packet_up": front_ok, "nodes_cdn_remap": nodes_ok}


def http_probe(url: str, timeout: float = 12.0) -> int:
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "l2xpanel-zvire/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as e:
        return int(e.code)
    except Exception:
        return 0


def run_health_check(z: dict) -> dict[str, Any]:
    origin = str(z.get("origin_domain") or EXAMPLE_ORIGIN)
    cdn = str(z.get("cdn_domain") or EXAMPLE_CDN)
    path = str(z.get("path") or "/video/download").rstrip("/")
    url_o = f"https://{origin}{path}"
    url_c = f"https://{cdn}{path}"
    z["last_origin_code"] = http_probe(url_o)
    z["last_cdn_code"] = http_probe(url_c)
    z["last_check_at"] = _now_iso()
    z["last_error"] = ""
    # 400 on bare GET is expected (Xray alive)
    if z["last_origin_code"] not in (400, 404, 200) and z["last_origin_code"] == 0:
        z["last_error"] = f"origin unreachable ({url_o})"
    if z["last_cdn_code"] not in (400, 404, 200) and z["last_cdn_code"] == 0:
        z["last_error"] = (z.get("last_error") or "") + f" cdn unreachable ({url_c})"
    z["patches_ok"] = patch_status()
    return z


def apply_runtime(store: dict, data_dir: Path) -> dict[str, Any]:
    import cores as cores_mod
    import front
    import sub_cache
    import xray_runtime as xray

    apply_to_store(store)
    try:
        runtime = cores_mod.store_view_for_master(store)
    except Exception:
        runtime = store
    xray.ensure_inbounds(runtime)
    staged = front.stage(runtime)
    if not staged.get("ok"):
        raise RuntimeError(staged.get("error") or "nginx stage failed")
    result = xray.apply_config(runtime)
    if not result.get("ok"):
        front.rollback(staged)
        raise RuntimeError(result.get("error") or "xray apply failed")
    fr = front.commit(staged)
    if not fr.get("ok"):
        raise RuntimeError(fr.get("error") or "front commit failed")
    sub_cache.bump_structure(data_dir)
    return {"ok": True, "xray": result, "front": fr}


def public_view(z: dict) -> dict:
    out = dict(z)
    ex = out.get("extra")
    if isinstance(ex, dict):
        out["extra_json"] = json.dumps(ex, ensure_ascii=False, indent=2)
    else:
        out["extra_json"] = json.dumps(DEFAULT_EXTRA, ensure_ascii=False, indent=2)
    out["patches_ok"] = patch_status()
    return out
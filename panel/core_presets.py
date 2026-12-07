"""Core protocol presets (vpn-panel style) → L2X inbound slices + nginx front.

Presets are the primary way to configure inbounds on a core. Generated inbounds
are tagged with ``_preset``; other inbounds are treated as legacy.
"""
from __future__ import annotations

import copy
import secrets
from typing import Any

import protocols as P

PRESET_KEYS = ("reality-tcp", "reality-grpc", "reality-xhttp", "grpc", "ws", "xhttp")

PRESET_META: dict[str, dict[str, Any]] = {
    "reality-tcp": {
        "title": "VLESS + Reality + TCP (Vision)",
        "default_port": 8444,
        "front": "sni",
    },
    "reality-grpc": {
        "title": "VLESS + Reality + gRPC",
        "default_port": 4443,
        "front": "sni",
    },
    "reality-xhttp": {
        "title": "VLESS + Reality + XHTTP",
        "default_port": 8445,
        "front": "sni",
    },
    "grpc": {
        "title": "VLESS + gRPC + TLS (nginx path или direct)",
        "default_port": 8443,
        "front": "http",
    },
    "ws": {
        "title": "VLESS + WebSocket + TLS (nginx path или direct)",
        "default_port": 2053,
        "front": "http",
    },
    "xhttp": {
        "title": "VLESS + XHTTP + TLS (nginx path или direct)",
        "default_port": 2083,
        "front": "http",
    },
}

FP_OPTIONS = [
    "firefox", "chrome", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized",
]


def default_preset_fields(key: str) -> dict[str, Any]:
    meta = PRESET_META[key]
    base = {
        "port": int(meta["default_port"]),
        "direct": False,
        "fp": "firefox",
        "remark": meta["title"],
        "enabled": True,
    }
    if key.startswith("reality"):
        base.update({
            "sni": "www.cloudflare.com",
            "dest": "www.cloudflare.com:443",
            "short_id": secrets.token_hex(8),
            "private_key": "",
            "public_key": "",
        })
    if key == "reality-grpc" or key == "grpc":
        base["grpc_service"] = "grpc" + secrets.token_hex(3)
    if key == "ws":
        base["ws_path"] = "/ws" + secrets.token_hex(3)
    if key in ("xhttp", "reality-xhttp"):
        base["xhttp_path"] = "/xh" + secrets.token_hex(3)
        base["xhttp_mode"] = "auto"
    if key in ("grpc", "ws", "xhttp"):
        # Empty = use node public domain as TLS SNI (must match the cert).
        # Do NOT default to www.cloudflare.com — that is Reality dest mimicry only.
        base["sni_tls"] = ""
    return base


def default_protocol_presets() -> dict[str, Any]:
    return {
        "enabled": ["reality-tcp"],
        "reality-tcp": default_preset_fields("reality-tcp"),
        "reality-grpc": default_preset_fields("reality-grpc"),
        "reality-xhttp": default_preset_fields("reality-xhttp"),
        "grpc": default_preset_fields("grpc"),
        "ws": default_preset_fields("ws"),
        "xhttp": default_preset_fields("xhttp"),
    }


def ensure_protocol_presets(core: dict) -> dict:
    """Ensure core has protocol_presets; do not invent if legacy inbounds exist without presets."""
    pp = core.get("protocol_presets")
    if isinstance(pp, dict) and isinstance(pp.get("enabled"), list):
        out = default_protocol_presets()
        out["enabled"] = [k for k in pp.get("enabled") or [] if k in PRESET_KEYS]
        for key in PRESET_KEYS:
            cur = pp.get(key) if isinstance(pp.get(key), dict) else {}
            merged = default_preset_fields(key)
            merged.update({k: v for k, v in cur.items() if v is not None and v != ""})
            # Migrate bad TLS SNI left from early presets (Reality mimic host).
            if key in ("grpc", "ws", "xhttp"):
                sni_tls = str(merged.get("sni_tls") or "").strip().lower().rstrip(".")
                if sni_tls in ("www.cloudflare.com", "cloudflare.com") or sni_tls.endswith(".cloudflare.com"):
                    merged["sni_tls"] = ""
            out[key] = merged
        core["protocol_presets"] = out
        return out
    # Fresh empty presets container — caller may still keep legacy inbounds
    core.setdefault("protocol_presets", default_protocol_presets())
    return core["protocol_presets"]


def parse_presets_from_form(form) -> dict[str, Any]:
    """Build protocol_presets from HTML form fields (core panel)."""
    enabled = [k for k in form.getlist("preset_enabled") if k in PRESET_KEYS]
    if not enabled:
        # checkbox omitted → keep at least one if any ports posted
        for k in PRESET_KEYS:
            if str(form.get(f"preset_{k}_on") or "") in ("1", "true", "on"):
                enabled.append(k)
    out = default_protocol_presets()
    out["enabled"] = enabled or ["reality-tcp"]

    def _int(name: str, default: int) -> int:
        try:
            return max(1, min(65535, int(form.get(name) or default)))
        except (TypeError, ValueError):
            return default

    for key in PRESET_KEYS:
        fields = default_preset_fields(key)
        prefix = f"preset_{key}_"
        fields["port"] = _int(prefix + "port", fields["port"])
        fields["direct"] = str(form.get(prefix + "direct") or "") in ("1", "true", "on")
        fp = str(form.get(prefix + "fp") or fields["fp"]).strip()
        fields["fp"] = fp if fp in FP_OPTIONS else "firefox"
        fields["remark"] = str(form.get(prefix + "remark") or fields["remark"]).strip()[:80]
        if key.startswith("reality"):
            fields["sni"] = str(form.get(prefix + "sni") or fields["sni"]).strip().lower().rstrip(".")
            dest = str(form.get(prefix + "dest") or "").strip()
            if not dest:
                dest = f"{fields['sni']}:443"
            fields["dest"] = dest
            sid = str(form.get(prefix + "short_id") or fields["short_id"]).strip().lower()
            if sid and len(sid) % 2 == 0 and all(c in "0123456789abcdef" for c in sid):
                fields["short_id"] = sid
            fields["private_key"] = str(form.get(prefix + "private_key") or "").strip()
            fields["public_key"] = str(form.get(prefix + "public_key") or "").strip()
        if key in ("reality-grpc", "grpc"):
            svc = str(form.get(prefix + "grpc_service") or fields.get("grpc_service") or "grpc").strip()
            fields["grpc_service"] = svc or "grpc"
        if key == "ws":
            path = str(form.get(prefix + "ws_path") or fields.get("ws_path") or "/ws").strip()
            if not path.startswith("/"):
                path = "/" + path
            fields["ws_path"] = path
        if key in ("xhttp", "reality-xhttp"):
            path = str(form.get(prefix + "xhttp_path") or fields.get("xhttp_path") or "/xh").strip()
            if not path.startswith("/"):
                path = "/" + path
            fields["xhttp_path"] = path
            mode = str(form.get(prefix + "xhttp_mode") or fields.get("xhttp_mode") or "auto").strip().lower()
            if mode not in ("auto", "packet-up", "stream-up", "stream-one"):
                mode = "auto"
            fields["xhttp_mode"] = mode
        if key in ("grpc", "ws", "xhttp"):
            fields["sni_tls"] = str(form.get(prefix + "sni_tls") or fields.get("sni_tls") or "").strip().lower().rstrip(".")
        out[key] = fields
    return out


def _ensure_reality_keys(fields: dict) -> None:
    if fields.get("private_key") and fields.get("public_key"):
        return
    try:
        import xray_runtime as xray
        keys = xray.generate_reality_keys()
        if keys.get("ok"):
            fields["private_key"] = keys.get("private_key") or fields.get("private_key") or ""
            fields["public_key"] = keys.get("public_key") or fields.get("public_key") or ""
    except Exception:
        pass


def build_inbound_from_preset(key: str, fields: dict, *, ib_id: int = 0) -> dict:
    """Materialize one L2X inbound from a preset key + fields."""
    if key not in PRESET_KEYS:
        raise ValueError(f"unknown preset: {key}")
    fields = {**default_preset_fields(key), **(fields or {})}
    tag = f"preset-{key}"
    port = int(fields.get("port") or PRESET_META[key]["default_port"])
    direct = bool(fields.get("direct"))
    fp = str(fields.get("fp") or "firefox")
    ib = P.default_inbound("vless", port, tag)
    ib["id"] = ib_id
    ib["tag"] = tag
    ib["remark"] = str(fields.get("remark") or PRESET_META[key]["title"])[:80]
    ib["enabled"] = fields.get("enabled", True) is not False
    ib["direct"] = direct
    ib["listen"] = P.inbound_listen(ib)
    ib["_preset"] = key
    st = ib["stream"]
    st["fingerprint"] = fp

    if key == "reality-tcp":
        _ensure_reality_keys(fields)
        st["network"] = "raw"
        st["security"] = "reality"
        r = st["reality"]
        r["dest"] = str(fields.get("dest") or "www.cloudflare.com:443")
        sni = str(fields.get("sni") or "www.cloudflare.com")
        r["server_names"] = [sni]
        r["private_key"] = fields.get("private_key") or ""
        r["public_key"] = fields.get("public_key") or ""
        r["short_ids"] = [str(fields.get("short_id") or secrets.token_hex(8))]
        r["fingerprint"] = fp
        ib["settings"]["flow"] = "xtls-rprx-vision"
        st["raw"]["header"] = "none"
    elif key == "reality-grpc":
        _ensure_reality_keys(fields)
        st["network"] = "grpc"
        st["security"] = "reality"
        r = st["reality"]
        r["dest"] = str(fields.get("dest") or "www.cloudflare.com:443")
        sni = str(fields.get("sni") or "www.cloudflare.com")
        r["server_names"] = [sni]
        r["private_key"] = fields.get("private_key") or ""
        r["public_key"] = fields.get("public_key") or ""
        r["short_ids"] = [str(fields.get("short_id") or secrets.token_hex(8))]
        r["fingerprint"] = fp
        st["grpc"]["service_name"] = str(fields.get("grpc_service") or "grpc")
        st["grpc"]["multi_mode"] = True
        ib["settings"]["flow"] = ""
    elif key == "grpc":
        st["network"] = "grpc"
        st["grpc"]["service_name"] = str(fields.get("grpc_service") or "grpc")
        st["grpc"]["multi_mode"] = True
        if direct:
            # Public port with TLS terminated by Xray (certs filled by runtime/share host)
            st["security"] = "tls"
            sni_tls = str(fields.get("sni_tls") or "").strip()
            if sni_tls.lower().rstrip(".") in ("www.cloudflare.com", "cloudflare.com") or sni_tls.lower().endswith(".cloudflare.com"):
                sni_tls = ""
            st["tls"]["server_name"] = sni_tls
            st["tls"]["alpn"] = ["h2"]
            st["tls"]["fingerprint"] = fp
        else:
            # nginx :443 terminates TLS → path to plain gRPC
            st["security"] = "none"
        ib["settings"]["flow"] = ""
    elif key == "ws":
        st["network"] = "ws"
        st["ws"]["path"] = str(fields.get("ws_path") or "/ws")
        if direct:
            st["security"] = "tls"
            sni_tls = str(fields.get("sni_tls") or "").strip()
            if sni_tls.lower().rstrip(".") in ("www.cloudflare.com", "cloudflare.com") or sni_tls.lower().endswith(".cloudflare.com"):
                sni_tls = ""
            st["tls"]["server_name"] = sni_tls
            st["tls"]["alpn"] = ["http/1.1"]
            st["tls"]["fingerprint"] = fp
        else:
            st["security"] = "none"
        ib["settings"]["flow"] = ""
    elif key == "reality-xhttp":
        _ensure_reality_keys(fields)
        st["network"] = "xhttp"
        st["security"] = "reality"
        r = st["reality"]
        r["dest"] = str(fields.get("dest") or "www.cloudflare.com:443")
        sni = str(fields.get("sni") or "www.cloudflare.com")
        r["server_names"] = [sni]
        r["private_key"] = fields.get("private_key") or ""
        r["public_key"] = fields.get("public_key") or ""
        r["short_ids"] = [str(fields.get("short_id") or secrets.token_hex(8))]
        r["fingerprint"] = fp
        st["xhttp"]["path"] = str(fields.get("xhttp_path") or "/xh")
        st["xhttp"]["mode"] = str(fields.get("xhttp_mode") or "auto")
        ib["settings"]["flow"] = ""
    elif key == "xhttp":
        st["network"] = "xhttp"
        st["xhttp"]["path"] = str(fields.get("xhttp_path") or "/xh")
        st["xhttp"]["mode"] = str(fields.get("xhttp_mode") or "auto")
        if direct:
            st["security"] = "tls"
            sni_tls = str(fields.get("sni_tls") or "").strip()
            if sni_tls.lower().rstrip(".") in ("www.cloudflare.com", "cloudflare.com") or sni_tls.lower().endswith(".cloudflare.com"):
                sni_tls = ""
            st["tls"]["server_name"] = sni_tls
            st["tls"]["alpn"] = ["h2", "http/1.1"]
            st["tls"]["fingerprint"] = fp
        else:
            # nginx :443 terminates TLS → path to plain xhttp
            st["security"] = "none"
        ib["settings"]["flow"] = ""
    return ib


def sanitize_reality_preset_fields(
    fields: dict,
    *,
    forbidden_hosts: set[str] | None = None,
    used_snis: set[str] | None = None,
) -> str | None:
    """Reset Reality SNI/dest away from panel/node domains. Returns note or None."""
    if not isinstance(fields, dict):
        return None
    forbidden = {str(h).strip().lower().rstrip(".") for h in (forbidden_hosts or set()) if str(h or "").strip()}
    used = {str(s).strip().lower().rstrip(".") for s in (used_snis or set()) if str(s or "").strip()}
    sni = str(fields.get("sni") or "").strip().lower().rstrip(".")
    dest_host = str(fields.get("dest") or "").split(":")[0].strip().lower().rstrip(".")
    bad = (sni and sni in forbidden) or (dest_host and dest_host in forbidden)
    if not bad:
        if sni:
            used.add(sni)
            if used_snis is not None:
                used_snis.add(sni)
        return None
    name, dest = P._pick_reality_camouflage(used | forbidden)
    fields["sni"] = name
    fields["dest"] = dest
    if used_snis is not None:
        used_snis.add(name.lower())
    return f"SNI {sni or dest_host} → {name}"


def sync_core_inbounds_from_presets(
    core: dict,
    *,
    forbidden_hosts: set[str] | list[str] | None = None,
) -> list[dict]:
    """Replace ``_preset`` inbounds from protocol_presets; keep legacy inbounds."""
    pp = ensure_protocol_presets(core)
    enabled = [k for k in (pp.get("enabled") or []) if k in PRESET_KEYS]
    existing = [i for i in (core.get("inbounds") or []) if isinstance(i, dict)]
    legacy = [i for i in existing if not i.get("_preset")]
    by_preset = {str(i.get("_preset")): i for i in existing if i.get("_preset")}
    forbidden = {
        str(h).strip().lower().rstrip(".")
        for h in (forbidden_hosts or [])
        if str(h or "").strip()
    }
    used_snis: set[str] = set()

    generated: list[dict] = []
    next_id = 1
    used_ids = {int(i.get("id") or 0) for i in legacy}
    for key in enabled:
        fields = pp.get(key) if isinstance(pp.get(key), dict) else default_preset_fields(key)
        fields = dict(fields)
        if key.startswith("reality") and forbidden:
            sanitize_reality_preset_fields(fields, forbidden_hosts=forbidden, used_snis=used_snis)
        prev = by_preset.get(key)
        ib_id = int(prev.get("id") or 0) if prev else 0
        if ib_id <= 0 or ib_id in used_ids:
            while next_id in used_ids:
                next_id += 1
            ib_id = next_id
            next_id += 1
        used_ids.add(ib_id)
        # Preserve traffic counters from previous generated inbound
        ib = build_inbound_from_preset(key, fields, ib_id=ib_id)
        if prev and isinstance(prev.get("traffic"), dict):
            ib["traffic"] = copy.deepcopy(prev["traffic"])
        # Sanity: generated inbound must map to sni/http/direct via existing front.py
        mismatch = verify_preset_front(ib)
        if mismatch:
            ib["_front_warn"] = mismatch
        generated.append(ib)
        # Write back generated secrets only — never overwrite manual SNI/dest from form.
        if key.startswith("reality"):
            r = (ib.get("stream") or {}).get("reality") or {}
            fields = dict(fields)
            fields["private_key"] = r.get("private_key") or fields.get("private_key") or ""
            fields["public_key"] = r.get("public_key") or fields.get("public_key") or ""
            fields["short_id"] = (r.get("short_ids") or [fields.get("short_id")])[0]
            # sni/dest: keep whatever the admin typed (sanitize already fixed panel-domain)
            pp[key] = fields
            sni = str(fields.get("sni") or "").strip().lower().rstrip(".")
            if sni:
                used_snis.add(sni)

    core["protocol_presets"] = pp
    core["inbounds"] = generated + legacy
    if forbidden:
        notes = P.resolve_reality_sni_conflicts(core["inbounds"], forbidden_hosts=forbidden)
        # Only sync sni/dest back when we had to replace a panel-domain value.
        if notes:
            for ib in core["inbounds"]:
                key = ib.get("_preset")
                if not key or not str(key).startswith("reality"):
                    continue
                if not isinstance(pp.get(key), dict):
                    continue
                tag = str(ib.get("tag") or "")
                if not any(tag and tag in n and "панель/нода" in n for n in notes):
                    continue
                r = ((ib.get("stream") or {}).get("reality") or {})
                names = r.get("server_names") or []
                if names:
                    pp[key]["sni"] = names[0]
                if r.get("dest"):
                    pp[key]["dest"] = r.get("dest")
            core["protocol_presets"] = pp
    return core["inbounds"]


def enabled_preset_keys(core: dict) -> list[str]:
    pp = ensure_protocol_presets(core)
    return [k for k in (pp.get("enabled") or []) if k in PRESET_KEYS]


def preset_keys_present(core: dict) -> set[str]:
    """``_preset`` keys currently materialized as core inbounds."""
    out: set[str] = set()
    for ib in core.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        key = str(ib.get("_preset") or "").strip()
        if key in PRESET_KEYS:
            out.add(key)
    return out


def presets_out_of_sync(core: dict) -> list[str]:
    """Enabled preset keys missing from core.inbounds (the dc/IN failure mode)."""
    have = preset_keys_present(core)
    return [k for k in enabled_preset_keys(core) if k not in have]


def ensure_core_inbounds_synced(core: dict) -> bool:
    """Materialize enabled presets into ``core.inbounds`` when out of sync.

    Returns True when inbounds were rebuilt. Safe to call on every ensure/push:
    no-op when already matched. Prevents shipping empty inbounds to agents while
    protocol_presets.enabled is non-empty (health fails / nginx has no SNI map).
    """
    if not isinstance(core, dict):
        return False
    missing = presets_out_of_sync(core)
    # Also rebuild when stale _preset inbounds exist for disabled keys only if
    # enabled set is non-empty and any enabled key is missing.
    if not missing:
        return False
    sync_core_inbounds_from_presets(core)
    return True


def audit_core_presets(core: dict) -> list[str]:
    """Human-readable structural problems for a core's presets (no network)."""
    problems: list[str] = []
    if not isinstance(core, dict):
        return ["ядро повреждено"]
    missing = presets_out_of_sync(core)
    if missing:
        problems.append(
            "пресеты включены, но inbounds не созданы: " + ", ".join(missing)
        )
    # Duplicate Reality SNI across non-direct presets → nginx map keeps one route
    snis: dict[str, str] = {}
    for ib in core.get("inbounds") or []:
        if not isinstance(ib, dict) or not ib.get("_preset"):
            continue
        share = str(ib.get("share_host") or "").strip().lower().rstrip(".")
        if P.front_mode(ib) == "sni" or str(((ib.get("stream") or {}).get("security") or "")) == "reality":
            r = ((ib.get("stream") or {}).get("reality") or {})
            dest_host = str(r.get("dest") or "").split(":")[0].strip().lower().rstrip(".")
            for sni in r.get("server_names") or []:
                s = str(sni or "").strip().lower().rstrip(".")
                if not s:
                    continue
                # Reality SNI == node/share domain, or SNI not in camouflage pool while
                # dest points at the same host → false-green health, Happ n/a.
                camouflage = {n.lower() for n, _ in P.REALITY_CAMOUFLAGE}
                if (share and s == share) or (s and s == dest_host and s not in camouflage):
                    problems.append(
                        f"{ib.get('tag') or ib.get('_preset')}: Reality SNI={s} совпадает с доменом "
                        f"панели/ноды — нужен mimic (например www.cloudflare.com)"
                    )
                if P.front_mode(ib) != "sni":
                    continue
                prev = snis.get(s)
                tag = str(ib.get("tag") or ib.get("_preset") or "")
                if prev and prev != tag:
                    problems.append(f"SNI {s} занят и {prev}, и {tag}")
                else:
                    snis[s] = tag
        if P.front_mode(ib) == "sni":
            warn = verify_preset_front(ib)
            if warn:
                problems.append(warn)
            if ib.get("_front_warn"):
                problems.append(str(ib.get("_front_warn")))
    # Also scan preset fields (UI) before inbounds exist
    pp = core.get("protocol_presets") if isinstance(core.get("protocol_presets"), dict) else {}
    for key in enabled_preset_keys(core):
        if not key.startswith("reality"):
            continue
        f = pp.get(key) if isinstance(pp.get(key), dict) else {}
        sni = str(f.get("sni") or "").strip().lower().rstrip(".")
        dest_host = str(f.get("dest") or "").split(":")[0].strip().lower().rstrip(".")
        # Heuristic: SNI looks like the panel node hostname (has no common CDN mimic)
        if sni and dest_host and sni == dest_host and not f.get("direct"):
            # dest==sni is OK for Reality (both cloudflare). Only warn when it is NOT a CDN mimic
            # and matches typical node naming — handled via inbound share_host check above.
            pass
    return problems


def is_legacy_inbound(ib: dict) -> bool:
    return isinstance(ib, dict) and not ib.get("_preset")


def presets_summary(core: dict) -> list[str]:
    pp = core.get("protocol_presets") if isinstance(core.get("protocol_presets"), dict) else {}
    return [k for k in (pp.get("enabled") or []) if k in PRESET_KEYS]


def expected_front_mode(key: str, fields: dict | None = None) -> str | None:
    """Map preset → existing front.plan modes: sni / http / None(direct).

    Does not invent new nginx modes — only what ``protocols.front_mode`` already
    understands after ``build_inbound_from_preset``.
    """
    fields = fields or {}
    if fields.get("direct"):
        return None
    meta = PRESET_META.get(key) or {}
    return meta.get("front")  # "sni" | "http"


def verify_preset_front(ib: dict) -> str | None:
    """Return error string if inbound front_mode disagrees with its ``_preset``."""
    key = str(ib.get("_preset") or "")
    if key not in PRESET_KEYS:
        return None
    want = expected_front_mode(key, {"direct": bool(ib.get("direct"))})
    got = P.front_mode(ib)
    if want != got:
        return f"{ib.get('tag')}: front_mode={got!r} expected {want!r} for preset {key}"
    return None


def _probe_host_port(host: str, port: int, sni: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """TCP connect + TLS handshake (vpn-panel style). Does not run full proxy traffic."""
    import socket
    import ssl
    import time

    host = str(host or "").strip()
    port = int(port or 0)
    sni = str(sni or host or "").strip() or host
    out: dict[str, Any] = {
        "host": host, "port": port, "sni": sni,
        "tcp_ms": None, "tls_ms": None, "ok": False, "error": None,
    }
    if not host or port < 1 or port > 65535:
        out["error"] = "нет host/port"
        return out
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            out["tcp_ms"] = round((time.perf_counter() - t0) * 1000)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            t1 = time.perf_counter()
            with ctx.wrap_socket(sock, server_hostname=sni) as _:
                out["tls_ms"] = round((time.perf_counter() - t1) * 1000)
        out["ok"] = out["tcp_ms"] is not None and out["tls_ms"] is not None
    except OSError as exc:
        if out["tcp_ms"] is None:
            out["error"] = "TCP: " + (str(exc) or type(exc).__name__)
        else:
            out["error"] = "TLS: " + (str(exc) or type(exc).__name__)
    except Exception as exc:
        out["error"] = str(exc) or type(exc).__name__
    return out


def check_preset_health(store: dict, core: dict) -> dict[str, Any]:
    """Probe enabled presets from the panel (TCP + TLS), like vpn-panel ``/check``.

    Non-direct presets are published on :443 (nginx); direct presets use their own port.
    Structural issues (presets not materialized, SNI collisions) are reported first so
    operators see why probes would fail before the network check runs.
    """
    # Auto-heal empty inbounds before probing — same path master uses on push.
    try:
        ensure_core_inbounds_synced(core)
    except Exception:
        pass
    structural = audit_core_presets(core)
    pp = ensure_protocol_presets(core)
    enabled = [k for k in (pp.get("enabled") or []) if k in PRESET_KEYS]
    try:
        import front as front_mod
        pub = front_mod.public_domain(store) or ""
    except Exception:
        pub = ""
    try:
        import cores as cores_mod
        nodes = cores_mod.nodes_for_core(store, str(core.get("id") or ""))
    except Exception:
        nodes = []
    hosts: list[str] = []
    for n in nodes:
        if not isinstance(n, dict) or not n.get("enabled", True):
            continue
        try:
            import nodes as nodes_mod
            h = nodes_mod.node_public_domain(n) or str(n.get("domain") or "").strip()
        except Exception:
            h = str(n.get("domain") or "").strip()
        if not h:
            from urllib.parse import urlparse
            h = urlparse(str(n.get("url") or "")).hostname or ""
        if h and h not in hosts:
            hosts.append(h)
    if not hosts and pub:
        hosts = [pub]
    if not hosts:
        return {
            "ok": False,
            "error": "нет хоста для проверки (назначьте ноду ядру или задайте публичный домен)",
            "results": [],
            "xray": None,
            "structural": structural,
        }
    if structural and any("inbounds не созданы" in p for p in structural):
        return {
            "ok": False,
            "error": structural[0],
            "results": [],
            "xray": None,
            "structural": structural,
            "hosts": hosts,
            "hint": "Пресеты включены, но inbounds пустые — сохраните ядро или дождитесь авто-синка, затем Sync ноды.",
        }

    results: list[dict[str, Any]] = []
    for key in enabled:
        fields = pp.get(key) if isinstance(pp.get(key), dict) else default_preset_fields(key)
        direct = bool(fields.get("direct"))
        listen_port = int(fields.get("port") or PRESET_META[key]["default_port"])
        if direct:
            port = listen_port
            if key.startswith("reality"):
                sni = str(fields.get("sni") or pub or "").strip()
            else:
                sni = str(fields.get("sni_tls") or pub or "").strip()
        else:
            port = int(getattr(P, "FRONT_PORT", 443) or 443)
            if key.startswith("reality"):
                sni = str(fields.get("sni") or "").strip()
            else:
                sni = str(fields.get("sni_tls") or pub or "").strip()
        for host in hosts:
            use_sni = sni or host
            pr = _probe_host_port(host, port, use_sni)
            results.append({
                "key": key,
                "title": (PRESET_META.get(key) or {}).get("title") or key,
                "direct": direct,
                "listen_port": listen_port,
                "port": port,
                "host": host,
                "sni": use_sni,
                "ok": bool(pr.get("ok")),
                "tcp_ms": pr.get("tcp_ms"),
                "tls_ms": pr.get("tls_ms"),
                "error": pr.get("error"),
            })

    xray_info = None
    try:
        import xray_runtime as xray
        xs = xray.xray_status()
        xray_info = {
            "active": bool(xs.get("active")),
            "version": xs.get("version") or "",
        }
    except Exception:
        xray_info = None

    any_ok = any(r.get("ok") for r in results) if results else False
    out: dict[str, Any] = {
        "ok": any_ok if results else False,
        "results": results,
        "xray": xray_info,
        "hosts": hosts,
        "hint": "Проверка с панели: TCP и TLS-рукопожатие. Полный прогон через прокси не делается.",
    }
    if structural:
        out["structural"] = structural
        if not out["ok"] and not out.get("error"):
            out["error"] = structural[0]
    return out

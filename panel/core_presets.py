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


def parse_presets_from_form(form, existing: dict | None = None) -> dict[str, Any]:
    """Build protocol_presets from HTML form fields (core panel).

    Already-saved SNI/dest/keys/short_id/paths are kept when the form omits them —
    never re-roll random defaults over manual values on every save.
    """
    existing = existing if isinstance(existing, dict) else {}
    enabled = [k for k in form.getlist("preset_enabled") if k in PRESET_KEYS]
    if not enabled:
        # checkbox omitted → keep at least one if any ports posted
        for k in PRESET_KEYS:
            if str(form.get(f"preset_{k}_on") or "") in ("1", "true", "on"):
                enabled.append(k)
    out: dict[str, Any] = {"enabled": enabled or ["reality-tcp"]}

    def _int(name: str, default: int) -> int:
        try:
            return max(1, min(65535, int(form.get(name) or default)))
        except (TypeError, ValueError):
            return default

    def _prev(key: str) -> dict:
        cur = existing.get(key)
        return dict(cur) if isinstance(cur, dict) else {}

    for key in PRESET_KEYS:
        prev = _prev(key)
        # Prefer last saved fields; fill holes from defaults (random only when missing).
        fields = default_preset_fields(key)
        for k, v in prev.items():
            if v is not None and v != "":
                fields[k] = v
        prefix = f"preset_{key}_"
        fields["port"] = _int(prefix + "port", int(fields.get("port") or PRESET_META[key]["default_port"]))
        fields["direct"] = str(form.get(prefix + "direct") or "") in ("1", "true", "on")
        fp = str(form.get(prefix + "fp") or fields.get("fp") or "firefox").strip()
        fields["fp"] = fp if fp in FP_OPTIONS else "firefox"
        remark_raw = form.get(prefix + "remark")
        if remark_raw is not None and str(remark_raw).strip():
            fields["remark"] = str(remark_raw).strip()[:80]
        if key.startswith("reality"):
            # Form values always win when present (including panel domain — no auto-swap).
            sni_raw = form.get(prefix + "sni")
            if sni_raw is not None and str(sni_raw).strip():
                fields["sni"] = str(sni_raw).strip().lower().rstrip(".")
                fields["sni_manual"] = True
            dest_raw = form.get(prefix + "dest")
            if dest_raw is not None and str(dest_raw).strip():
                fields["dest"] = str(dest_raw).strip()
                fields["dest_manual"] = True
            elif fields.get("sni") and not fields.get("dest"):
                fields["dest"] = f"{fields['sni']}:443"
            sid = str(form.get(prefix + "short_id") or "").strip().lower()
            if sid and len(sid) % 2 == 0 and all(c in "0123456789abcdef" for c in sid):
                fields["short_id"] = sid
            # else keep prev/default already in fields — do not re-roll
            pk = str(form.get(prefix + "private_key") or "").strip()
            pub = str(form.get(prefix + "public_key") or "").strip()
            if pk:
                fields["private_key"] = pk
            if pub:
                fields["public_key"] = pub
            # Keep manual flags from previous save
            if prev.get("sni_manual"):
                fields["sni_manual"] = True
            if prev.get("dest_manual"):
                fields["dest_manual"] = True
        if key in ("reality-grpc", "grpc"):
            svc_raw = form.get(prefix + "grpc_service")
            if svc_raw is not None and str(svc_raw).strip():
                fields["grpc_service"] = str(svc_raw).strip()
            elif not fields.get("grpc_service"):
                fields["grpc_service"] = "grpc"
        if key == "ws":
            path_raw = form.get(prefix + "ws_path")
            if path_raw is not None and str(path_raw).strip():
                path = str(path_raw).strip()
                if not path.startswith("/"):
                    path = "/" + path
                fields["ws_path"] = path
        if key in ("xhttp", "reality-xhttp"):
            path_raw = form.get(prefix + "xhttp_path")
            if path_raw is not None and str(path_raw).strip():
                path = str(path_raw).strip()
                if not path.startswith("/"):
                    path = "/" + path
                fields["xhttp_path"] = path
            mode = str(form.get(prefix + "xhttp_mode") or fields.get("xhttp_mode") or "auto").strip().lower()
            if mode not in ("auto", "packet-up", "stream-up", "stream-one"):
                mode = "auto"
            fields["xhttp_mode"] = mode
        if key in ("grpc", "ws", "xhttp"):
            if form.get(prefix + "sni_tls") is not None:
                fields["sni_tls"] = str(form.get(prefix + "sni_tls") or "").strip().lower().rstrip(".")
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
        ib["settings"]["flow"] = P.VISION_FLOW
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
    """Replace ``_preset`` inbounds from protocol_presets; keep legacy inbounds.

    Never auto-rewrites Reality SNI/dest/keys — manual form values are authoritative.
    ``forbidden_hosts`` is unused (kept for call-site compatibility).
    """
    del forbidden_hosts  # warnings only via resolve_reality_sni_conflicts at call sites
    pp = ensure_protocol_presets(core)
    enabled = [k for k in (pp.get("enabled") or []) if k in PRESET_KEYS]
    existing = [i for i in (core.get("inbounds") or []) if isinstance(i, dict)]
    legacy = [i for i in existing if not i.get("_preset")]
    by_preset = {str(i.get("_preset")): i for i in existing if i.get("_preset")}

    generated: list[dict] = []
    next_id = 1
    used_ids = {int(i.get("id") or 0) for i in legacy}
    for key in enabled:
        fields = pp.get(key) if isinstance(pp.get(key), dict) else default_preset_fields(key)
        fields = dict(fields)
        prev = by_preset.get(key)
        # Prefer stable secrets already on the inbound when form/store left them empty
        if prev and key.startswith("reality"):
            pr = ((prev.get("stream") or {}).get("reality") or {})
            if not fields.get("private_key") and pr.get("private_key"):
                fields["private_key"] = pr.get("private_key")
            if not fields.get("public_key") and pr.get("public_key"):
                fields["public_key"] = pr.get("public_key")
            if not fields.get("short_id"):
                sids = pr.get("short_ids") or []
                if sids:
                    fields["short_id"] = sids[0]
            # Keep prior SNI/dest if somehow blank (never invent a new mimic)
            if not fields.get("sni"):
                names = pr.get("server_names") or []
                if names:
                    fields["sni"] = names[0]
            if not fields.get("dest") and pr.get("dest"):
                fields["dest"] = pr.get("dest")
        ib_id = int(prev.get("id") or 0) if prev else 0
        if ib_id <= 0 or ib_id in used_ids:
            while next_id in used_ids:
                next_id += 1
            ib_id = next_id
            next_id += 1
        used_ids.add(ib_id)
        ib = build_inbound_from_preset(key, fields, ib_id=ib_id)
        if prev and isinstance(prev.get("traffic"), dict):
            ib["traffic"] = copy.deepcopy(prev["traffic"])
        mismatch = verify_preset_front(ib)
        if mismatch:
            ib["_front_warn"] = mismatch
        generated.append(ib)
        if key.startswith("reality"):
            r = (ib.get("stream") or {}).get("reality") or {}
            fields = dict(fields)
            fields["private_key"] = r.get("private_key") or fields.get("private_key") or ""
            fields["public_key"] = r.get("public_key") or fields.get("public_key") or ""
            fields["short_id"] = (r.get("short_ids") or [fields.get("short_id")])[0]
            # Do not copy inbound sni/dest back over manual fields
            pp[key] = fields

    core["protocol_presets"] = pp
    core["inbounds"] = generated + legacy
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
        else:
            # Non-direct presets are published on nginx :443 (path or SNI front).
            port = int(getattr(P, "FRONT_PORT", 443) or 443)
        for host in hosts:
            # SNI must match the cert/vhost on *this* host.
            # Bug: falling back to master ``pub`` (e.g. panel.example.com) while probing a
            # node (node.example.com:443) → TLSV1_UNRECOGNIZED_NAME even when the node is fine.
            if key.startswith("reality"):
                # Reality handshake uses the mimic SNI (CDN), not the node hostname.
                use_sni = str(fields.get("sni") or "").strip() or host
            else:
                use_sni = str(fields.get("sni_tls") or "").strip() or host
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

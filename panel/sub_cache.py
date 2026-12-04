"""Ready subscription body cache (RAM + optional disk).

Rebuilds heavy Ascella/Clash/base64 payloads once per structure+health+client
fingerprint, then serves them on subsequent /sub hits. Traffic counters do not
invalidate bodies — subscription-userinfo headers stay live from the client row.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

# Bumped on mutate/full store saves (not traffic flushes).
_STRUCT_GEN = 1
_STRUCT_LOCK = threading.Lock()

_MEM: dict[str, dict[str, Any]] = {}
_MEM_LOCK = threading.Lock()
_MEM_ORDER: list[str] = []
_FLIGHT: dict[str, threading.Event] = {}
_FLIGHT_LOCK = threading.Lock()

_MAX_ENTRIES = int(os.environ.get("L2XPANEL_SUB_CACHE_ENTRIES", "128") or "128")
_MAX_BYTES = int(os.environ.get("L2XPANEL_SUB_CACHE_BYTES", str(96 * 1024 * 1024)) or str(96 * 1024 * 1024))
_DISK_ENABLED = os.environ.get("L2XPANEL_SUB_CACHE_DISK", "1").strip().lower() not in ("0", "false", "no", "off")
_MEM_BYTES = 0


def bump_structure(data_dir: Path | None = None) -> int:
    """Invalidate all cached bodies after config/client/node/core edits."""
    global _STRUCT_GEN
    with _STRUCT_LOCK:
        _STRUCT_GEN += 1
        gen = _STRUCT_GEN
    clear_memory()
    if data_dir is not None and _DISK_ENABLED:
        clear_disk(data_dir)
    return gen


def clear_disk(data_dir: Path) -> None:
    d = data_dir / "sub_body_cache"
    if not d.is_dir():
        return
    try:
        for p in d.glob("*.json"):
            try:
                p.unlink()
            except OSError:
                pass
        for p in d.glob("*.tmp"):
            try:
                p.unlink()
            except OSError:
                pass
    except OSError:
        pass


def structure_gen() -> int:
    with _STRUCT_LOCK:
        return _STRUCT_GEN


def clear_memory() -> None:
    global _MEM_BYTES
    with _MEM_LOCK:
        _MEM.clear()
        _MEM_ORDER.clear()
        _MEM_BYTES = 0


def _as_float(v: Any) -> float | None:
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def health_stamp(store: dict) -> str:
    """Fingerprint of *subscription visibility*, not raw probe floats.

    Outbound ``last_test.loss_pct`` flutters every probe (e.g. 6.2→5.9) while the
    node stays under ``max_loss_pct``. Embedding the raw loss in the cache key
    forced a full /sub rebuild on every Happ refresh. Only the hide/show class
    (and settings thresholds) belong in the key.
    """
    parts: list[str] = []
    sub = (store.get("settings") or {}).get("sub") or {}
    hide = bool(sub.get("hide_unhealthy", True))
    try:
        max_loss = float(sub.get("max_loss_pct") if sub.get("max_loss_pct") not in (None, "") else 20)
    except (TypeError, ValueError):
        max_loss = 20.0
    parts.append(f"hide={1 if hide else 0}")
    parts.append(f"loss={max_loss:g}")
    for n in store.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        nid = str(n.get("id") or n.get("name") or "")[:36]
        enabled = bool(n.get("enabled", True))
        unhealthy = (
            (not n.get("last_ok"))
            or (n.get("online") is False)
            or (n.get("reverse_ok") is False)
        )
        # 1 = may appear in sub body when hide_unhealthy applies
        vis = 1 if enabled and not (hide and unhealthy) else 0
        parts.append(f"n:{nid}:{vis}")
    for o in store.get("outbounds_custom") or []:
        if not isinstance(o, dict):
            continue
        tag = str(o.get("tag") or "")
        enabled = bool(o.get("enabled", True))
        in_sub = bool(o.get("in_sub", True))
        lt = o.get("last_test") if isinstance(o.get("last_test"), dict) else {}
        ok = lt.get("ok")
        loss_f = _as_float(lt.get("loss_pct") if lt.get("loss_pct") is not None else lt.get("loss"))
        unhealthy = (ok is False) or (loss_f is not None and loss_f > max_loss)
        vis = 1 if enabled and in_sub and not (hide and unhealthy) else 0
        parts.append(f"o:{tag}:{vis}")
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


def client_stamp(client: dict) -> str:
    """Fields that change subscription endpoint/profile content."""
    payload = {
        "e": client.get("email"),
        "u": client.get("uuid"),
        "p": client.get("password"),
        "en": client.get("enabled", True),
        "sub": client.get("sub_enabled", True),
        "tok": client.get("sub_token"),
        "ob": client.get("outbound"),
        "ibs": client.get("inbounds") or client.get("inbound_ids") or client.get("inbound_tags"),
        "tags": client.get("tags") or client.get("allowed_tags"),
        "cores": client.get("cores") or client.get("core_ids"),
        "flow": client.get("flow"),
        "enc": client.get("encryption"),
        "doh": [client.get("doh_enabled"), client.get("doh_in_tunnel")],
        "exp": client.get("expire_at"),
        "exf": [client.get("expired"), client.get("quota_exceeded")],
        "hwl": client.get("limit_hwid"),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


def make_key(
    *,
    token: str,
    fmt: str,
    flat: bool,
    doh_url: str,
    doh_tunnel: bool,
    extras: dict | None,
    store: dict,
    client: dict,
) -> str:
    extras_s = json.dumps(extras or {}, sort_keys=True, separators=(",", ":"), default=str)
    material = "|".join([
        str(structure_gen()),
        health_stamp(store),
        client_stamp(client),
        str(token or "")[:64],
        str(fmt or "base64"),
        "1" if flat else "0",
        doh_url or "",
        "1" if doh_tunnel else "0",
        extras_s,
    ])
    return hashlib.sha256(material.encode()).hexdigest()


def _cache_dir(data_dir: Path) -> Path:
    d = data_dir / "sub_body_cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _disk_path(data_dir: Path, key: str) -> Path:
    return _cache_dir(data_dir) / f"{key}.json"


def get(data_dir: Path, key: str) -> dict[str, Any] | None:
    with _MEM_LOCK:
        hit = _MEM.get(key)
        if hit is not None:
            try:
                _MEM_ORDER.remove(key)
            except ValueError:
                pass
            _MEM_ORDER.append(key)
            return hit

    if not _DISK_ENABLED:
        return None
    path = _disk_path(data_dir, key)
    try:
        raw = path.read_text(encoding="utf-8")
        obj = json.loads(raw)
        if not isinstance(obj, dict) or "body" not in obj or "media_type" not in obj:
            return None
        put_memory(key, obj)
        return obj
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def put_memory(key: str, entry: dict[str, Any]) -> None:
    global _MEM_BYTES
    body = entry.get("body") or ""
    size = len(body.encode("utf-8")) if isinstance(body, str) else len(body or b"")
    with _MEM_LOCK:
        old = _MEM.get(key)
        if old is not None:
            old_body = old.get("body") or ""
            old_size = len(old_body.encode("utf-8")) if isinstance(old_body, str) else 0
            _MEM_BYTES = max(0, _MEM_BYTES - old_size)
            try:
                _MEM_ORDER.remove(key)
            except ValueError:
                pass
        _MEM[key] = entry
        _MEM_ORDER.append(key)
        _MEM_BYTES += size
        while _MEM_ORDER and (len(_MEM_ORDER) > _MAX_ENTRIES or _MEM_BYTES > _MAX_BYTES):
            victim = _MEM_ORDER.pop(0)
            gone = _MEM.pop(victim, None)
            if gone:
                gb = gone.get("body") or ""
                _MEM_BYTES = max(0, _MEM_BYTES - (len(gb.encode("utf-8")) if isinstance(gb, str) else 0))


def put(data_dir: Path, key: str, *, body: str, media_type: str, fmt: str) -> dict[str, Any]:
    entry = {
        "body": body,
        "media_type": media_type,
        "fmt": fmt,
        "ts": time.time(),
        "bytes": len(body.encode("utf-8")),
    }
    put_memory(key, entry)
    if _DISK_ENABLED:
        path = _disk_path(data_dir, key)
        tmp = path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(entry, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)  # type: ignore[call-arg]
            except TypeError:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
            except OSError:
                pass
    return entry


def get_or_build(
    data_dir: Path,
    key: str,
    builder: Callable[[], tuple[str, str]],
) -> tuple[str, str, bool]:
    """Return (body, media_type, cache_hit). Single-flight per key."""
    hit = get(data_dir, key)
    if hit is not None:
        return str(hit["body"]), str(hit["media_type"]), True

    leader = False
    with _FLIGHT_LOCK:
        ev = _FLIGHT.get(key)
        if ev is None:
            ev = threading.Event()
            _FLIGHT[key] = ev
            leader = True

    if not leader:
        # Wait for the in-flight builder (cap so a stuck build cannot hang forever).
        ev.wait(timeout=180)
        hit = get(data_dir, key)
        if hit is not None:
            return str(hit["body"]), str(hit["media_type"]), True
        body, media_type = builder()
        put(data_dir, key, body=body, media_type=media_type, fmt="")
        return body, media_type, False

    try:
        hit = get(data_dir, key)
        if hit is not None:
            return str(hit["body"]), str(hit["media_type"]), True
        body, media_type = builder()
        put(data_dir, key, body=body, media_type=media_type, fmt="")
        return body, media_type, False
    finally:
        with _FLIGHT_LOCK:
            _FLIGHT.pop(key, None)
        ev.set()


def endpoints_key(store: dict, client: dict, host: str | None) -> str:
    material = "|".join([
        str(structure_gen()),
        health_stamp(store),
        client_stamp(client),
        str(host or ""),
        "eps",
    ])
    return hashlib.sha256(material.encode()).hexdigest()


def get_endpoints(data_dir: Path, key: str) -> list[dict] | None:
    hit = get(data_dir, key)
    if not hit:
        return None
    try:
        eps = json.loads(hit["body"])
        return eps if isinstance(eps, list) else None
    except (TypeError, ValueError, json.JSONDecodeError):
        return None


def put_endpoints(data_dir: Path, key: str, eps: list[dict]) -> None:
    put(
        data_dir,
        key,
        body=json.dumps(eps, ensure_ascii=False, separators=(",", ":"), default=str),
        media_type="application/json",
        fmt="endpoints",
    )


def stats() -> dict[str, Any]:
    with _MEM_LOCK:
        return {
            "struct_gen": structure_gen(),
            "entries": len(_MEM),
            "bytes": _MEM_BYTES,
            "max_entries": _MAX_ENTRIES,
            "max_bytes": _MAX_BYTES,
            "disk": _DISK_ENABLED,
        }

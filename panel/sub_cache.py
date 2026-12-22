"""Ready subscription body cache (RAM + disk).

Bodies rebuild on structure changes; traffic/probe flutter does not invalidate.
``struct_gen`` is persisted so disk keys survive process restarts.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

_STRUCT_GEN = 1
_STRUCT_LOCK = threading.Lock()
_DATA_DIR: Path | None = None

_MEM: dict[str, dict[str, Any]] = {}
_MEM_LOCK = threading.Lock()
_MEM_ORDER: list[str] = []
_FLIGHT: dict[str, threading.Event] = {}
_FLIGHT_LOCK = threading.Lock()

_MAX_ENTRIES = int(os.environ.get("L2XPANEL_SUB_CACHE_ENTRIES", "128") or "128")
_MAX_BYTES = int(os.environ.get("L2XPANEL_SUB_CACHE_BYTES", str(96 * 1024 * 1024)) or str(96 * 1024 * 1024))
_DISK_ENABLED = os.environ.get("L2XPANEL_SUB_CACHE_DISK", "1").strip().lower() not in ("0", "false", "no", "off")
_MEM_BYTES = 0


def _gen_path(data_dir: Path) -> Path:
    return data_dir / "sub_cache_gen"


def init(data_dir: Path) -> int:
    """Load persisted struct_gen and warm RAM from disk entries for that gen."""
    global _STRUCT_GEN, _DATA_DIR
    _DATA_DIR = data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    path = _gen_path(data_dir)
    gen = 1
    try:
        raw = path.read_text(encoding="utf-8").strip()
        gen = max(1, int(raw or "1"))
    except (OSError, ValueError):
        gen = 1
    with _STRUCT_LOCK:
        _STRUCT_GEN = gen
    # Reload ready bodies into RAM so first Happ hit after restart is a hit.
    cache_dir = data_dir / "sub_body_cache"
    loaded = 0
    if _DISK_ENABLED and cache_dir.is_dir():
        try:
            files = sorted(cache_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            files = []
        for fp in files[:_MAX_ENTRIES]:
            try:
                obj = json.loads(fp.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(obj, dict) or "body" not in obj or "media_type" not in obj:
                continue
            entry_gen = int(obj.get("gen") or 0)
            if entry_gen and entry_gen != gen:
                continue
            key = fp.stem
            put_memory(key, obj)
            loaded += 1
    print(f"[l2x] sub_cache init gen={gen} ram_loaded={loaded}", flush=True)
    return gen


def _persist_gen(data_dir: Path | None, gen: int) -> None:
    d = data_dir or _DATA_DIR
    if d is None:
        return
    path = _gen_path(d)
    tmp = path.with_suffix(".tmp")
    try:
        d.mkdir(parents=True, exist_ok=True)
        tmp.write_text(str(gen), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def bump_structure(data_dir: Path | None = None) -> int:
    """Invalidate RAM cache after config edits. Disk kept (keys embed gen); prune orphans."""
    global _STRUCT_GEN
    d = data_dir or _DATA_DIR
    with _STRUCT_LOCK:
        _STRUCT_GEN += 1
        gen = _STRUCT_GEN
    _persist_gen(d, gen)
    clear_memory()
    # Do NOT wipe disk wholesale — that caused empty cache with live RAM hits under dual-slot.
    if d is not None and _DISK_ENABLED:
        prune_disk(d, keep=96)
    return gen


def prune_disk(data_dir: Path, *, keep: int = 96) -> None:
    """Keep newest cache files only (orphans from old gens age out)."""
    d = data_dir / "sub_body_cache"
    if not d.is_dir():
        return
    try:
        files = [p for p in d.glob("*.json") if p.is_file()]
        if len(files) <= keep:
            return
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files[keep:]:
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


_HS_LOCK = threading.Lock()
_HS_VAL = ""
_HS_AT = 0.0
# Probe/online flags flutter during a 30–250s /sub build and were producing a new
# cache key every request (permanent miss). Sticky window keeps the key stable.
_HS_STICKY_SEC = float(os.environ.get("L2XPANEL_SUB_HEALTH_STICKY_SEC", "180") or "180")


def health_stamp(store: dict) -> str:
    """Subscription visibility class only — not raw probe floats.

    Sticky for ``_HS_STICKY_SEC`` so in-flight builds and back-to-back refreshes
    share one cache key even if node last_ok flips mid-request.
    """
    global _HS_VAL, _HS_AT
    now = time.time()
    with _HS_LOCK:
        if _HS_VAL and (now - _HS_AT) < _HS_STICKY_SEC:
            return _HS_VAL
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
        # Ignore transient last_ok / online flutter — only hard disable / reverse_ok=False.
        unhealthy = (n.get("reverse_ok") is False)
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
        # Only hard fail (ok is False) — ignore loss flutter within threshold.
        unhealthy = ok is False
        vis = 1 if enabled and in_sub and not (hide and unhealthy) else 0
        parts.append(f"o:{tag}:{vis}")
    digest = hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]
    with _HS_LOCK:
        _HS_VAL = digest
        _HS_AT = now
    return digest


def client_stamp(client: dict) -> str:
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
        "gids": client.get("group_ids") or client.get("group_id"),
        "an": client.get("sub_auto_name"),
        "flow": client.get("flow"),
        "enc": client.get("encryption"),
        "doh": [client.get("doh_enabled"), client.get("doh_in_tunnel")],
        "exp": client.get("expire_at"),
        "exf": [client.get("expired"), client.get("quota_exceeded")],
        "hwl": client.get("limit_hwid"),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha1(raw.encode()).hexdigest()[:16]




def zvire_stamp(store: dict) -> str:
    z = (store.get("settings") or {}).get("zvire_cdn") or {}
    payload = {
        "on": z.get("operators_enabled"),
        "title": z.get("operators_title"),
        "pfx": z.get("bs_group_prefix"),
        "bs": z.get("bs_profiles"),
        "req": z.get("operators_require_bs_group"),
        "gid": z.get("bs_group_id"),
        "simple": z.get("operators_simple_names"),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha1(raw.encode()).hexdigest()[:12]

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
    # Intentionally omit health_stamp: probe/online flutter was rewriting the key
    # every request during long builds (permanent miss). Visibility updates apply
    # on the next bump_structure (config mutate) or process restart.
    material = "|".join([
        str(structure_gen()),
        client_stamp(client),
        str(token or "")[:64],
        str(fmt or "base64"),
        "1" if flat else "0",
        doh_url or "",
        "1" if doh_tunnel else "0",
        extras_s,
        zvire_stamp(store),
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
        "gen": structure_gen(),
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
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
    return entry


def get_or_build(
    data_dir: Path,
    key: str,
    builder: Callable[[], tuple[str, str]],
) -> tuple[str, str, bool]:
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

"""Cheburcheck.ru — list + optional dynamic TSPU probe for node domains.

Free:  GET /api/v1/check?target=…
Probe: GET /api/v1/probe/?id=…  (Bearer API token; SSE verdicts include tspu_block)
"""
from __future__ import annotations

import json
import socket
import time
from datetime import datetime, timezone
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

API_BASE = "https://cheburcheck.ru/api/v1"
CHECK_PAGE = "https://cheburcheck.ru/check"

# Minutes between automatic checks (0 = off)
INTERVAL_CHOICES: list[tuple[int, str]] = [
    (0, "выкл"),
    (15, "15 мин"),
    (30, "30 мин"),
    (60, "1 ч"),
    (180, "3 ч"),
    (360, "6 ч"),
    (720, "12 ч"),
    (1440, "24 ч"),
]

# Dynamic probe verdicts that mean «blocked for users in RU»
BLOCK_VERDICTS = frozenset({"tspu_block", "sni_block", "dns_spoofing", "cdn_block"})
SOFT_VERDICTS = frozenset({"ok", "uncertain", "whitelist", "cdn_unblocked"})
# Cheburcheck UI marks ЗАБЛОКИРОВАН when many scanners report tspu_block (e.g. 32/45),
# not when a single probe flakes.
TSPU_MIN_HITS = 3
TSPU_MIN_RATIO = 0.15
# Cheburcheck scanners trickle in; wait a full minute before scoring (site UI needs time).
PROBE_WAIT_SEC = 60.0
PROBE_MAX_SEC = 180.0
PROBE_IDLE_SEC = 20.0


def default_settings() -> dict:
    return {
        "enabled": True,
        "interval_min": 60,
        # Optional Cheburcheck API token — enables SSE /probe for real TSPU/SNI
        "api_token": "",
        "use_probe": True,
        "last_run_at": "",
        "last_error": "",
    }


def ensure_settings(store: dict) -> dict:
    s = store.setdefault("settings", {})
    cfg = s.setdefault("tspu", {})
    for k, v in default_settings().items():
        cfg.setdefault(k, v)
    return cfg


def normalize_interval(raw) -> int:
    try:
        v = int(raw or 0)
    except (TypeError, ValueError):
        return 0
    allowed = {m for m, _ in INTERVAL_CHOICES}
    return v if v in allowed else 0


def interval_label(minutes: int) -> str:
    for m, label in INTERVAL_CHOICES:
        if m == int(minutes or 0):
            return label
    return "выкл"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_url(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    return f"{CHECK_PAGE}?target={quote(d)}" if d else CHECK_PAGE


def node_domain(node: dict) -> str:
    """Hostname to check for a node (domain field, else URL host)."""
    d = str(node.get("domain") or "").strip().lower().rstrip(".")
    if d:
        # strip scheme/path if pasted as URL
        if "://" in d:
            try:
                from urllib.parse import urlparse
                d = (urlparse(d).hostname or d).lower().rstrip(".")
            except Exception:
                pass
        return d
    url = str(node.get("url") or "").strip()
    if not url:
        return ""
    try:
        from urllib.parse import urlparse
        return (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def ensure_node_fields(node: dict) -> None:
    node.setdefault("tspu_status", "")       # ok | blocked | error | ""
    node.setdefault("tspu_blocked", None)    # True/False/None
    node.setdefault("tspu_detail", "")
    node.setdefault("tspu_checked_at", "")
    node.setdefault("tspu_error", "")
    node.setdefault("tspu_verdicts", [])
    node.setdefault("tspu_counts", {})


def _http_json(url: str, *, headers: dict | None = None, timeout: float = 25.0) -> dict:
    req = Request(url, headers={"Accept": "application/json", "User-Agent": "L2XPanel-TSPU/1.0", **(headers or {})})
    with urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    data = json.loads(raw) if raw else {}
    if not isinstance(data, dict):
        raise ValueError("unexpected JSON root")
    return data


def _http_sse(
    url: str,
    *,
    headers: dict | None = None,
    min_sec: float = PROBE_WAIT_SEC,
    max_sec: float = PROBE_MAX_SEC,
    idle_sec: float = PROBE_IDLE_SEC,
) -> list[tuple[str, dict]]:
    """Read SSE at least ``min_sec`` (do not stop on early ``done``), up to ``max_sec``."""
    req = Request(
        url,
        headers={
            "Accept": "text/event-stream",
            "User-Agent": "L2XPanel-TSPU/1.0",
            **(headers or {}),
        },
    )
    events: list[tuple[str, dict]] = []
    started = time.monotonic()
    with urlopen(req, timeout=idle_sec) as resp:
        event_name = "message"
        data_lines: list[str] = []
        while True:
            elapsed = time.monotonic() - started
            if elapsed >= max_sec:
                break
            try:
                line = resp.readline()
            except (TimeoutError, socket.timeout, OSError):
                if elapsed >= min_sec:
                    break
                continue
            if not line:
                remain = min_sec - (time.monotonic() - started)
                if remain > 0:
                    time.sleep(remain)
                break
            try:
                text = line.decode("utf-8", "replace").rstrip("\r\n")
            except Exception:
                continue
            if text.startswith(":"):
                continue
            if text.startswith("event:"):
                event_name = (text[6:].strip() or "message").lower()
                continue
            if text.startswith("data:"):
                data_lines.append(text[5:].lstrip())
                continue
            if text == "" and data_lines:
                payload = "\n".join(data_lines)
                data_lines = []
                try:
                    obj = json.loads(payload) if payload else {}
                except json.JSONDecodeError:
                    obj = {"raw": payload}
                if not isinstance(obj, dict):
                    obj = {"value": obj}
                events.append((event_name, obj))
                # Early ``done`` is often cached/incomplete — keep listening until min_sec.
                if event_name == "done" and (time.monotonic() - started) >= min_sec:
                    break
                event_name = "message"
    remain = min_sec - (time.monotonic() - started)
    if remain > 0:
        time.sleep(remain)
    return events


def check_lists(target: str, *, timeout: float = 25.0) -> dict[str, Any]:
    """GET /check — no auth. Returns API JSON (+ normalized helpers)."""
    t = (target or "").strip()
    if not t:
        return {"ok": False, "error": "empty target"}
    url = f"{API_BASE}/check?{urlencode({'target': t})}"
    try:
        data = _http_json(url, timeout=timeout)
    except HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        return {"ok": False, "error": f"HTTP {exc.code}: {body or exc.reason}"}
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)[:300]}
    blocked = bool(data.get("blocked"))
    subnets = data.get("blocked_subnets") or []
    if isinstance(subnets, list) and subnets:
        blocked = True
    if data.get("rkn_domain"):
        blocked = True
    return {
        "ok": True,
        "id": data.get("id"),
        "target": data.get("target") or t,
        "blocked": blocked,
        "lists_blocked": bool(data.get("blocked") or data.get("rkn_domain") or subnets),
        "ips": list(data.get("ips") or []),
        "geo": data.get("geo") or {},
        "raw": data,
    }


def _verdicts_from_probe_obj(obj: dict) -> list[str]:
    found: list[str] = []

    def _add(raw) -> None:
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list):
            return
        for v in raw:
            vs = str(v or "").strip().lower()
            if vs:
                found.append(vs)

    _add(obj.get("verdicts"))
    for hr in obj.get("host_results") or []:
        if isinstance(hr, dict):
            _add(hr.get("verdicts"))
    dns = obj.get("dns")
    if isinstance(dns, dict) and (dns.get("spoofed") or dns.get("spoofing")):
        found.append("dns_spoofing")
    return found


def _probe_blocked(counts: dict[str, int]) -> bool:
    """Match Cheburcheck headline: TSPU/SNI majority, not a single flaky scanner."""
    total = int(counts.get("results") or 0)
    tspu = int(counts.get("tspu") or 0)
    sni = int(counts.get("sni") or 0)
    dns = int(counts.get("dns") or 0)
    if tspu >= TSPU_MIN_HITS or sni >= TSPU_MIN_HITS or dns >= TSPU_MIN_HITS:
        return True
    if total and (tspu / total) >= TSPU_MIN_RATIO:
        return True
    if total and ((sni + dns) / total) >= TSPU_MIN_RATIO:
        return True
    return False


def probe_dynamic(check_id: str, api_token: str, *, timeout: float = PROBE_MAX_SEC) -> dict[str, Any]:
    """GET /probe/?id=… — needs Bearer token. Aggregates SSE verdicts after ≥60s."""
    token = (api_token or "").strip()
    cid = (check_id or "").strip()
    if not token:
        return {"ok": False, "error": "no api_token", "skipped": True}
    if not cid:
        return {"ok": False, "error": "no check id", "skipped": True}
    url = f"{API_BASE}/probe/?{urlencode({'id': cid})}"
    try:
        events = _http_sse(
            url,
            headers={"Authorization": f"Bearer {token}"},
            min_sec=PROBE_WAIT_SEC,
            max_sec=float(timeout or PROBE_MAX_SEC),
        )
    except HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        return {"ok": False, "error": f"probe HTTP {exc.code}: {body or exc.reason}"}
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"probe: {exc}"[:300]}

    verdicts: list[str] = []
    results = 0
    n_tspu = n_sni = n_dns = n_cdn = n_ok = 0
    scored = [
        (name, obj) for name, obj in events
        if name in ("result", "message") and isinstance(obj, dict)
    ]
    live = [(n, o) for n, o in scored if not o.get("cached")]
    if live:
        scored = live
    for name, obj in scored:
        got = _verdicts_from_probe_obj(obj)
        if not got and "probe_id" not in obj:
            continue
        results += 1
        uniq = set(got)
        for v in uniq:
            if v not in verdicts:
                verdicts.append(v)
        if "tspu_block" in uniq:
            n_tspu += 1
        if "sni_block" in uniq:
            n_sni += 1
        if "dns_spoofing" in uniq:
            n_dns += 1
        if "cdn_block" in uniq or obj.get("cdn_unblocked"):
            n_cdn += 1
        if uniq and uniq.issubset(SOFT_VERDICTS):
            n_ok += 1
    counts = {
        "results": results,
        "tspu": n_tspu,
        "sni": n_sni,
        "dns": n_dns,
        "cdn": n_cdn,
        "ok": n_ok,
    }
    block_hits = [v for v in verdicts if v in BLOCK_VERDICTS]
    blocked = _probe_blocked(counts)
    if results == 0:
        return {
            "ok": False,
            "error": "probe: нет ответов сканеров",
            "results": 0,
            "verdicts": verdicts,
            "counts": counts,
        }
    return {
        "ok": True,
        "results": results,
        "verdicts": verdicts,
        "counts": counts,
        "blocked": blocked,
        "block_hits": block_hits,
        "tspu": n_tspu > 0,
        "sni": n_sni > 0,
    }


def _counts_detail(counts: dict | None) -> str:
    if not isinstance(counts, dict):
        return ""
    tspu = int(counts.get("tspu") or 0)
    total = int(counts.get("results") or 0)
    sni = int(counts.get("sni") or 0)
    parts = []
    if total:
        parts.append(f"ТСПУ {tspu}/{total}")
    if sni:
        parts.append(f"SNI {sni}")
    return ", ".join(parts)


def check_target(target: str, *, api_token: str = "", use_probe: bool = True) -> dict[str, Any]:
    """Full check: RKN lists + dynamic TSPU probe (required for «ок»)."""
    lists = check_lists(target)
    if not lists.get("ok"):
        return {
            "ok": False,
            "status": "error",
            "blocked": None,
            "detail": lists.get("error") or "check failed",
            "verdicts": [],
            "counts": {},
            "lists": lists,
            "probe": None,
        }

    lists_blocked = bool(lists.get("blocked"))
    token = (api_token or "").strip()
    probe = None
    if use_probe and token and lists.get("id"):
        probe = probe_dynamic(str(lists["id"]), token)

    verdicts: list[str] = []
    counts: dict[str, int] = {}
    reasons: list[str] = []
    blocked = lists_blocked
    if lists_blocked:
        reasons.append("РКН")

    if probe and probe.get("ok"):
        verdicts = list(probe.get("verdicts") or [])
        counts = dict(probe.get("counts") or {})
        if probe.get("blocked"):
            blocked = True
            extra = _counts_detail(counts)
            reasons.append(extra or "ТСПУ")
            if probe.get("sni") and "SNI" not in " ".join(reasons):
                reasons.append("SNI")
        elif not blocked:
            extra = _counts_detail(counts)
            reasons.append(extra or "ок")
        status = "blocked" if blocked else "ok"
        detail = ", ".join(x for x in reasons if x) or ("ок" if not blocked else "блок")
        return {
            "ok": True,
            "status": status,
            "blocked": blocked,
            "detail": detail,
            "verdicts": verdicts,
            "counts": counts,
            "lists": lists,
            "probe": probe,
        }

    # Probe required to call a domain «ок». Lists-only clean ≠ not TSPU-blocked.
    if lists_blocked:
        return {
            "ok": True,
            "status": "blocked",
            "blocked": True,
            "detail": "РКН",
            "verdicts": [],
            "counts": {},
            "lists": lists,
            "probe": probe,
        }
    if not use_probe:
        why = "probe выключен"
    elif not token:
        why = "нет API-токена Cheburcheck — ТСПУ не проверен"
    elif probe and probe.get("skipped"):
        why = probe.get("error") or "probe пропущен"
    elif probe and not probe.get("ok"):
        return {
            "ok": False,
            "status": "error",
            "blocked": None,
            "detail": str(probe.get("error") or "probe failed"),
            "verdicts": [],
            "counts": {},
            "lists": lists,
            "probe": probe,
        }
    else:
        why = "probe не запущен"
    return {
        "ok": True,
        "status": "unchecked",
        "blocked": False,
        "detail": f"списки чистые; {why}",
        "verdicts": [],
        "counts": {},
        "lists": lists,
        "probe": probe,
    }


def apply_result(node: dict, result: dict) -> dict | None:
    """Write result onto node. Notify on entering blocked (including first check)."""
    ensure_node_fields(node)
    prev = node.get("tspu_blocked")
    status = str(result.get("status") or "")
    if status == "error" or (not result.get("ok") and status != "unchecked"):
        node["tspu_status"] = "error"
        node["tspu_error"] = str(result.get("detail") or "error")[:400]
        node["tspu_checked_at"] = now_iso()
        # do not flip tspu_blocked on hard errors — avoid false TG spam
        return None

    blocked = bool(result.get("blocked")) and status == "blocked"
    if status == "unchecked":
        node["tspu_status"] = "unchecked"
        node["tspu_blocked"] = False
        node["tspu_detail"] = str(result.get("detail") or "")[:200]
        node["tspu_verdicts"] = []
        node["tspu_counts"] = result.get("counts") or {}
        node["tspu_error"] = ""
        node["tspu_checked_at"] = now_iso()
        return None

    node["tspu_status"] = "blocked" if blocked else "ok"
    node["tspu_blocked"] = blocked
    node["tspu_detail"] = str(result.get("detail") or "")[:200]
    node["tspu_verdicts"] = list(result.get("verdicts") or [])[:20]
    node["tspu_counts"] = result.get("counts") or {}
    node["tspu_error"] = ""
    node["tspu_checked_at"] = now_iso()

    if blocked and prev is not True:
        return {
            "type": "tspu_blocked",
            "name": node.get("name") or node.get("id") or "node",
            "domain": node_domain(node),
            "detail": node.get("tspu_detail") or "",
            "node_id": node.get("id") or "",
        }
    if (not blocked) and prev is True:
        return {
            "type": "tspu_unblocked",
            "name": node.get("name") or node.get("id") or "node",
            "domain": node_domain(node),
            "detail": node.get("tspu_detail") or "",
            "node_id": node.get("id") or "",
        }
    return None


def due(cfg: dict, now: float | None = None) -> bool:
    """True if automatic cycle should run."""
    if not cfg.get("enabled", True):
        return False
    interval = normalize_interval(cfg.get("interval_min"))
    if interval <= 0:
        return False
    last = str(cfg.get("last_run_at") or "").strip()
    if not last:
        return True
    try:
        ts = datetime.fromisoformat(last.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - ts).total_seconds()
        return age >= interval * 60
    except Exception:
        return True


def run_cycle(store: dict, *, force: bool = False) -> list[dict]:
    """Check all node domains. Mutates store nodes + settings.tspu. Returns change events."""
    cfg = ensure_settings(store)
    if not force and not due(cfg):
        return []
    token = str(cfg.get("api_token") or "")
    use_probe = bool(cfg.get("use_probe", True))
    events: list[dict] = []
    nodes = store.get("nodes") or []
    if not isinstance(nodes, list):
        return []
    errors: list[str] = []
    for n in nodes:
        if not isinstance(n, dict):
            continue
        ensure_node_fields(n)
        domain = node_domain(n)
        if not domain:
            n["tspu_status"] = ""
            n["tspu_blocked"] = None
            n["tspu_detail"] = ""
            continue
        result = check_target(domain, api_token=token, use_probe=use_probe)
        ev = apply_result(n, result)
        if ev:
            events.append(ev)
        if result.get("status") == "error":
            errors.append(f"{n.get('name') or domain}: {result.get('detail')}")
        # polite spacing vs cheburcheck rate limits
        time.sleep(0.35)
    cfg["last_run_at"] = now_iso()
    cfg["last_error"] = "; ".join(errors)[:500] if errors else ""
    return events

"""Host hardening: probe-path bans (iptables DROP) and fail2ban SSH jails."""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


PROBE_CHAIN = "L2X_PROBEBAN"
FAIL2BAN_JAIL = Path("/etc/fail2ban/jail.d/l2x-ssh.local")


def default_settings() -> dict:
    return {
        "probe_ban": {
            "enabled": True,
            "ban_minutes": 1440,
        },
        "fail2ban": {
            "enabled": False,
            "ssh_enabled": True,
            "maxretry": 5,
            "findtime": 600,
            "bantime": 3600,
            "ignoreip": ["127.0.0.1/8", "::1"],
        },
    }


def _run(cmd: list[str], timeout: int = 30) -> dict:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {
            "ok": p.returncode == 0,
            "exit_code": p.returncode,
            "stdout": p.stdout or "",
            "stderr": p.stderr or "",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "exit_code": -1, "stdout": "", "stderr": str(exc)}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_probe_chain() -> None:
    if _run(["iptables", "-L", PROBE_CHAIN, "-n"])["exit_code"] != 0:
        _run(["iptables", "-N", PROBE_CHAIN])
    if _run(["iptables", "-C", "INPUT", "-j", PROBE_CHAIN])["exit_code"] != 0:
        _run(["iptables", "-I", "INPUT", "1", "-j", PROBE_CHAIN])


def _is_private_or_loopback(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return True
    return bool(obj.is_loopback or obj.is_link_local or obj.is_unspecified)


def probe_ban_enabled(store: dict) -> bool:
    h = ((store.get("settings") or {}).get("hardening") or {})
    pb = h.get("probe_ban") if isinstance(h.get("probe_ban"), dict) else {}
    return bool(pb.get("enabled", True))


def allow_direct_ui(store: dict) -> bool:
    ns = ((store.get("settings") or {}).get("nodes") or {})
    return bool(ns.get("allow_direct_ui"))


def ban_probe_ip(store: dict, ip: str, *, path: str = "", minutes: int | None = None) -> dict:
    """DROP traffic from ``ip`` via iptables; persist in store['ip_bans']."""
    ip = str(ip or "").strip()
    if not ip or _is_private_or_loopback(ip):
        return {"ok": False, "error": "skip_local", "ip": ip}
    if not probe_ban_enabled(store):
        return {"ok": False, "error": "disabled", "ip": ip}

    h = (store.get("settings") or {}).setdefault("hardening", {})
    pb = h.setdefault("probe_ban", {})
    try:
        mins = int(minutes if minutes is not None else (pb.get("ban_minutes") or 1440))
    except (TypeError, ValueError):
        mins = 1440
    mins = max(5, min(mins, 60 * 24 * 30))

    ensure_probe_chain()
    # Idempotent insert
    _run(["iptables", "-C", PROBE_CHAIN, "-s", ip, "-j", "DROP"])
    if _run(["iptables", "-C", PROBE_CHAIN, "-s", ip, "-j", "DROP"])["exit_code"] != 0:
        _run(["iptables", "-I", PROBE_CHAIN, "-s", ip, "-j", "DROP"])

    now = _now()
    until = (now + timedelta(minutes=mins)).isoformat()
    bans = store.setdefault("ip_bans", [])
    if not isinstance(bans, list):
        bans = []
        store["ip_bans"] = bans
    existing = next((b for b in bans if isinstance(b, dict) and b.get("ip") == ip), None)
    item = {
        "ip": ip,
        "email": "probe",
        "reason": "probe",
        "path": str(path or "")[:300],
        "since": now.isoformat(),
        "until": until,
    }
    if existing:
        existing.update(item)
    else:
        bans.append(item)

    stats = store.setdefault("ip_ban_stats", {})
    st = stats.setdefault(ip, {"count": 0, "first": now.isoformat(), "emails": []})
    st["count"] = int(st.get("count") or 0) + 1
    st["last"] = now.isoformat()
    if "probe" not in (st.get("emails") or []):
        st.setdefault("emails", []).append("probe")
    return {"ok": True, "ip": ip, "until": until, "minutes": mins, "path": path}


def expire_probe_bans(store: dict) -> int:
    """Remove expired probe bans from iptables + store. Returns removed count."""
    bans = store.get("ip_bans") or []
    if not isinstance(bans, list):
        return 0
    now = _now()
    keep: list[dict] = []
    removed = 0
    for b in bans:
        if not isinstance(b, dict):
            continue
        until_raw = b.get("until") or ""
        try:
            until = datetime.fromisoformat(str(until_raw).replace("Z", "+00:00"))
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
        except Exception:
            keep.append(b)
            continue
        if until <= now and (b.get("reason") == "probe" or b.get("email") == "probe"):
            ip = str(b.get("ip") or "")
            if ip:
                _run(["iptables", "-D", PROBE_CHAIN, "-s", ip, "-j", "DROP"])
            removed += 1
            continue
        keep.append(b)
    store["ip_bans"] = keep
    return removed


def parse_ignoreip(raw: str | list | None) -> list[str]:
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    else:
        items = []
        for line in str(raw or "").replace(",", " ").split():
            items.append(line.strip())
    out: list[str] = []
    for it in items:
        if not it:
            continue
        try:
            if "/" in it:
                ipaddress.ip_network(it, strict=False)
            else:
                ipaddress.ip_address(it)
            out.append(it)
        except ValueError:
            continue
    if "127.0.0.1/8" not in out and "127.0.0.1" not in out:
        out.insert(0, "127.0.0.1/8")
    if "::1" not in out:
        out.append("::1")
    # dedupe preserve order
    seen: set[str] = set()
    uniq: list[str] = []
    for x in out:
        if x in seen:
            continue
        seen.add(x)
        uniq.append(x)
    return uniq


def ensure_fail2ban_pkg() -> dict:
    if shutil.which("fail2ban-client") or Path("/usr/bin/fail2ban-client").is_file():
        return {"ok": True, "installed": True}
    for cmd in (
        ["apt-get", "update"],
        ["apt-get", "install", "-y", "fail2ban"],
    ):
        r = _run(cmd, timeout=180)
        if cmd[0] == "apt-get" and cmd[1] == "install" and not r.get("ok"):
            return {"ok": False, "error": r.get("stderr") or "apt install fail2ban failed"}
    if shutil.which("fail2ban-client") or Path("/usr/bin/fail2ban-client").is_file():
        return {"ok": True, "installed": True}
    return {"ok": False, "error": "fail2ban-client not found after install"}


def apply_fail2ban(store: dict) -> dict:
    """Install/configure fail2ban SSH jail from settings.hardening.fail2ban."""
    h = ((store.get("settings") or {}).get("hardening") or {})
    fb = h.get("fail2ban") if isinstance(h.get("fail2ban"), dict) else {}
    enabled = bool(fb.get("enabled"))
    ssh_on = bool(fb.get("ssh_enabled", True))
    if not enabled or not ssh_on:
        if FAIL2BAN_JAIL.is_file():
            try:
                FAIL2BAN_JAIL.unlink()
            except OSError:
                pass
        if shutil.which("fail2ban-client"):
            _run(["systemctl", "reload", "fail2ban"])
        return {"ok": True, "enabled": False}

    inst = ensure_fail2ban_pkg()
    if not inst.get("ok"):
        return inst

    try:
        maxretry = max(1, int(fb.get("maxretry") or 5))
    except (TypeError, ValueError):
        maxretry = 5
    try:
        findtime = max(30, int(fb.get("findtime") or 600))
    except (TypeError, ValueError):
        findtime = 600
    try:
        bantime = max(60, int(fb.get("bantime") or 3600))
    except (TypeError, ValueError):
        bantime = 3600
    ignore = parse_ignoreip(fb.get("ignoreip"))

    body = (
        "# managed by l2x-panel — do not edit by hand\n"
        "[sshd]\n"
        "enabled = true\n"
        f"maxretry = {maxretry}\n"
        f"findtime = {findtime}\n"
        f"bantime = {bantime}\n"
        f"ignoreip = {' '.join(ignore)}\n"
    )
    FAIL2BAN_JAIL.parent.mkdir(parents=True, exist_ok=True)
    FAIL2BAN_JAIL.write_text(body, encoding="utf-8")
    _run(["systemctl", "enable", "fail2ban"])
    start = _run(["systemctl", "restart", "fail2ban"], timeout=60)
    if not start.get("ok"):
        # try start if was inactive
        start = _run(["systemctl", "start", "fail2ban"], timeout=60)
    return {
        "ok": bool(start.get("ok")),
        "enabled": True,
        "error": "" if start.get("ok") else (start.get("stderr") or "restart failed"),
        "ignoreip": ignore,
    }


def fail2ban_status() -> dict[str, Any]:
    if not (shutil.which("fail2ban-client") or Path("/usr/bin/fail2ban-client").is_file()):
        return {"installed": False, "active": False, "sshd": ""}
    active = _run(["systemctl", "is-active", "fail2ban"]).get("stdout", "").strip() == "active"
    sshd = _run(["fail2ban-client", "status", "sshd"], timeout=15)
    return {
        "installed": True,
        "active": active,
        "sshd": (sshd.get("stdout") or "")[:800] if sshd.get("ok") else (sshd.get("stderr") or "")[:400],
        "jail_file": str(FAIL2BAN_JAIL) if FAIL2BAN_JAIL.is_file() else "",
    }

"""Host operations: Xray versions, geo files, logs, BBR, ACME certs, backups, WARP/NordVPN."""
from __future__ import annotations

import io
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

XRAY_BIN = Path(os.environ.get("XRAY_BIN", "/usr/local/bin/xray"))
GEO_DIR = Path(os.environ.get("XRAY_LOCATION_ASSET", "/usr/local/share/xray"))
CERT_DIR = Path(os.environ.get("L2XPANEL_CERT_DIR", "/etc/l2xpanel/certs"))
UA = {"User-Agent": "l2xpanel"}

JOBS: dict[str, dict] = {}

PANEL_SLOT_FILE = Path("/etc/l2xpanel/panel_slot")
PANEL_UPSTREAM_STATE = Path("/etc/l2xpanel/panel_upstream")
UPDATE_UNIT = "l2xpanel-update"
UPDATE_LOG = Path("/var/log/l2xpanel-update.log")
UPDATE_RC = Path("/run/l2xpanel-update.rc")
# Shell snippet: resolve the active panel unit at run time (slot may change after scheduling).
ACTIVE_UNIT_SH = ('u=l2xpanel; [ "$(tr -d "[:space:]" </etc/l2xpanel/panel_slot 2>/dev/null)" = next ] '
                  '&& u=l2xpanel-next')

_SLOT_META = {
    "live": {"unit": "l2xpanel", "addr": "127.0.0.1:8090", "port": 8090},
    "next": {"unit": "l2xpanel-next", "addr": "127.0.0.1:8091", "port": 8091},
}


def active_panel_slot() -> str:
    try:
        if PANEL_SLOT_FILE.read_text(encoding="utf-8").strip() == "next":
            return "next"
    except OSError:
        pass
    return "live"


def active_panel_unit() -> str:
    """systemd unit currently serving the panel (dual-slot: l2xpanel or l2xpanel-next)."""
    return _SLOT_META[active_panel_slot()]["unit"]


def standby_panel_slot() -> str:
    return "live" if active_panel_slot() == "next" else "next"


def standby_panel_unit() -> str:
    return _SLOT_META[standby_panel_slot()]["unit"]


def _panel_health(port: int, timeout: float = 2.0) -> bool:
    """HTTP /health probe. Inside uvicorn use curl — urllib self-calls deadlock single workers."""
    in_panel = False
    try:
        cg = Path("/proc/self/cgroup").read_text(encoding="utf-8")
        in_panel = "l2xpanel.service" in cg or "l2xpanel-next.service" in cg
    except OSError:
        pass
    if in_panel:
        to = max(1, int(timeout))
        r = _run(
            [
                "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                "-m", str(to),
                f"http://127.0.0.1:{port}/health",
            ],
            timeout=to + 3,
        )
        return (r.get("stdout") or "").strip() == "200"
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=timeout) as resp:
            return 200 <= int(getattr(resp, "status", 200) or 200) < 500
    except Exception:
        return False


def panel_hot_standby_enabled() -> bool:
    """Hot-standby (both slots always up) needs ~1GB+ free RAM; default OFF on small VPS.

    Override with ``/etc/l2xpanel/hot_standby`` = 1/0. Auto: MemAvailable >= 900 MiB.
    """
    try:
        flag = Path("/etc/l2xpanel/hot_standby").read_text(encoding="utf-8").strip().lower()
        if flag in ("1", "true", "yes", "on"):
            return True
        if flag in ("0", "false", "no", "off"):
            return False
    except OSError:
        pass
    try:
        avail = 0
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                avail = int(line.split()[1])  # KiB
                break
        return avail >= 900 * 1024
    except Exception:
        return False


def ensure_standby_panel() -> dict:
    """Make sure the inactive slot is running so nginx ``backup`` can absorb primary restarts."""
    slot = standby_panel_slot()
    meta = _SLOT_META[slot]
    unit = meta["unit"]
    port = int(meta["port"])
    if _panel_health(port):
        return {"ok": True, "unit": unit, "port": port, "already": True}
    r = _run(["systemctl", "start", unit], 30)
    deadline = time.time() + 25
    while time.time() < deadline:
        if _panel_health(port):
            return {"ok": True, "unit": unit, "port": port, "started": True}
        time.sleep(0.5)
    return {
        "ok": False,
        "unit": unit,
        "port": port,
        "error": (r.get("stderr") or r.get("stdout") or "standby /health timeout")[:300],
    }


def stop_standby_panel() -> dict:
    """Stop inactive slot to free RAM (default on low-memory hosts)."""
    unit = standby_panel_unit()
    r = _run(["systemctl", "stop", unit], 30)
    _run(["systemctl", "disable", unit], 15)
    return {"ok": bool(r.get("ok")), "unit": unit}


def safe_restart_panel_unit(unit: str | None = None) -> dict:
    """Restart a panel slot without exposing ERR_CONNECTION_RESET.

    With hot-standby: keep both slots. Otherwise briefly start standby for the
    restart window, then stop it again (2GB hosts cannot run two uvicorn forever).
    """
    unit = (unit or active_panel_unit()).strip() or active_panel_unit()
    primary = active_panel_unit()
    hot = panel_hot_standby_enabled()
    standby: dict = {"ok": False, "skipped": True}
    if hot:
        standby = ensure_standby_panel()
        if unit == primary and not standby.get("ok"):
            return {"ok": False, "error": f"standby not ready: {standby.get('error')}", "standby": standby}
    else:
        # Low-RAM: never spawn the second uvicorn just for a restart window.
        try:
            stop_standby_panel()
        except Exception:
            pass

    try:
        import front as front_mod
        addr = _SLOT_META[active_panel_slot()]["addr"]
        # Temporarily register backup if standby came up
        if front_mod.ensure_panel_upstream_conf(addr, force_backup=bool(hot and standby.get("ok"))):
            _run(["nginx", "-t"], 10)
            _run(["systemctl", "reload", "nginx"], 15)
    except Exception as exc:
        standby = {**standby, "nginx_warn": str(exc)[:200]}

    r = _run(["systemctl", "restart", unit], 45)
    if not r.get("ok"):
        return {"ok": False, "error": (r.get("stderr") or "systemctl restart failed")[:300], "standby": standby}

    port = 8091 if "next" in unit else 8090
    deadline = time.time() + 40
    while time.time() < deadline:
        if _panel_health(port):
            if not hot:
                try:
                    stop_standby_panel()
                    import front as front_mod
                    front_mod.ensure_panel_upstream_conf(_SLOT_META[active_panel_slot()]["addr"])
                    _run(["nginx", "-t"], 10)
                    _run(["systemctl", "reload", "nginx"], 15)
                except Exception:
                    pass
            return {"ok": True, "unit": unit, "port": port, "standby": standby}
        time.sleep(0.5)

    if unit == primary:
        try:
            import front as front_mod
            other = _SLOT_META[standby_panel_slot()]["addr"]
            front_mod.ensure_panel_upstream_conf(other)
            PANEL_SLOT_FILE.write_text(standby_panel_slot() + "\n", encoding="utf-8")
            _run(["nginx", "-t"], 10)
            _run(["systemctl", "reload", "nginx"], 15)
            return {
                "ok": False,
                "flipped": True,
                "error": f"{unit} /health timeout — nginx flipped to {other}",
                "standby": standby,
            }
        except Exception as exc:
            return {"ok": False, "error": f"{unit} down; flip failed: {exc}", "standby": standby}
    return {"ok": False, "error": f"{unit} /health timeout", "standby": standby}


_HEAL_PRIMARY_FAILS = 0
_HEAL_LAST_RESTART = 0.0


def heal_panel_upstream() -> dict | None:
    """If primary /health is down but standby is up, flip nginx to standby. Else None.

    On low-RAM hosts hot-standby stays OFF — never auto-start the inactive slot and
    never flip nginx to a dead :8091. Brief /health timeouts under agent load must
    not restart the only panel process (that caused 502 loops on 2GB VPS).
    """
    global _HEAL_PRIMARY_FAILS, _HEAL_LAST_RESTART
    primary_slot = active_panel_slot()
    primary = _SLOT_META[primary_slot]
    standby_slot = standby_panel_slot()
    standby = _SLOT_META[standby_slot]
    hot = panel_hot_standby_enabled()
    if not hot:
        # Single-slot: no in-process /health probes, flip, or systemctl restart (watchdog
        # load + self-HTTP checks were wedging uvicorn on 2GB hosts). Keep nginx pinned.
        _HEAL_PRIMARY_FAILS = 0
        # install.sh dual-slot cutover sets this so we don't kill :8091 mid-update
        try:
            if Path("/etc/l2xpanel/updating").exists():
                return None
        except Exception:
            pass
        try:
            st = _run(["systemctl", "is-active", standby["unit"]], 5)
            if (st.get("stdout") or "").strip() in ("active", "activating"):
                stop_standby_panel()
        except Exception:
            pass
        try:
            import front as front_mod
            front_mod.ensure_panel_upstream_conf(primary["addr"])
            if PANEL_SLOT_FILE.read_text(encoding="utf-8").strip() != primary_slot:
                PANEL_SLOT_FILE.write_text(primary_slot + "\n", encoding="utf-8")
        except Exception:
            pass
        return None

    # Generous timeout: panel may be busy with agent/report storms
    primary_up = _panel_health(int(primary["port"]), timeout=5.0)
    standby_up = _panel_health(int(standby["port"]), timeout=2.0)
    if primary_up:
        _HEAL_PRIMARY_FAILS = 0
        try:
            ensure_standby_panel()
        except Exception:
            pass
        return None

    _HEAL_PRIMARY_FAILS += 1

    if not standby_up:
        ensure_standby_panel()
        if not _panel_health(int(standby["port"]), timeout=5.0):
            return {"ok": False, "error": "primary and standby /health down"}
    try:
        import front as front_mod
        front_mod.ensure_panel_upstream_conf(standby["addr"])
        PANEL_SLOT_FILE.write_text(standby_slot + "\n", encoding="utf-8")
        _run(["nginx", "-t"], 10)
        _run(["systemctl", "reload", "nginx"], 15)
        return {"ok": True, "flipped": True, "from": primary_slot, "to": standby_slot}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:300]}


def _in_panel_cgroup() -> bool:
    """True when this process lives inside a panel unit — stopping that unit would kill our children."""
    try:
        cg = Path("/proc/self/cgroup").read_text(encoding="utf-8")
    except OSError:
        return False
    return "l2xpanel.service" in cg or "l2xpanel-next.service" in cg


def _run_detached(cmd: list[str], env: dict, timeout: int = 900) -> dict:
    """Run cmd in a transient systemd unit so it survives the panel unit being stopped.

    The dual-slot cutover stops the old panel unit; with KillMode=control-group a plain
    child of the panel would be killed mid-update and leave the panel down.
    """
    passthrough = ("L2X_BRANCH", "SKIP_XRAY", "XRAY_VERSION", "L2X_REPO", "PATH", "HOME")
    try:
        UPDATE_RC.unlink(missing_ok=True)
    except OSError:
        pass
    quoted = " ".join("'" + c.replace("'", "'\\''") + "'" for c in cmd)
    script = (f"{quoted} >{UPDATE_LOG} 2>&1; rc=$?; echo $rc >{UPDATE_RC}; exit $rc")
    run = ["systemd-run", f"--unit={UPDATE_UNIT}", "--collect", "--quiet",
           "-p", "KillMode=process", "-p", f"RuntimeMaxSec={timeout}"]
    for k in passthrough:
        if env.get(k):
            run.append(f"--setenv={k}={env[k]}")
    run += ["/bin/bash", "-c", script]
    started = _run(run, 30, env=env)
    if not started["ok"]:
        err = (started.get("stderr") or "").strip()
        if "already" in err.lower() or "exists" in err.lower():
            return {"ok": False, "code": 1, "stdout": "", "stderr": "обновление панели уже выполняется"}
        return started
    deadline = time.time() + timeout + 30
    while time.time() < deadline:
        if UPDATE_RC.is_file():
            break
        time.sleep(2)
    try:
        log = UPDATE_LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        log = ""
    try:
        code = int(UPDATE_RC.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return {"ok": False, "code": 124, "stdout": log, "stderr": "таймаут обновления панели"}
    return {"ok": code == 0, "code": code, "stdout": log, "stderr": ""}


def _run(
    cmd: list[str] | str,
    timeout: int = 120,
    shell: bool = False,
    env: dict | None = None,
    cwd: str | None = None,
) -> dict:
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, shell=shell, env=env, cwd=cwd,
        )
        return {"ok": p.returncode == 0, "code": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "code": 127, "stdout": "", "stderr": str(exc)}


def _http(url: str, timeout: int = 30, data: bytes | None = None, headers: dict | None = None, method: str | None = None) -> bytes:
    hdr = {**UA, **(headers or {})}
    # Authenticated GitHub API raises the unauthenticated 60 req/h ceiling.
    if "api.github.com" in url and "Authorization" not in hdr and "authorization" not in hdr:
        tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
        if tok:
            hdr["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def start_job(name: str, fn, *args) -> str:
    job_id = f"{name}-{int(time.time())}"
    JOBS[job_id] = {"name": name, "status": "running", "log": "", "started": time.time()}
    # Preserve panel operator (login+IP) across the worker thread for TG notifications
    actor = ""
    try:
        import tgbot as _tg
        actor = _tg.get_actor()
    except Exception:
        actor = ""

    def runner():
        tok = None
        try:
            import tgbot as _tg
            tok = _tg.set_actor(actor)
        except Exception:
            tok = None
        try:
            res = fn(*args)
            JOBS[job_id]["status"] = "done" if res.get("ok") else "failed"
            # Prefer combining log + error: provision often returns a non-empty log
            # line ("provision X @ Y") even when SSH fails — without this the UI
            # hides the real error (e.g. "SSH: Authentication failed").
            log = str(res.get("log") or "").strip()
            err = str(res.get("error") or "").strip()
            if log and err and err not in log:
                JOBS[job_id]["log"] = f"{log}\n{err}"[:4000]
            else:
                JOBS[job_id]["log"] = (log or err or json.dumps(res, ensure_ascii=False))[:4000]
        except Exception as exc:  # noqa: BLE001
            JOBS[job_id]["status"] = "failed"
            JOBS[job_id]["log"] = str(exc)
        finally:
            if tok is not None:
                try:
                    import tgbot as _tg
                    _tg.reset_actor(tok)
                except Exception:
                    pass

    threading.Thread(target=runner, daemon=True).start()
    return job_id


# ---------------------------------------------------------------- xray core

def xray_releases(limit: int = 15) -> list[str]:
    try:
        data = json.loads(_http(f"https://api.github.com/repos/XTLS/Xray-core/releases?per_page={limit}", 20))
        return [r["tag_name"] for r in data if r.get("tag_name")]
    except Exception:
        return []


def version_tuple(v: str) -> tuple[int, ...]:
    """'v26.10.31' / '26.10.31' → (26, 10, 31); non-numeric parts are ignored."""
    nums = []
    for part in str(v or "").lstrip("vV").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        if digits == "":
            break
        nums.append(int(digits))
    return tuple(nums)


# Semver tags or main/master only — never shell metacharacters into update cmds.
_TAG_RE = re.compile(
    r"^(?:main|master|node|node-v?\d+(?:\.\d+)*(?:[._-][A-Za-z0-9]+)*|v?\d+(?:\.\d+)*(?:[._-][A-Za-z0-9]+)*)$",
    re.I,
)


def normalize_tag(version: str) -> str:
    v = str(version or "").strip()
    if not v or not _TAG_RE.fullmatch(v):
        return ""
    if v.lower() in ("main", "master", "node"):
        return v.lower()
    if v.lower().startswith("node-"):
        # Keep node-vX.Y.Z release tags as-is
        rest = v[5:]
        if rest and not rest.lower().startswith("v"):
            return f"node-v{rest}"
        return f"node-{rest}" if rest.lower().startswith("v") else v
    return v if v.startswith("v") or v.startswith("V") else f"v{v}"


PANEL_REPO = os.environ.get("L2X_REPO_API", "eliot-voodi/l2x-panel")


def _is_node_release_tag(tag: str) -> bool:
    """True for slim-node package tags (node / node-vX.Y.Z) — not panel releases."""
    t = str(tag or "").strip().lower()
    return t == "node" or t.startswith("node-")


def panel_releases(limit: int = 20, *, include_prerelease: bool = False) -> list[dict]:
    """GitHub **panel** releases newest-first (excludes slim ``node-v*`` tags)."""
    # Fetch extra so filtering node tags still fills the dropdown.
    fetch_n = max(int(limit or 20) * 2, 30)
    try:
        data = json.loads(_http(f"https://api.github.com/repos/{PANEL_REPO}/releases?per_page={fetch_n}", 20))
    except Exception:
        return []
    out = []
    for r in data:
        if r.get("draft") or not r.get("tag_name"):
            continue
        tag = str(r.get("tag_name") or "")
        if _is_node_release_tag(tag):
            continue
        if r.get("prerelease") and not include_prerelease:
            continue
        out.append({
            "tag": tag,
            "url": r.get("html_url") or "",
            "published": r.get("published_at") or "",
            "prerelease": bool(r.get("prerelease")),
            "notes": (r.get("body") or "")[:2000],
        })
        if len(out) >= int(limit or 20):
            break
    return out


def node_releases(limit: int = 20, *, include_prerelease: bool = False) -> list[dict]:
    """GitHub slim-node releases (``node-v*``) newest-first — for Node installs only."""
    fetch_n = max(int(limit or 20) * 2, 40)
    try:
        data = json.loads(_http(f"https://api.github.com/repos/{PANEL_REPO}/releases?per_page={fetch_n}", 20))
    except Exception:
        return []
    out = []
    for r in data:
        if r.get("draft") or not r.get("tag_name"):
            continue
        tag = str(r.get("tag_name") or "")
        if not _is_node_release_tag(tag):
            continue
        if r.get("prerelease") and not include_prerelease:
            continue
        out.append({
            "tag": tag,
            "url": r.get("html_url") or "",
            "published": r.get("published_at") or "",
            "prerelease": bool(r.get("prerelease")),
            "notes": (r.get("body") or "")[:2000],
        })
        if len(out) >= int(limit or 20):
            break
    return out


def panel_latest(include_prerelease: bool = False) -> dict:
    """Newest L2X Panel release on GitHub."""
    releases = panel_releases(15, include_prerelease=include_prerelease)
    if not releases:
        try:
            raw = _http(f"https://raw.githubusercontent.com/{PANEL_REPO}/main/VERSION", 15).decode().strip()
            return {"ok": True, "tag": raw if raw.startswith("v") else f"v{raw}", "url": "", "published": "",
                    "prerelease": False, "notes": ""}
        except Exception as exc:
            return {"ok": False, "error": f"нет релизов: {exc}"}
    best = max(releases, key=lambda r: version_tuple(r["tag"]))
    return {
        "ok": True,
        "tag": best["tag"],
        "url": best.get("url") or "",
        "published": best.get("published") or "",
        "prerelease": bool(best.get("prerelease")),
        "notes": best.get("notes") or "",
    }


def tunnel_goarch() -> str:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "arm64"
    return "amd64"


def tunnel_release_asset_urls(tag: str = "", *, kind: str = "agent") -> list[str]:
    """Ordered GitHub release asset URLs for l2x-tunnel-agent / l2x-tunneld / l2x-dnsd."""
    tag = normalize_tag(tag)
    if not tag:
        try:
            raw = Path("/opt/l2xpanel/VERSION").read_text(encoding="utf-8").strip().splitlines()[0]
            tag = normalize_tag(raw)
        except OSError:
            tag = ""
    if not tag:
        return []
    arch = tunnel_goarch()
    base = f"https://github.com/{PANEL_REPO}/releases/download/{tag}"
    if kind == "agent":
        name = "l2x-tunnel-agent"
    elif kind == "dnsd":
        name = "l2x-dnsd"
    else:
        name = "l2x-tunneld"
    urls = [
        f"{base}/{name}-linux-{arch}",
        f"{base}/{name}",  # amd64 stable alias from CI
    ]
    # Prefer arch-specific first; drop duplicate if same
    out, seen = [], set()
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def install_tunnel_binaries_from_github(tag: str = "") -> dict:
    """Download tunnel binaries from GitHub Release into /usr/local/bin + /var/www/l2x-public.

    Assets (CI workflow tunnel-binaries.yml):
      l2x-tunnel-agent / l2x-tunnel-agent-linux-amd64|arm64
      l2x-tunneld / l2x-tunneld-linux-amd64|arm64
      l2x-dnsd / l2x-dnsd-linux-amd64|arm64
    """
    tag = normalize_tag(tag)
    if not tag:
        try:
            tag = normalize_tag(
                Path("/opt/l2xpanel/VERSION").read_text(encoding="utf-8").strip().splitlines()[0]
            )
        except OSError:
            tag = ""
    if not tag:
        return {"ok": False, "error": "no VERSION/tag"}

    pub = Path("/var/www/l2x-public")
    try:
        pub.mkdir(parents=True, exist_ok=True)
        Path("/usr/local/bin").mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    # Prefer direct download URLs (no API). Walk a few prior patch tags if CI
    # has not published assets for VERSION yet, or API is rate-limited.
    tags_try = [tag]
    vt = version_tuple(tag)
    if len(vt) >= 3:
        major, minor, patch = vt[0], vt[1], vt[2]
        for i in range(1, 12):
            if patch - i < 0:
                break
            t = f"v{major}.{minor}.{patch - i}"
            if t not in tags_try:
                tags_try.append(t)
    try:
        for r in panel_releases(8):
            t = normalize_tag(r.get("tag") or "")
            if t and t not in tags_try:
                tags_try.append(t)
            if len(tags_try) >= 16:
                break
    except Exception:
        pass

    installed: list[str] = []
    errors: list[str] = []
    for kind, dest_name in (
        ("agent", "l2x-tunnel-agent"),
        ("tunneld", "l2x-tunneld"),
        ("dnsd", "l2x-dnsd"),
    ):
        blob = b""
        used = ""
        for try_tag in tags_try:
            for url in tunnel_release_asset_urls(try_tag, kind=kind):
                try:
                    blob = _http(url, 180)
                    if blob and len(blob) > 1000:
                        used = url
                        break
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{url}: {exc}")
                    blob = b""
            if blob:
                break
        if not blob:
            continue
        for dest in (Path("/usr/local/bin") / dest_name, pub / dest_name):
            try:
                tmp = Path(str(dest) + ".new")
                tmp.write_bytes(blob)
                os.chmod(tmp, 0o755)
                os.replace(tmp, dest)
            except OSError as exc:
                errors.append(f"{dest}: {exc}")
                continue
        installed.append(f"{dest_name}←{used}")

    # Restart portal if we refreshed it
    if any(x.startswith("l2x-tunneld") for x in installed):
        try:
            subprocess.run(
                ["systemctl", "restart", "l2x-tunneld"],
                capture_output=True, timeout=30, check=False,
            )
        except Exception:
            pass
    if any(x.startswith("l2x-dnsd") for x in installed):
        try:
            subprocess.run(
                ["systemctl", "restart", "l2x-dnsd"],
                capture_output=True, timeout=30, check=False,
            )
        except Exception:
            pass

    ok = any(x.startswith("l2x-tunnel-agent") for x in installed)
    missing = [
        name for kind, name in (
            ("agent", "l2x-tunnel-agent"),
            ("tunneld", "l2x-tunneld"),
            ("dnsd", "l2x-dnsd"),
        )
        if not any(x.startswith(name) for x in installed)
    ]
    if ok:
        err = f"partial: missing {', '.join(missing)}" if missing else ""
    else:
        err = (
            f"assets missing on GitHub Release {tag} "
            f"(need l2x-tunnel-agent; tried {len(tags_try)} tags). "
            + ("; ".join(errors[-4:]) or "upload tunnel-binaries CI assets")
        )
    return {
        "ok": ok,
        "tag": tag,
        "installed": installed,
        "missing": missing,
        "error": err,
        "public": str(pub / "l2x-tunnel-agent"),
    }


def update_node(version: str = "", *, skip_xray: bool | None = None) -> dict:
    """Update slim L2X node package via install-node.sh (branch ``node`` / tag node-v*)."""
    raw = str(version or "").strip()
    if not raw:
        tag = "node"
    elif raw.lower() in ("node", "main"):
        tag = "node"
    elif raw.lower().startswith("node-"):
        tag = normalize_tag(raw) or raw
    else:
        # 0.1.0 / v0.1.0 → node-v0.1.0
        base = normalize_tag(raw) or raw
        tag = f"node-v{base.lstrip('vV')}"
    env = os.environ.copy()
    env["L2X_BRANCH"] = tag or env.get("L2X_BRANCH") or "node"
    if skip_xray is None or skip_xray:
        env["SKIP_XRAY"] = "1"
    script = Path("/usr/local/bin/l2x-node")
    if script.exists():
        cmd = [str(script), "update"]
        if tag:
            cmd.append(tag)
    else:
        # Bootstrap from GitHub node branch
        url = "https://raw.githubusercontent.com/eliot-voodi/l2x-panel/node/install-node.sh"
        cmd = ["bash", "-c", f"curl -fsSL {url} | bash -s -- --update {tag}".rstrip()]
    r = _run(cmd, timeout=900, env=env)
    log = (r.get("stdout") or "")[-3000:] + ("\n" + (r.get("stderr") or "")[-1000:] if r.get("stderr") else "")
    ver = ""
    for p in (Path("/opt/l2x-node/NODE_VERSION"), Path("/opt/l2xpanel/NODE_VERSION"), Path("/opt/l2x-node/VERSION")):
        try:
            ver = p.read_text(encoding="utf-8").strip().splitlines()[0]
            if ver:
                break
        except OSError:
            continue
    ok = bool(r.get("ok"))
    return {
        "ok": ok,
        "log": log or f"exit {r.get('code')}",
        "version": ver,
        "requested": tag or "node",
        "install_kind": "node",
        "error": "" if ok else (r.get("stderr") or log[-500:] or "node update failed"),
    }


def update_panel(version: str = "", *, skip_xray: bool | None = None, full: bool = False) -> dict:
    """Run install.sh --update/--update-full [TAG] (keeps data).

    Fast path (default, nginx mode): dual-slot cutover — download into the inactive slot,
    start the second service, /health, one nginx upstream flip, then stop the old unit.
    The previous slot tree is kept for the next rollback/update. ``full=True`` also
    refreshes apt/xray/nginx before the same cutover.

    ``version`` pins/rolls back to a GitHub release tag (e.g. v1.9.72).
    """
    tag = normalize_tag(version)
    env = os.environ.copy()
    if tag:
        env["L2X_BRANCH"] = tag
        if skip_xray is None:
            skip_xray = True
    if skip_xray or not full:
        env["SKIP_XRAY"] = "1"
    elif "SKIP_XRAY" in env:
        env.pop("SKIP_XRAY", None)

    if not Path("/usr/local/bin/l2x").exists():
        return {
            "ok": False,
            "error": "нет /usr/local/bin/l2x — обновите панель через install.sh на хосте "
                     "(curl|bash fallback отключён)",
            "log": "",
        }
    if version and not tag:
        return {"ok": False, "error": "недопустимый version tag", "log": ""}
    # l2x update [TAG] → fast; l2x update --full [TAG] → full
    cmd = ["/usr/local/bin/l2x", "update"]
    if full:
        cmd.append("--full")
    if tag:
        cmd.append(tag)
    if _in_panel_cgroup() and shutil.which("systemd-run"):
        r = _run_detached(cmd, env, timeout=900)
    else:
        r = _run(cmd, timeout=900, env=env)
    log = (r.get("stdout") or "")[-3000:] + ("\n" + (r.get("stderr") or "")[-1000:] if r.get("stderr") else "")
    # install.sh dies (nonzero) after successful rollback — treat as failed update
    rolled = "восстановлена" in (log or "").lower() or "rolled back" in (log or "").lower()
    ver = ""
    try:
        ver = Path("/opt/l2xpanel/VERSION").read_text(encoding="utf-8").strip().splitlines()[0]
    except OSError:
        pass
    ok = bool(r.get("ok")) and not rolled
    tunnel_bins: dict = {}
    if ok:
        try:
            tunnel_bins = install_tunnel_binaries_from_github(normalize_tag(ver) or tag)
            if tunnel_bins.get("installed"):
                log += "\ntunnel bins: " + ", ".join(tunnel_bins["installed"])
            elif tunnel_bins.get("error"):
                log += f"\ntunnel bins: {tunnel_bins.get('error')}"
        except Exception as exc:  # noqa: BLE001
            tunnel_bins = {"ok": False, "error": str(exc)}
            log += f"\ntunnel bins: {exc}"
    return {
        "ok": ok,
        "log": log or f"exit {r.get('code')}",
        "version": ver,
        "requested": tag or "latest",
        "rolled_back": rolled,
        "tunnel_bins": tunnel_bins,
        "error": "" if ok else (r.get("stderr") or log[-500:] or "update failed"),
    }


def rollback_panel(version: str) -> dict:
    """Install a specific older (or any) panel release tag."""
    tag = normalize_tag(version)
    if not tag:
        return {"ok": False, "error": "укажите версию панели (например v1.9.72)"}
    return update_panel(tag, skip_xray=True)


def xray_latest(include_prerelease: bool = False) -> dict:
    """Newest Xray-core release on GitHub: {ok, tag, url, published, prerelease, notes} or {ok: False, error}."""
    try:
        data = json.loads(_http("https://api.github.com/repos/XTLS/Xray-core/releases?per_page=20", 20))
    except Exception as exc:
        return {"ok": False, "error": f"GitHub: {exc}"}
    best = None
    for r in data:
        if r.get("draft") or not r.get("tag_name"):
            continue
        if r.get("prerelease") and not include_prerelease:
            continue
        if best is None or version_tuple(r["tag_name"]) > version_tuple(best["tag_name"]):
            best = r
    if not best:
        return {"ok": False, "error": "нет подходящих релизов"}
    return {
        "ok": True,
        "tag": best["tag_name"],
        "url": best.get("html_url") or "",
        "published": best.get("published_at") or "",
        "prerelease": bool(best.get("prerelease")),
        "notes": (best.get("body") or "")[:4000],
    }


def _xray_asset() -> str:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "Xray-linux-arm64-v8a.zip"
    if m.startswith("armv7"):
        return "Xray-linux-arm32-v7a.zip"
    return "Xray-linux-64.zip"


def _xray_bin_version(path: Path) -> str:
    r = _run([str(path), "version"], 15)
    if not r.get("ok"):
        return ""
    # "Xray 26.10.31 (Xray, Penetrates Everything.) ..."
    line = (r.get("stdout") or "").splitlines()[0] if r.get("stdout") else ""
    parts = line.split()
    for i, p in enumerate(parts):
        if p.lower() == "xray" and i + 1 < len(parts):
            return parts[i + 1].lstrip("vV")
        if p[:1].isdigit():
            return p.lstrip("vV")
    return ""


def ensure_xray_backup() -> dict:
    """Keep a local xray.bak of the running binary so rollback works before the first panel update."""
    backup = XRAY_BIN.with_suffix(".bak")
    meta = XRAY_BIN.with_suffix(".bak.version")
    if backup.is_file():
        return xray_backup_info()
    if not XRAY_BIN.is_file():
        return {"ok": False, "exists": False, "version": "", "path": str(backup)}
    try:
        shutil.copy2(XRAY_BIN, backup)
        os.chmod(backup, 0o755)
        ver = _xray_bin_version(XRAY_BIN)
        meta.write_text(ver or "", encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "exists": False, "version": "", "path": str(backup), "error": str(exc)}
    return xray_backup_info()


def xray_backup_info() -> dict:
    """Info about the previous binary saved as xray.bak during the last install."""
    backup = XRAY_BIN.with_suffix(".bak")
    meta = XRAY_BIN.with_suffix(".bak.version")
    if not backup.is_file():
        return {"ok": False, "exists": False, "version": "", "path": str(backup)}
    ver = ""
    if meta.is_file():
        try:
            ver = meta.read_text(encoding="utf-8").strip().splitlines()[0].lstrip("vV")
        except OSError:
            ver = ""
    if not ver:
        ver = _xray_bin_version(backup)
    return {
        "ok": True,
        "exists": True,
        "version": ver,
        "path": str(backup),
        "mtime": int(backup.stat().st_mtime),
    }


def _migrate_live_xray_config(log: list[str]) -> dict:
    """Flatten nested outbound settings so Xray 26.12+ can load the live config."""
    cfg_path = Path(os.environ.get("XRAY_CONFIG", "/etc/xray/config.json"))
    if not cfg_path.is_file():
        return {"ok": True}
    try:
        import protocols as P
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"не удалось прочитать {cfg_path}: {exc}"}
    if not isinstance(raw, dict):
        return {"ok": False, "error": f"{cfg_path}: ожидался JSON-объект"}
    before = json.dumps(raw.get("outbounds"), ensure_ascii=False, sort_keys=True)
    P.flatten_config_outbounds(raw)
    after = json.dumps(raw.get("outbounds"), ensure_ascii=False, sort_keys=True)
    if before == after:
        return {"ok": True}
    tmp = cfg_path.with_name(cfg_path.stem + ".flat.json")
    tmp.write_text(json.dumps(raw, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    if XRAY_BIN.is_file():
        check = _run([str(XRAY_BIN), "run", "-test", "-config", str(tmp)], 60)
        if not check["ok"]:
            tmp.unlink(missing_ok=True)
            return {
                "ok": False,
                "error": "миграция outbound не проходит текущий xray -test:\n"
                + (check["stderr"] or check["stdout"])[-1500:],
            }
    os.replace(tmp, cfg_path)
    try:
        os.chmod(cfg_path, 0o644)
    except OSError:
        pass
    log.append("outbound settings flattened for Xray 26.12+")
    return {"ok": True}


def _activate_xray_binary(new_bin: Path, *, label: str) -> dict:
    """Replace live binary with new_bin (already executable), test config, restart."""
    cfg = os.environ.get("XRAY_CONFIG", "/etc/xray/config.json")
    log = [label]
    migrated = _migrate_live_xray_config(log)
    if not migrated.get("ok"):
        return {"ok": False, "error": migrated.get("error") or "миграция конфига не удалась", "log": "\n".join(log)}
    if Path(cfg).exists():
        check = _run([str(new_bin), "run", "-test", "-config", cfg], 60)
        if not check["ok"]:
            return {
                "ok": False,
                "error": "конфиг не проходит xray -test:\n" + (check["stderr"] or check["stdout"])[-1500:],
                "log": "\n".join(log),
            }
        log.append("config test: ok")
    # Swap: keep current as .bak so rollback can be undone
    backup = XRAY_BIN.with_suffix(".bak")
    meta = XRAY_BIN.with_suffix(".bak.version")
    had_old = XRAY_BIN.exists()
    prev_ver = _xray_bin_version(XRAY_BIN) if had_old else ""
    tmp_live = XRAY_BIN.with_suffix(".swap")
    if had_old:
        shutil.copy2(XRAY_BIN, tmp_live)
    os.replace(new_bin, XRAY_BIN)
    if had_old and tmp_live.exists():
        os.replace(tmp_live, backup)
        try:
            meta.write_text(prev_ver or "", encoding="utf-8")
        except OSError:
            pass
    r = _run(["systemctl", "restart", "xray"], 30)
    time.sleep(3)
    active = _run(["systemctl", "is-active", "xray"])["stdout"].strip() == "active"
    if not (r["ok"] and active):
        if had_old and backup.exists():
            os.replace(backup, XRAY_BIN)
            _run(["systemctl", "restart", "xray"], 30)
        return {
            "ok": False,
            "error": f"Xray не запустился после {label}\n{(r.get('stderr') or '')[-800:]}",
            "log": "\n".join(log),
        }
    ver = _xray_bin_version(XRAY_BIN)
    log.append(f"active version={ver or '?'}")
    return {"ok": True, "log": "\n".join(log), "version": ver}


def install_xray(version: str) -> dict:
    version = normalize_tag(version)
    if not version:
        return {"ok": False, "error": "не указана версия Xray"}
    url = f"https://github.com/XTLS/Xray-core/releases/download/{version}/{_xray_asset()}"
    try:
        blob = _http(url, 180)
    except Exception as exc:
        return {"ok": False, "error": f"download {url}: {exc}"}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        data = z.read("xray")
    tmp = XRAY_BIN.with_suffix(".new")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o755)
    test = _run([str(tmp), "version"])
    if not test["ok"]:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "error": test["stderr"] or "new binary does not run"}
    res = _activate_xray_binary(tmp, label=f"downloaded {version}")
    if res.get("ok"):
        res["version"] = version.lstrip("vV")
    else:
        tmp.unlink(missing_ok=True)
    return res


def rollback_xray(version: str = "") -> dict:
    """Roll Xray back to ``version`` from GitHub, or to local ``xray.bak`` if version empty."""
    tag = normalize_tag(version)
    if tag:
        return install_xray(tag)
    info = xray_backup_info()
    if not info.get("exists"):
        return {"ok": False, "error": "нет локального xray.bak — укажите версию из GitHub releases"}
    bak = Path(info["path"])
    # Copy bak to .new so _activate can move current → bak (undo path)
    tmp = XRAY_BIN.with_suffix(".new")
    shutil.copy2(bak, tmp)
    os.chmod(tmp, 0o755)
    label = f"rollback from bak ({info.get('version') or 'unknown'})"
    return _activate_xray_binary(tmp, label=label)


def xray_control(action: str) -> dict:
    if action not in ("start", "stop", "restart"):
        return {"ok": False, "error": "bad action", "stderr": "bad action"}
    return _run(["systemctl", action, "xray"], 30)


# ---------------------------------------------------------------- geo

GEO_SOURCES = {
    "geoip.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    "geosite.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
}

# Optional packs (Loyalsoldier core + IR + RU). Use in routes as ext:filename.dat:tag
GEO_PACKS = {
    "iran": {
        "title": "Iran rules (chocolate4u)",
        "hint": "ext:geoip_IR.dat:ir · ext:geosite_IR.dat:ir",
        "files": [
            {"name": "geoip_IR.dat", "url": "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"},
            {"name": "geosite_IR.dat", "url": "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat"},
        ],
    },
    "russia": {
        "title": "Russia rules (runetfreedom)",
        "hint": "ext:geoip_RU.dat:ru · ext:geosite_RU.dat:ru",
        "files": [
            {"name": "geoip_RU.dat", "url": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat"},
            {"name": "geosite_RU.dat", "url": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat"},
        ],
    },
}


def geo_pack_files(key: str) -> list[dict]:
    """Return [{name, url}, ...] for a GEO_PACKS key."""
    pack = GEO_PACKS.get(key) or {}
    return list(pack.get("files") or [])


def install_geo_packs(keys: list[str], *, custom: list[dict] | None = None) -> dict:
    """Download core Loyalsoldier geo + selected regional packs."""
    extra: list[dict] = list(custom or [])
    seen = {str(x.get("name") or "") for x in extra}
    for key in keys:
        for f in geo_pack_files(key):
            name = str(f.get("name") or "")
            if name and name not in seen:
                extra.append({"name": name, "url": f.get("url")})
                seen.add(name)
    return update_geo(extra)


def update_geo(custom: list[dict] | None = None) -> dict:
    import security as sec
    GEO_DIR.mkdir(parents=True, exist_ok=True)
    log = []
    sources = dict(GEO_SOURCES)
    for item in custom or []:
        name = str(item.get("name") or "").strip()
        if name and item.get("url"):
            try:
                safe = sec.validate_outbound_url(str(item["url"]), allow_http=False)
            except ValueError as exc:
                log.append(f"{name}: BLOCKED {exc}")
                continue
            sources[name if name.endswith(".dat") else f"{name}.dat"] = safe
    ok = True
    for name, url in sources.items():
        try:
            # Built-in GitHub sources are fixed; custom already validated above
            if name not in GEO_SOURCES:
                sec.validate_outbound_url(url, allow_http=False)
            data = _http(url, 180)
            if len(data) < 1024:
                raise ValueError("file too small")
            tmp = GEO_DIR / f"{name}.tmp"
            tmp.write_bytes(data)
            os.replace(tmp, GEO_DIR / name)
            log.append(f"{name}: {len(data) // 1024} KB")
        except Exception as exc:
            ok = False
            log.append(f"{name}: ERROR {exc}")
    xr = _run(["systemctl", "restart", "xray"], 30)
    if not xr.get("ok"):
        ok = False
        log.append(f"xray restart: {xr.get('stderr') or xr.get('stdout') or 'fail'}")
    else:
        log.append("xray: restarted")
    return {"ok": ok, "log": "\n".join(log)}


def geo_files() -> list[dict]:
    if not GEO_DIR.exists():
        return []
    return [
        {"name": p.name, "size": p.stat().st_size, "mtime": int(p.stat().st_mtime)}
        for p in sorted(GEO_DIR.glob("*.dat"))
    ]


def geo_missing_core() -> list[str]:
    """Return core geoip/geosite names that are missing or empty."""
    missing = []
    for name in GEO_SOURCES:
        p = GEO_DIR / name
        if not p.is_file() or p.stat().st_size < 1024:
            missing.append(name)
    return missing


# ---------------------------------------------------------------- logs

def journal(unit: str, lines: int = 300, grep: str = "") -> str:
    cmd = ["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"]
    if grep:
        cmd += ["-g", grep]
    r = _run(cmd, 20)
    return r["stdout"] or r["stderr"]


def ensure_ports_open(ports) -> list[str]:
    """Allow inbound TCP/UDP on direct inbound ports (ufw if active, else iptables). Idempotent."""
    done: list[str] = []
    ports = sorted({int(p) for p in ports or [] if 1 <= int(p) <= 65535})
    if not ports:
        return done
    ufw = shutil.which("ufw")
    ufw_on = bool(ufw) and "Status: active" in (_run([ufw, "status"], 15).get("stdout") or "")
    ipt = shutil.which("iptables")
    for port in ports:
        if ufw_on:
            _run([ufw, "allow", str(port)], 15)
            done.append(f"ufw {port}")
            continue
        if not ipt:
            continue
        for proto in ("tcp", "udp"):
            rule = ["INPUT", "-p", proto, "--dport", str(port), "-j", "ACCEPT"]
            if not _run([ipt, "-C", *rule], 10).get("ok"):
                _run([ipt, "-I", *rule], 10)
                done.append(f"iptables {proto}/{port}")
    if done and not ufw_on and shutil.which("netfilter-persistent"):
        _run(["netfilter-persistent", "save"], 30)
    return done


def xray_debug_capture(seconds: int = 20, grep: str = "", lines: int = 400) -> dict:
    """Run Xray with loglevel=debug for a short window, return its journal, restore config."""
    import time as _time

    seconds = max(5, min(90, int(seconds or 20)))
    cfg_path = Path("/etc/xray/config.json")
    if not cfg_path.is_file():
        return {"ok": False, "error": "нет /etc/xray/config.json", "text": ""}
    original = cfg_path.read_text(encoding="utf-8")
    try:
        cfg = json.loads(original)
    except ValueError as e:
        return {"ok": False, "error": f"bad config: {e}", "text": ""}
    cfg.setdefault("log", {})["loglevel"] = "debug"
    since = _time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        _run(["systemctl", "restart", "xray"], 30)
        _time.sleep(seconds)
    finally:
        cfg_path.write_text(original, encoding="utf-8")
        _run(["systemctl", "restart", "xray"], 30)
    cmd = ["journalctl", "-u", "xray", "--since", since, "--no-pager", "-o", "cat"]
    if grep:
        cmd += ["-g", grep]
    r = _run(cmd, 30)
    text = "\n".join((r["stdout"] or r["stderr"] or "").splitlines()[-max(50, min(3000, lines)):])
    return {"ok": True, "error": "", "text": text, "seconds": seconds}


def tail(path: str, lines: int = 300) -> str:
    p = Path(path)
    if not p.exists():
        return f"{path}: нет файла (включите access log в настройках Xray)"
    r = _run(["tail", "-n", str(lines), str(p)], 10)
    return r["stdout"]


# ---------------------------------------------------------------- BBR

PERF_SYSCTL_PATH = Path("/etc/sysctl.d/99-l2xpanel-perf.conf")
PERF_MODULES_PATH = Path("/etc/modules-load.d/l2x-perf.conf")
PERF_EPHEMERAL_LOW = 10240
# Keep in sync with tunnel/internal/netperf (Go agents on hosts without the panel).
PERF_FIXED_RESERVED = (11080, 11081, 18080, 19100)


def _mem_total_mb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 1024


def _listening_ports(min_port: int) -> set[int]:
    ports: set[int] = set()
    for name, listen_state in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        try:
            lines = Path(f"/proc/net/{name}").read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != listen_state:
                continue
            try:
                port = int(parts[1].rsplit(":", 1)[1], 16)
            except (ValueError, IndexError):
                continue
            if port >= min_port:
                ports.add(port)
    return ports


def perf_sysctl_body(mem_mb: int | None = None, reserved: set[int] | None = None) -> str:
    mem = _mem_total_mb() if mem_mb is None else mem_mb
    if mem >= 3500:
        buf, ct = 67108864, 1048576
    elif mem >= 1800:
        buf, ct = 33554432, 524288
    else:
        buf, ct = 16777216, 262144
    if reserved is None:
        reserved = set(PERF_FIXED_RESERVED) | _listening_ports(PERF_EPHEMERAL_LOW)
    res = ",".join(str(p) for p in sorted(reserved))
    lines = [
        f"# managed by l2x-panel — network perf (RAM {mem} MB)",
        "net.core.default_qdisc = fq",
        "net.ipv4.tcp_congestion_control = bbr",
        f"net.core.rmem_max = {buf}",
        f"net.core.wmem_max = {buf}",
        "net.core.rmem_default = 1048576",
        "net.core.wmem_default = 1048576",
        f"net.ipv4.tcp_rmem = 4096 131072 {buf}",
        f"net.ipv4.tcp_wmem = 4096 65536 {buf}",
        "net.ipv4.udp_rmem_min = 16384",
        "net.ipv4.udp_wmem_min = 16384",
        "net.core.netdev_max_backlog = 16384",
        "net.core.somaxconn = 65535",
        "net.ipv4.tcp_max_syn_backlog = 65535",
        f"net.ipv4.ip_local_port_range = {PERF_EPHEMERAL_LOW} 65535",
    ]
    if res:
        lines.append(f"net.ipv4.ip_local_reserved_ports = {res}")
    lines += [
        "net.ipv4.tcp_notsent_lowat = 16384",
        "net.ipv4.tcp_fastopen = 3",
        "net.ipv4.tcp_slow_start_after_idle = 0",
        "net.ipv4.tcp_mtu_probing = 1",
        f"-net.netfilter.nf_conntrack_max = {ct}",
    ]
    return "\n".join(lines) + "\n"


PERF_SYSCTL_BODY = perf_sysctl_body(mem_mb=1024, reserved=set(PERF_FIXED_RESERVED))


def bbr_status() -> dict:
    cc = _run(["sysctl", "-n", "net.ipv4.tcp_congestion_control"])["stdout"].strip()
    qd = _run(["sysctl", "-n", "net.core.default_qdisc"])["stdout"].strip()
    return {"enabled": cc == "bbr", "congestion": cc, "qdisc": qd}


def bbr_set(enable: bool) -> dict:
    conf = Path("/etc/sysctl.d/99-l2x-bbr.conf")
    if enable:
        conf.write_text("net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n")
        try:
            PERF_SYSCTL_PATH.write_text(perf_sysctl_body(), encoding="utf-8")
        except OSError:
            pass
    else:
        conf.write_text("net.core.default_qdisc=fq_codel\nnet.ipv4.tcp_congestion_control=cubic\n")
    r = _run(["sysctl", "-p", str(conf)])
    if enable and PERF_SYSCTL_PATH.is_file():
        _run(["sysctl", "-e", "-p", str(PERF_SYSCTL_PATH)])
    return {"ok": r["ok"], **bbr_status(), "error": r["stderr"]}


def _physical_ifaces() -> list[str]:
    """Non-loopback NICs that have a backing device (skip veth/bridge/docker)."""
    root = Path("/sys/class/net")
    if not root.is_dir():
        return []
    out: list[str] = []
    for p in sorted(root.iterdir()):
        name = p.name
        if name == "lo" or not (p / "device").exists():
            continue
        out.append(name)
    return out


def ensure_iface_fq() -> dict:
    """Apply `tc qdisc … fq` on physical NICs.

    ``net.core.default_qdisc=fq`` only affects *new* interfaces / after reboot —
    existing eth0 often stays on fq_codel until replaced explicitly (needed for BBR).
    """
    changed: list[str] = []
    errors: list[str] = []
    for iface in _physical_ifaces():
        cur = _run(["tc", "qdisc", "show", "dev", iface])
        text = (cur.get("stdout") or "").strip()
        root = ""
        for line in text.splitlines():
            if " root" in line:
                root = line
                break
        if not root and text:
            root = text.splitlines()[0]
        # Already fq (but not fq_codel)
        if re.search(r"\bqdisc\s+fq\s", root) and "fq_codel" not in root:
            continue
        r = _run(["tc", "qdisc", "replace", "dev", iface, "root", "fq"])
        if r.get("ok"):
            changed.append(iface)
        else:
            err = (r.get("stderr") or r.get("stdout") or "tc failed").strip()
            errors.append(f"{iface}: {err}")
    return {"ok": not errors, "changed": changed, "errors": errors}


def ensure_low_ram_swap(min_ram_mb: int = 1800, size_gb: int = 2) -> dict:
    """On small VMs without swap, add a swapfile so peaks don't OOM-kill Xray/panel."""
    mem = _mem_total_mb()
    swap_total = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("SwapTotal:"):
                swap_total = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass
    if mem >= min_ram_mb or swap_total > 0:
        return {"ok": True, "skipped": True, "mem_mb": mem, "swap_kb": swap_total}
    path = Path("/swapfile")
    created = False
    if not path.exists():
        # Prefer fallocate; fall back to dd
        r = _run(["fallocate", "-l", f"{size_gb}G", str(path)])
        if not r.get("ok"):
            r = _run(["dd", "if=/dev/zero", f"of={path}", "bs=1M", f"count={size_gb * 1024}", "status=none"])
            if not r.get("ok"):
                return {"ok": False, "error": r.get("stderr") or "create swapfile failed", "mem_mb": mem}
        created = True
    try:
        os.chmod(path, 0o600)
    except OSError:
        _run(["chmod", "600", str(path)])
    _run(["mkswap", str(path)])
    r = _run(["swapon", str(path)])
    if not r.get("ok") and "Device or resource busy" not in (r.get("stderr") or ""):
        return {"ok": False, "error": r.get("stderr") or "swapon failed", "mem_mb": mem, "created": created}
    fstab = Path("/etc/fstab")
    try:
        fst = fstab.read_text(encoding="utf-8") if fstab.is_file() else ""
        if "/swapfile" not in fst:
            with fstab.open("a", encoding="utf-8") as fh:
                fh.write("\n/swapfile none swap sw 0 0\n")
    except OSError as exc:
        return {"ok": False, "error": f"fstab: {exc}", "mem_mb": mem, "created": created}
    swap_conf = Path("/etc/sysctl.d/99-l2xpanel-swap.conf")
    try:
        swap_conf.write_text("vm.swappiness = 10\n", encoding="utf-8")
        _run(["sysctl", "-e", "-p", str(swap_conf)])
    except OSError:
        _run(["sysctl", "-w", "vm.swappiness=10"])
    return {"ok": True, "created": created, "mem_mb": mem, "size_gb": size_gb, "path": str(path)}


def ensure_network_perf() -> dict:
    """Idempotent: BBR, buffers, backlog, iface fq qdisc, and low-RAM swapfile."""
    body = perf_sysctl_body()
    try:
        cur = (PERF_SYSCTL_PATH.read_text(encoding="utf-8") if PERF_SYSCTL_PATH.is_file() else "")
    except OSError:
        cur = ""
    wrote = False
    if cur.strip() != body.strip():
        try:
            PERF_SYSCTL_PATH.write_text(body, encoding="utf-8")
            wrote = True
        except OSError as exc:
            return {"ok": False, "error": str(exc), **bbr_status()}
    try:
        if not PERF_MODULES_PATH.is_file():
            PERF_MODULES_PATH.parent.mkdir(parents=True, exist_ok=True)
            PERF_MODULES_PATH.write_text("tcp_bbr\n", encoding="utf-8")
    except OSError:
        pass
    _run(["modprobe", "tcp_bbr"])
    r = _run(["sysctl", "-e", "-p", str(PERF_SYSCTL_PATH)])
    fq = ensure_iface_fq()
    swap = ensure_low_ram_swap()
    st = bbr_status()
    err_parts = []
    if not r["ok"]:
        err_parts.append(r["stderr"] or "sysctl")
    if not fq.get("ok") and fq.get("errors"):
        err_parts.append("fq: " + "; ".join(fq["errors"][:3]))
    if not swap.get("ok") and swap.get("error"):
        err_parts.append("swap: " + str(swap["error"]))
    return {
        "ok": r["ok"] and st.get("enabled") and fq.get("ok", True) and swap.get("ok", True),
        "wrote": wrote,
        "fq": fq,
        "swap": swap,
        "error": "; ".join(err_parts),
        **st,
    }


# ---------------------------------------------------------------- ACME

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


ACME_WEBROOT = Path("/var/www/l2x-acme")
# Standalone fallback: free :80 for the challenge by stopping whichever reverse proxy holds it
_PROXY_UNITS = "nginx caddy"
ACME_PRE_HOOK = (f"for s in {_PROXY_UNITS}; do systemctl is-active -q $s && systemctl stop $s "
                 "&& touch /run/l2x-acme-$s; done; true")
ACME_POST_HOOK = (f"for s in {_PROXY_UNITS}; do [ -f /run/l2x-acme-$s ] && rm -f /run/l2x-acme-$s "
                  "&& systemctl start $s; done; true")
_ACME_HOME = Path("/root/.acme.sh")
_ACME_LE_CA_CONF = _ACME_HOME / "ca/acme-v02.api.letsencrypt.org/directory/ca.conf"


def _acme_webroot_ready() -> bool:
    """nginx from deploy/nginx.conf serves /.well-known/acme-challenge/ from ACME_WEBROOT."""
    return ACME_WEBROOT.is_dir() and _run(["systemctl", "is-active", "nginx"])["stdout"].strip() == "active"


_ACME_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _safe_acme_email(email: str | None) -> str:
    e = str(email or "").strip()
    return e if _ACME_EMAIL_RE.fullmatch(e) else ""


def _local_public_ips() -> set[str]:
    """IPv4/IPv6 addresses assigned to this host (best-effort)."""
    out: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = str(info[4][0] or "")
            if ip and not ip.startswith("127."):
                out.add(ip)
    except OSError:
        pass
    r = _run(["hostname", "-I"], 10)
    for tok in (r.get("stdout") or "").split():
        try:
            addr = ipaddress.ip_address(tok.strip())
            if not addr.is_loopback:
                out.add(str(addr))
        except ValueError:
            pass
    # Outbound IPv4 seen by the internet (common VPS case: only NAT/public on default route)
    try:
        pub = _http("https://ifconfig.me", 8).decode().strip()
        if _is_ip(pub) and ipaddress.ip_address(pub).is_global:
            out.add(pub)
    except Exception:
        pass
    return out


def _dns_a_aaaa(host: str) -> list[str]:
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(host, None):
            ip = str(info[4][0] or "")
            if ip and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def _acme_dns_points_here(domain: str) -> tuple[bool, str]:
    """HTTP-01 requires the domain A/AAAA to hit this machine."""
    resolved = _dns_a_aaaa(domain)
    if not resolved:
        return False, f"DNS: {domain} не резолвится — пропишите A/AAAA на этот сервер"
    local = _local_public_ips()
    if not local:
        return True, ""  # cannot verify — let LE decide
    hit = [ip for ip in resolved if ip in local]
    if hit:
        return True, ""
    return (
        False,
        f"DNS {domain} → {', '.join(resolved)}, этот сервер → {', '.join(sorted(local)[:4])}. "
        f"Для HTTP-01 A-запись должна указывать на IP этой машины (где выпускаете сертификат).",
    )


def _acme_account_url_corrupt() -> bool:
    """True when ca.conf ACCOUNT_URL is a challenge URL (broken KeyID → LE malformed)."""
    try:
        text = _ACME_LE_CA_CONF.read_text(encoding="utf-8", errors="replace") if _ACME_LE_CA_CONF.is_file() else ""
    except OSError:
        return False
    for line in text.splitlines():
        if "ACCOUNT_URL=" not in line:
            continue
        val = line.split("=", 1)[-1].strip().strip("'\"")
        if "/acme/chall/" in val or "/acme/authz" in val or "/acme/finalize/" in val:
            return True
        if val and "/acme/acct/" not in val:
            return True
    return False


def _acme_repair_account(env: dict, email: str, log: list[str]) -> None:
    """Drop corrupted LE account binding so the next --issue re-registers cleanly."""
    if _ACME_LE_CA_CONF.is_file():
        try:
            text = _ACME_LE_CA_CONF.read_text(encoding="utf-8", errors="replace")
            lines = [
                ln for ln in text.splitlines()
                if not ln.strip().startswith("ACCOUNT_URL=") and not ln.strip().startswith("CA_KEY_HASH=")
            ]
            _ACME_LE_CA_CONF.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            log.append("acme: cleared corrupted ACCOUNT_URL in ca.conf")
        except OSError as exc:
            log.append(f"acme: cannot repair ca.conf: {exc}")
    acme = _ACME_HOME / "acme.sh"
    if acme.is_file():
        # Force re-register with existing account key
        cmd = [str(acme), "--register-account", "--server", "letsencrypt"]
        if email:
            cmd += ["-m", email]
        r = _run(cmd, 120, env=env)
        log.append("acme: re-register account: " + ((r.get("stdout") or "") + (r.get("stderr") or ""))[-800:])


def _install_acme_sh(email: str, env: dict) -> dict:
    """Download get.acme.sh and run via argv — no shell=True / email interpolation."""
    script = Path("/tmp/l2x-get-acme.sh")
    try:
        raw = _http("https://get.acme.sh", 60)
        script.write_bytes(raw)
        try:
            os.chmod(script, 0o700)
        except OSError:
            pass
    except Exception as exc:
        return {"ok": False, "stdout": "", "stderr": f"download get.acme.sh: {exc}"}
    cmd = ["sh", str(script)]
    if email:
        cmd.append(f"email={email}")
    return _run(cmd, 300, env=env)


def issue_cert(domain: str, email: str) -> dict:
    """Let's Encrypt via acme.sh: nginx webroot when available, otherwise standalone on :80.
    Accepts a domain or a public IP."""
    domain = domain.strip().lower().strip("[]")
    if not domain or "/" in domain or " " in domain:
        return {"ok": False, "error": "bad domain"}
    is_ip = _is_ip(domain)
    if is_ip and not ipaddress.ip_address(domain).is_global:
        return {"ok": False, "error": "нужен публичный IP"}
    log = []
    # systemd starts the service without HOME, so acme.sh would otherwise install into /.acme.sh
    env = {**os.environ, "HOME": "/root"}
    acme = Path("/root/.acme.sh/acme.sh")
    email = _safe_acme_email(email)
    if not acme.exists():
        r = _install_acme_sh(email, env)
        log.append((r.get("stdout") or "")[-1500:] + (r.get("stderr") or "")[-1500:])
        if not acme.exists():
            return {"ok": False, "log": "\n".join(log), "error": "acme.sh install failed"}

    # HTTP-01 only works if the name points at this host (common fail: node domain issued on master).
    if not is_ip:
        ok_dns, dns_msg = _acme_dns_points_here(domain)
        if not ok_dns:
            log.append(dns_msg)
            return {"ok": False, "log": "\n".join(log), "error": dns_msg}

    if _acme_account_url_corrupt():
        _acme_repair_account(env, email, log)

    cmd = [str(acme), "--issue", "-d", domain, "--server", "letsencrypt", "--force"]
    if _acme_webroot_ready():
        cmd += ["--webroot", str(ACME_WEBROOT)]
        log.append(f"mode: webroot {ACME_WEBROOT}")
    else:
        _run(["apt-get", "install", "-y", "socat"], 300)
        # acme.sh stores the hooks, so cron renewals free :80 the same way
        cmd += ["--standalone", "--pre-hook", ACME_PRE_HOOK, "--post-hook", ACME_POST_HOOK]
        log.append("mode: standalone")
    if is_ip:
        # Let's Encrypt issues IP certificates only with the 160-hour shortlived profile
        cmd += ["--cert-profile", "shortlived", "--days", "3"]
    r = _run(cmd, 300, env=env)
    blob = (r.get("stdout") or "") + (r.get("stderr") or "")
    log.append(blob[-3000:])
    if not r["ok"]:
        # Corrupt KeyID (challenge URL as account) → repair once and retry
        if "invalid account URL" in blob or "/acme/chall/" in blob or "Le_OrderFinalize not found" in blob:
            _acme_repair_account(env, email, log)
            r = _run(cmd, 300, env=env)
            blob2 = (r.get("stdout") or "") + (r.get("stderr") or "")
            log.append("retry after account repair:\n" + blob2[-3000:])
        if not r["ok"]:
            err = "acme.sh issue failed"
            if "invalid account URL" in (blob + (r.get("stdout") or "")):
                err = "битый ACME-аккаунт (KeyID) — попробуйте ещё раз; при повторе переустановите acme.sh"
            return {"ok": False, "log": "\n".join(log), "error": err}
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    crt, key = CERT_DIR / f"{domain}.crt", CERT_DIR / f"{domain}.key"
    r2 = _run([str(acme), "--install-cert", "-d", domain, "--fullchain-file", str(crt), "--key-file", str(key),
               "--reloadcmd", "systemctl restart xray; systemctl reload nginx 2>/dev/null; "
                              f"{ACTIVE_UNIT_SH}; systemd-run --on-active=5 systemctl restart $u"],
              120, env=env)
    log.append(r2["stdout"][-1500:])
    ok = crt.exists() and key.exists()
    return {"ok": ok, "cert_file": str(crt), "key_file": str(key), "ip": is_ip, "log": "\n".join(log)}


def list_certs() -> list[dict]:
    if not CERT_DIR.exists():
        return []
    out = []
    for crt in sorted(CERT_DIR.glob("*.crt")):
        key = crt.with_suffix(".key")
        end = _run(["openssl", "x509", "-enddate", "-noout", "-in", str(crt)])["stdout"].strip().replace("notAfter=", "")
        out.append({"domain": crt.stem, "cert_file": str(crt), "key_file": str(key) if key.exists() else "", "expires": end})
    return out


# ---------------------------------------------------------------- backup

BACKUP_EXCLUDE = {"history.json", "outbound_history.json", "conn_analytics.json", "ip_geo_cache.json"}
# Telegram Bot API soft limit for sendDocument (~50 MiB); keep headroom for multipart.
TG_BACKUP_MAX_BYTES = 48 * 1024 * 1024
# Max size for a single file in promote JSON bundles (certs / DoH); larger files stay on disk backup only
PROMOTE_FILE_MAX = 8 * 1024 * 1024


def doh_dir() -> Path:
    return Path(os.environ.get("L2XPANEL_DOH_DIR", "/opt/l2xpanel/doh"))


def _safe_zip_name(name: str) -> bool:
    return bool(name) and not name.startswith("/") and ".." not in name.split("/")


_DOH_SKIP_NAMES = {
    "gravity.db", "gravity_old.db", "pihole-FTL.db", "pihole-FTL.db-journal",
    "gravity.db.1", "gravity.db.2", "gravity.db.3", "gravity.db.4", "gravity.db.5",
}
_DOH_SKIP_DIR_PARTS = ("listsCache", "gravity_backups", "config_backups")


def _skip_doh_heavy(rel: str, name: str) -> bool:
    """Pi-hole gravity/list caches are 100MB+ and regenerable — never zip for TG."""
    if name in _DOH_SKIP_NAMES or name.endswith(".db") or name.endswith(".db-journal"):
        return True
    parts = rel.replace("\\", "/").split("/")
    if any(p in _DOH_SKIP_DIR_PARTS for p in parts):
        return True
    if name.endswith(".domains") or name.endswith(".raw"):
        return True
    return False


def _add_tree_to_zip(z: zipfile.ZipFile, root: Path, prefix: str, *, skip_heavy_doh: bool = True) -> int:
    """Write files under root into the zip as ``prefix/rel``. Returns file count."""
    if not root.is_dir():
        return 0
    n = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if not _safe_zip_name(rel):
            continue
        if skip_heavy_doh and prefix == "doh" and _skip_doh_heavy(rel, p.name):
            continue
        # Skip multi‑MB blobs that blow past Telegram limits
        try:
            if p.stat().st_size > 8 * 1024 * 1024:
                continue
        except OSError:
            continue
        z.write(p, f"{prefix}/{rel}")
        n += 1
    return n


def backups_dir(data_dir: Path) -> Path:
    """On-disk staging for Telegram / scheduled backups (deleted after successful send)."""
    d = Path(data_dir) / "backups"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _skip_backup_file(p: Path, data_dir: Path, staged: Path) -> bool:
    """True = do not put this path into the TG/system zip."""
    name = p.name
    if name in BACKUP_EXCLUDE or name.startswith("pre-restore-"):
        return True
    # Corrupt store snapshots can be dozens of multi‑MB files → 100MB+ zips → TG 413 + CPU burn
    if name.startswith("store.corrupt.") or name.endswith(".corrupt.json"):
        return True
    if name.endswith(".bak") and name.startswith("store"):
        return True
    if name == "migrate_preview.json":
        return True
    try:
        if staged in p.parents or p.parent == staged:
            return True
    except Exception:
        pass
    rel = p.relative_to(data_dir).as_posix()
    if not _safe_zip_name(rel) or rel.startswith("backups/"):
        return True
    # Settings history snaps are huge and not needed for restore of live store
    if rel.startswith("settings_versions/"):
        return True
    return False


def prune_corrupt_stores(data_dir: Path, *, keep_newest: int = 3) -> int:
    """Delete old store.corrupt.*.json (keep a few newest). Returns removed count."""
    files = sorted(
        (p for p in Path(data_dir).glob("store.corrupt.*.json") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removed = 0
    for i, p in enumerate(files):
        if i < max(0, int(keep_newest or 0)):
            continue
        try:
            p.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def make_backup(data_dir: Path) -> bytes:
    """Full system backup: panel data + TLS certs + DoH/Pi-hole compose volumes."""
    buf = io.BytesIO()
    counts = {"data": 0, "certs": 0, "doh": 0}
    staged = Path(data_dir) / "backups"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(data_dir.rglob("*")):
            if not p.is_file():
                continue
            if _skip_backup_file(p, Path(data_dir), staged):
                continue
            rel = p.relative_to(data_dir).as_posix()
            z.write(p, rel)
            counts["data"] += 1
        counts["certs"] = _add_tree_to_zip(z, CERT_DIR, "certs")
        counts["doh"] = _add_tree_to_zip(z, doh_dir(), "doh")
        # PostgreSQL dump when L2XPANEL_DATABASE_URL is set
        pg_ok = False
        try:
            dsn = (os.environ.get("L2XPANEL_DATABASE_URL") or "").strip()
            if dsn:
                import subprocess
                r = subprocess.run(
                    ["pg_dump", "--no-owner", "--no-acl", dsn],
                    capture_output=True, timeout=120,
                )
                if r.returncode == 0 and r.stdout:
                    z.writestr("postgres/l2xpanel.sql", r.stdout)
                    pg_ok = True
                    counts["postgres"] = 1
        except Exception:
            pg_ok = False
        includes = ["data", "certs", "doh"] + (["postgres"] if pg_ok else [])
        z.writestr("_meta.json", json.dumps({
            "created": int(time.time()), "app": "l2xpanel",
            "includes": includes, "counts": counts,
        }))
    return buf.getvalue()


def write_backup(data_dir: Path, *, name: str = "") -> dict:
    """Write backup zip under data_dir/backups/. Caller should delete after TG send."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    fname = (name or f"l2xpanel-{stamp}.zip").strip()
    if not fname.endswith(".zip"):
        fname += ".zip"
    fname = Path(fname).name  # no path traversal
    path = backups_dir(data_dir) / fname
    try:
        blob = make_backup(data_dir)
        path.write_bytes(blob)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return {"ok": True, "path": str(path), "name": fname, "size": len(blob), "bytes": blob}
    except OSError as exc:
        return {"ok": False, "error": str(exc)}


def delete_backup_file(path: str | Path) -> bool:
    try:
        p = Path(path)
        if p.is_file():
            p.unlink()
            return True
    except OSError:
        pass
    return False


def cleanup_staged_backups(data_dir: Path, *, keep_newest: int = 0) -> int:
    """Remove staged zip files in backups/. keep_newest=0 deletes all."""
    d = backups_dir(data_dir)
    files = sorted(
        (p for p in d.glob("*.zip") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removed = 0
    for i, p in enumerate(files):
        if i < max(0, int(keep_newest or 0)):
            continue
        try:
            p.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def cleanup_pre_restore(data_dir: Path, *, keep_newest: int = 1) -> int:
    """Drop old pre-restore-*.zip safety copies in the data dir."""
    files = sorted(
        (p for p in Path(data_dir).glob("pre-restore-*.zip") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removed = 0
    for i, p in enumerate(files):
        if i < max(0, int(keep_newest or 0)):
            continue
        try:
            p.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def restore_backup(data_dir: Path, blob: bytes) -> dict:
    try:
        z = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        return {"ok": False, "error": "не zip-архив"}
    names = z.namelist()
    if "store.json" not in names:
        return {"ok": False, "error": "в архиве нет store.json"}
    safety = data_dir / f"pre-restore-{int(time.time())}.zip"
    safety.write_bytes(make_backup(data_dir))
    cleanup_pre_restore(data_dir, keep_newest=1)
    restored = {"data": 0, "certs": 0, "doh": 0}
    ddir = doh_dir()
    for name in names:
        if not _safe_zip_name(name) or name == "_meta.json" or name.startswith("pre-restore-"):
            continue
        if name.endswith("/"):
            continue
        if name.startswith("certs/"):
            target = CERT_DIR / name[len("certs/"):]
            restored["certs"] += 1
        elif name.startswith("doh/"):
            target = ddir / name[len("doh/"):]
            restored["doh"] += 1
        else:
            target = data_dir / name
            restored["data"] += 1
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(z.read(name))
        try:
            if name.endswith(".key") or name.endswith(".env") or "secret" in name.lower():
                os.chmod(target, 0o600)
        except OSError:
            pass
    # Bring Pi-hole back if compose was restored (docker may be missing on fresh hosts)
    doh_note = ""
    if restored["doh"] and (ddir / "docker-compose.yml").is_file():
        if not shutil.which("docker") and not shutil.which("docker-compose"):
            doh_note = "docker not installed — DoH files restored, start Pi-hole later"
        else:
            up = {"ok": False}
            for base in (
                ["docker", "compose", "-f", str(ddir / "docker-compose.yml")],
                ["docker-compose", "-f", str(ddir / "docker-compose.yml")],
            ):
                up = _run([*base, "up", "-d"], timeout=180, cwd=str(ddir))
                if up.get("ok"):
                    break
            if not up.get("ok"):
                doh_note = (up.get("stderr") or up.get("stdout") or "docker compose up failed")[:300]
    out = {"ok": True, "safety_copy": str(safety), "restored": restored}
    if doh_note:
        out["doh_warning"] = doh_note
    return out



def export_certs_bundle(*, max_file: int = PROMOTE_FILE_MAX) -> list[dict]:
    """List of {rel, data_b64} for promote / API transfer."""
    import base64
    out: list[dict] = []
    if not CERT_DIR.is_dir():
        return out
    for p in sorted(CERT_DIR.rglob("*")):
        if not p.is_file():
            continue
        try:
            if p.stat().st_size > max_file:
                continue
            rel = p.relative_to(CERT_DIR).as_posix()
            if not _safe_zip_name(rel):
                continue
            out.append({"rel": rel, "data_b64": base64.b64encode(p.read_bytes()).decode("ascii")})
        except OSError:
            continue
    return out


def import_certs_bundle(items: list | None) -> int:
    import base64
    n = 0
    for it in items or []:
        if not isinstance(it, dict):
            continue
        rel = str(it.get("rel") or "").replace("\\", "/")
        if not _safe_zip_name(rel):
            continue
        raw_b64 = it.get("data_b64") or ""
        try:
            raw = base64.b64decode(raw_b64)
        except Exception:
            continue
        target = CERT_DIR / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        try:
            if rel.endswith(".key"):
                os.chmod(target, 0o600)
        except OSError:
            pass
        n += 1
    return n


# Pi-hole v6 stores subscribed lists / exact domains in gravity.db (not pihole.toml).
# Slim sync skips the 80MB+ DB; instead we ship these tiny policy tables (~KB) and rebuild.
_GRAVITY_POLICY_TABLES = (
    "group",
    "adlist",
    "domainlist",
    "client",
    "adlist_by_group",
    "domainlist_by_group",
    "client_by_group",
)


def _sql_lit(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    if isinstance(v, (bytes, bytearray)):
        return "X'" + bytes(v).hex() + "'"
    return "'" + str(v).replace("'", "''") + "'"


def export_doh_gravity_policy() -> dict | None:
    """Export adlist/domainlist/group/client tables from gravity.db (no blocklist body)."""
    import sqlite3
    db = doh_dir() / "etc-pihole" / "gravity.db"
    if not db.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    except sqlite3.Error:
        return None
    out: dict = {}
    try:
        for t in _GRAVITY_POLICY_TABLES:
            try:
                cols = [str(r[1]) for r in con.execute(f'PRAGMA table_info("{t}")').fetchall()]
                rows = [list(r) for r in con.execute(f'SELECT * FROM "{t}"').fetchall()]
            except sqlite3.Error:
                continue
            if not cols:
                continue
            out[t] = {"cols": cols, "rows": rows}
    finally:
        con.close()
    return out or None


def _gravity_policy_to_sql(policy: dict) -> str:
    parts = [
        "PRAGMA foreign_keys=OFF;",
        "BEGIN TRANSACTION;",
        'DELETE FROM "adlist_by_group";',
        'DELETE FROM "domainlist_by_group";',
        'DELETE FROM "client_by_group";',
        'DELETE FROM "adlist";',
        'DELETE FROM "domainlist";',
        'DELETE FROM "client";',
        'DELETE FROM "group";',
    ]
    for t in _GRAVITY_POLICY_TABLES:
        block = policy.get(t) if isinstance(policy.get(t), dict) else None
        if not block:
            continue
        cols = [str(c) for c in (block.get("cols") or []) if c]
        rows = block.get("rows") or []
        if not cols:
            continue
        col_sql = ",".join(f'"{c}"' for c in cols)
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) != len(cols):
                continue
            vals = ",".join(_sql_lit(v) for v in row)
            # OR REPLACE: Pi-hole may recreate Default group mid-script
            parts.append(f'INSERT OR REPLACE INTO "{t}" ({col_sql}) VALUES ({vals});')
    parts.extend(["COMMIT;", "PRAGMA foreign_keys=ON;"])
    return "\n".join(parts) + "\n"


def _local_gravity_adlist_count() -> int:
    """How many adlists the local gravity.db currently has (0 if missing)."""
    import sqlite3
    db = doh_dir() / "etc-pihole" / "gravity.db"
    if not db.is_file():
        return 0
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            row = con.execute('SELECT COUNT(*) FROM "adlist"').fetchone()
            return int(row[0] or 0) if row else 0
        finally:
            con.close()
    except Exception:
        return 0


def import_doh_gravity_policy(policy: dict | None) -> dict:
    """Replace Pi-hole list/domain/group policy tables, then caller runs ``pihole -g``."""
    if not isinstance(policy, dict) or not policy:
        return {"ok": False, "error": "empty policy"}
    n_lists = len(((policy.get("adlist") or {}).get("rows")) or [])
    n_dom = len(((policy.get("domainlist") or {}).get("rows")) or [])
    # Guard: never DELETE local adlists when master sends an empty policy
    # (happened after update when master's gravity was empty/recreated).
    if n_lists <= 0 and n_dom <= 0:
        return {"ok": False, "error": "refusing empty policy (would wipe lists)", "lists": 0, "domains": 0}
    local_n = _local_gravity_adlist_count()
    if local_n > 0 and n_lists > 0 and n_lists < max(1, local_n // 3) and local_n >= 6:
        return {
            "ok": False,
            "error": f"refusing shrink {local_n}→{n_lists} adlists (likely bad master export)",
            "lists": n_lists,
            "domains": n_dom,
            "local_lists": local_n,
        }
    sql = _gravity_policy_to_sql(policy)
    root = doh_dir() / "etc-pihole"
    root.mkdir(parents=True, exist_ok=True)
    last_err = ""

    def _run_sql_stdin(argv: list[str]) -> dict:
        try:
            p = subprocess.run(
                argv,
                input=sql,
                capture_output=True,
                text=True,
                timeout=60,
            )
            return {
                "ok": p.returncode == 0,
                "stderr": (p.stderr or "")[:400],
                "stdout": (p.stdout or "")[:200],
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "stderr": str(exc), "stdout": ""}

    if _pihole_container_running():
        # Pipe SQL on stdin — ``.read`` via exec argv is unreliable with pihole-FTL.
        for argv in (
            ["docker", "exec", "-i", "-u", "0", "l2x-pihole", "pihole-FTL", "sqlite3", "/etc/pihole/gravity.db"],
            ["docker", "exec", "-i", "l2x-pihole", "pihole-FTL", "sqlite3", "/etc/pihole/gravity.db"],
        ):
            r = _run_sql_stdin(argv)
            if r.get("ok"):
                return {"ok": True, "lists": n_lists, "domains": n_dom, "via": "docker"}
            last_err = (r.get("stderr") or r.get("stdout") or "sqlite failed")[:300]

    # Host-side apply on the bind-mounted DB (works when container is down / unlocked)
    import sqlite3
    db = root / "gravity.db"
    if db.is_file():
        try:
            con = sqlite3.connect(str(db), timeout=30)
            try:
                con.executescript(sql)
                con.commit()
            finally:
                con.close()
            return {"ok": True, "lists": n_lists, "domains": n_dom, "via": "host"}
        except sqlite3.Error as exc:
            last_err = str(exc)[:300]
    return {"ok": False, "error": last_err or "apply failed", "lists": n_lists, "domains": n_dom}


def export_doh_bundle(
    *,
    max_file: int = PROMOTE_FILE_MAX,
    max_total: int = 64 * 1024 * 1024,
    slim: bool = False,
) -> list[dict]:
    """DoH/Pi-hole files for promote/sync (compose, .env, etc-pihole, dnsmasq).

    ``slim=True`` (regular Sync): skip regenerable gravity/list caches (100MB+).
    Ships pihole.toml / custom.list / compose + separate gravity policy JSON —
    agent applies adlists then runs ``pihole -g``.
    """
    import base64
    root = doh_dir()
    out: list[dict] = []
    if not root.is_dir():
        return out
    total = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if not _safe_zip_name(rel):
            continue
        if slim and _skip_doh_heavy(rel, p.name):
            continue
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        if sz > max_file:
            continue
        if total + sz > max_total:
            break
        try:
            out.append({"rel": rel, "data_b64": base64.b64encode(p.read_bytes()).decode("ascii")})
            total += sz
        except OSError:
            continue
    return out


def _pihole_container_running() -> bool:
    st = _run(["docker", "inspect", "-f", "{{.State.Running}}", "l2x-pihole"], timeout=15)
    return bool(st.get("ok") and "true" in (st.get("stdout") or "").lower())


def _pihole_rebuild_gravity() -> dict:
    """Refresh blocklists from adlists in pihole.toml (no need to ship gravity.db)."""
    if not _pihole_container_running():
        return {"ok": False, "error": "pihole not running"}
    # Pi-hole v5/v6: ``pihole -g`` rebuilds gravity from configured lists
    for args in (
        ["docker", "exec", "-u", "0", "l2x-pihole", "pihole", "-g"],
        ["docker", "exec", "l2x-pihole", "pihole", "-g"],
    ):
        r = _run(args, timeout=600)
        if r.get("ok"):
            return {"ok": True, "log": (r.get("stdout") or "")[-400:]}
        last = r
    return {"ok": False, "error": (last.get("stderr") or last.get("stdout") or "gravity failed")[:300]}


def import_doh_bundle(items: list | None, *, recreate: bool = True, gravity: bool = True) -> dict:
    """Write DoH/Pi-hole files; recreate container when needed; optionally rebuild gravity."""
    import base64
    root = doh_dir()
    n = 0
    for it in items or []:
        if not isinstance(it, dict):
            continue
        rel = str(it.get("rel") or "").replace("\\", "/")
        if not _safe_zip_name(rel):
            continue
        try:
            raw = base64.b64decode(it.get("data_b64") or "")
        except Exception:
            continue
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        try:
            if rel.endswith(".env") or rel.endswith(".key"):
                os.chmod(target, 0o600)
        except OSError:
            pass
        n += 1
    out: dict = {"ok": True, "files": n, "pihole": "skipped", "gravity": "skipped"}
    if not n:
        return out
    # Recreate whenever compose exists — otherwise live container keeps old toml/lists.
    # Also recreate if Pi-hole is already running (settings must hot-apply).
    want_recreate = bool(recreate) or _pihole_container_running()
    if want_recreate and (root / "docker-compose.yml").is_file():
        recreated = False
        for base in (
            ["docker", "compose", "-f", str(root / "docker-compose.yml")],
            ["docker-compose", "-f", str(root / "docker-compose.yml")],
        ):
            up = _run([*base, "up", "-d", "--force-recreate"], timeout=180, cwd=str(root))
            if up.get("ok"):
                out["pihole"] = "recreated"
                recreated = True
                break
        if not recreated:
            out["pihole"] = "files_only"
            out["pihole_error"] = "compose up failed"
    if gravity and n and _pihole_container_running():
        # Give FTL a moment after recreate
        time.sleep(2)
        g = _pihole_rebuild_gravity()
        out["gravity"] = "ok" if g.get("ok") else f"fail:{g.get('error') or '?'}"
    return out


# ---------------------------------------------------------------- WARP / NordVPN

def _parse_xray_wg_keys(stdout: str, stderr: str = "") -> tuple[str, str]:
    """Parse ``xray wg`` output (PrivateKey / Public key / Password (PublicKey))."""
    priv = pub = ""
    for line in f"{stdout}\n{stderr}".splitlines():
        if ":" not in line:
            continue
        low = line.lower()
        val = line.split(":", 1)[1].strip()
        if "private" in low:
            priv = val
        elif "public" in low or low.startswith("password"):
            # Xray ≥26.x: "Password (PublicKey): …" (Password alone on some builds)
            pub = val
    return priv, pub


def _warp_peer_endpoint(peer_endpoint: dict | None) -> str:
    """Pick a usable WARP endpoint. API often returns v4 as ``IP:0`` — use ports[]."""
    ep = peer_endpoint if isinstance(peer_endpoint, dict) else {}
    ports_raw = ep.get("ports") or [2408]
    port = 2408
    for p in ports_raw:
        try:
            n = int(p)
        except (TypeError, ValueError):
            continue
        if n > 0:
            port = n
            break
    v4 = str(ep.get("v4") or "").strip()
    if v4:
        ip = v4.rsplit(":", 1)[0].strip()
        if ip and not ip.startswith("["):
            return f"{ip}:{port}"
    host = str(ep.get("host") or "").strip()
    if host:
        if ":" in host.rsplit("%", 1)[0]:
            return host
        return f"{host}:{port}"
    return f"engage.cloudflareclient.com:{port}"


def _warp_reserved(client_id: str) -> list[int]:
    import base64

    cid = str(client_id or "").strip()
    if not cid:
        return []
    try:
        raw = base64.b64decode(cid + "===")
    except Exception:
        return []
    return list(raw)[:3] if len(raw) >= 3 else list(raw)


def warp_register(license_key: str = "") -> dict:
    """Register a Cloudflare WARP device; optionally attach a WARP+ license key.

    Flow: POST /reg → (optional) PUT /reg/{id}/account with ``{"license": "..."}``.
    Returns Xray wireguard outbound config + account meta (warp_plus / quota).
    """
    keys = _run([str(XRAY_BIN), "wg"])
    priv, pub = _parse_xray_wg_keys(keys.get("stdout") or "", keys.get("stderr") or "")
    if not priv or not pub:
        return {"ok": False, "error": "xray wg failed"}
    api = "https://api.cloudflareclient.com/v0a2158"
    hdr = {
        "Content-Type": "application/json",
        "CF-Client-Version": "a-6.30-3596",
        "User-Agent": "okhttp/3.12.1",
    }
    body = json.dumps({
        "key": pub, "install_id": "", "fcm_token": "",
        "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        "model": "PC", "serial_number": "", "locale": "en_US", "type": "Android",
        "warp_enabled": True,
    }).encode()
    try:
        resp = json.loads(_http(f"{api}/reg", 30, data=body, headers=hdr, method="POST"))
    except Exception as exc:
        return {"ok": False, "error": f"WARP API: {exc}"}
    device_id = str(resp.get("id") or "")
    token = str(resp.get("token") or "")
    account = resp.get("account") if isinstance(resp.get("account"), dict) else {}
    license_key = str(license_key or "").strip()
    warp_plus = bool(account.get("warp_plus"))
    premium = account.get("premium_data")
    quota = account.get("quota")
    account_type = str(account.get("account_type") or "")
    if license_key:
        if not device_id or not token:
            return {"ok": False, "error": "WARP: нет id/token после регистрации"}
        try:
            acc = json.loads(_http(
                f"{api}/reg/{device_id}/account", 30,
                data=json.dumps({"license": license_key}).encode(),
                headers={**hdr, "Authorization": f"Bearer {token}"},
                method="PUT",
            ))
            if isinstance(acc, dict):
                account = acc
                warp_plus = bool(acc.get("warp_plus"))
                premium = acc.get("premium_data", premium)
                quota = acc.get("quota", quota)
                account_type = str(acc.get("account_type") or account_type or "")
                if not warp_plus and str(acc.get("account_type") or "").lower() in ("unlimited", "team", "plus"):
                    warp_plus = True
        except Exception as exc:
            return {"ok": False, "error": f"WARP+ license: {exc}"}
        # PUT succeeded — treat as WARP+ even if flag lags in the response
        if not warp_plus:
            warp_plus = True

    cfg = resp.get("config") or {}
    peer = (cfg.get("peers") or [{}])[0]
    iface = (cfg.get("interface") or {}).get("addresses") or {}
    reserved = _warp_reserved(str(cfg.get("client_id") or ""))
    endpoint = _warp_peer_endpoint(peer.get("endpoint") if isinstance(peer, dict) else None)
    # IPv4-only tunnel address: dual-stack WG + broken host IPv6 often blackholes handshakes
    # when endpoint is a hostname (Xray may still dial AAAA despite ForceIPv4).
    addrs = [f"{iface.get('v4', '172.16.0.2')}/32"]
    outbound = {
        "protocol": "wireguard",
        "settings": {
            "secretKey": priv,
            "address": addrs,
            "peers": [{"publicKey": peer.get("public_key") or "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                       "endpoint": endpoint, "allowedIPs": ["0.0.0.0/0", "::/0"]}],
            "mtu": 1280,
            "noKernelTun": True,
            **({"reserved": reserved} if reserved else {}),
            # Prefer IPv4: many VPS have broken/partial IPv6 to Cloudflare anycast.
            "domainStrategy": "ForceIPv4",
        },
    }
    label = "Cloudflare WARP+" if (warp_plus or license_key) else "Cloudflare WARP"
    return {
        "ok": True,
        "config": outbound,
        "label": label,
        "warp_plus": bool(warp_plus or license_key),
        "account": {
            "id": device_id,
            "token": token,
            "warp_plus": bool(warp_plus or license_key),
            "account_type": account_type,
            "premium_data": premium,
            "quota": quota,
            "license_hint": (license_key[-4:] if len(license_key) >= 4 else ""),
        },
    }


def nord_servers(country_id: int | None = None, limit: int = 10) -> list[dict]:
    url = "https://api.nordvpn.com/v1/servers/recommendations?filters[servers_technologies][identifier]=wireguard_udp&limit=" + str(limit)
    if country_id:
        url += f"&filters[country_id]={country_id}"
    try:
        data = json.loads(_http(url, 30))
    except Exception:
        return []
    out = []
    for s in data:
        pk = ""
        for tech in s.get("technologies") or []:
            if tech.get("identifier") == "wireguard_udp":
                for m in tech.get("metadata") or []:
                    if m.get("name") == "public_key":
                        pk = m.get("value")
        loc = ((s.get("locations") or [{}])[0].get("country") or {})
        out.append({"hostname": s.get("hostname"), "station": s.get("station"), "load": s.get("load"),
                    "public_key": pk, "country": loc.get("name"), "code": loc.get("code")})
    return out


def nord_countries() -> list[dict]:
    try:
        data = json.loads(_http("https://api.nordvpn.com/v1/servers/countries", 30))
        return sorted([{"id": c["id"], "name": c["name"], "code": c["code"]} for c in data], key=lambda c: c["name"])
    except Exception:
        return []


def nord_private_key(token: str) -> dict:
    import base64
    auth = base64.b64encode(f"token:{token}".encode()).decode()
    try:
        data = json.loads(_http("https://api.nordvpn.com/v1/users/services/credentials", 30, headers={"Authorization": f"Basic {auth}"}))
        return {"ok": True, "private_key": data.get("nordlynx_private_key") or ""}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def nord_outbound(private_key: str, server: dict) -> dict:
    return {
        "protocol": "wireguard",
        "settings": {
            "secretKey": private_key,
            "address": ["10.5.0.2/32"],
            "peers": [{"publicKey": server["public_key"], "endpoint": f"{server['station']}:51820", "allowedIPs": ["0.0.0.0/0", "::/0"]}],
            "mtu": 1420,
            "noKernelTun": True,
            "domainStrategy": "ForceIPv4",
        },
    }


# ---------------------------------------------------------------- PIA (Private Internet Access)

def pia_countries() -> list[dict]:
    import pia as pia_mod

    res = pia_mod.list_regions()
    if not res.get("ok"):
        return []
    return pia_mod.countries_from_regions(res.get("regions") or [])


def pia_create_outbound(username: str, password: str, *, region_id: str = "", hostname: str = "",
                        token: str = "") -> dict:
    import pia as pia_mod

    return pia_mod.create_outbound(
        username, password, region_id=region_id, hostname=hostname, xray_bin=XRAY_BIN, token=token,
    )


def pia_provision(token: str, *, region_id: str = "", hostname: str = "") -> dict:
    import pia as pia_mod

    return pia_mod.provision_outbound(token, region_id=region_id, hostname=hostname, xray_bin=XRAY_BIN)


def pia_authenticate(username: str, password: str) -> dict:
    import pia as pia_mod

    return pia_mod.authenticate(username, password)


def speedtest(bytes_: int = 25_000_000) -> dict:
    r = _run(["curl", "-s", "-o", "/dev/null", "-w", "%{speed_download} %{time_total}", "--max-time", "60",
              f"https://speed.cloudflare.com/__down?bytes={bytes_}"], 70)
    parts = r["stdout"].split()
    if len(parts) < 2:
        return {"ok": False, "error": r["stderr"]}
    return {"ok": True, "mbps": round(float(parts[0]) * 8 / 1e6, 1), "seconds": float(parts[1])}


# ---------------------------------------------------------------- iperf3 (master ↔ node)

_IPERF_LOCK = threading.Lock()
_IPERF_SERVER_PROC: subprocess.Popen | None = None


def ensure_iperf3() -> dict:
    """Install iperf3 if missing (apt/yum). Idempotent."""
    which = _run(["bash", "-lc", "command -v iperf3"], 10)
    path = (which.get("stdout") or "").strip()
    if path:
        ver = _run([path, "-v"], 5)
        return {"ok": True, "path": path, "version": (ver.get("stdout") or ver.get("stderr") or "").splitlines()[:1]}
    install = _run(
        ["bash", "-lc",
         "export DEBIAN_FRONTEND=noninteractive; "
         "(command -v apt-get >/dev/null && apt-get install -y -qq iperf3) || "
         "(command -v dnf >/dev/null && dnf install -y -q iperf3) || "
         "(command -v yum >/dev/null && yum install -y -q iperf3) || exit 1"],
        180,
    )
    which2 = _run(["bash", "-lc", "command -v iperf3"], 10)
    path2 = (which2.get("stdout") or "").strip()
    if not path2:
        return {"ok": False, "error": install.get("stderr") or "iperf3 install failed"}
    return {"ok": True, "path": path2, "installed": True}


def _iperf3_bin() -> str:
    r = _run(["bash", "-lc", "command -v iperf3"], 5)
    return (r.get("stdout") or "").strip() or "iperf3"


def _iperf3_parse(raw: str) -> dict:
    """Extract mbps from iperf3 --json client output."""
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {"ok": False, "error": "bad iperf3 json", "raw": (raw or "")[:400]}
    end = data.get("end") if isinstance(data, dict) else None
    if not isinstance(end, dict):
        err = ""
        if isinstance(data, dict):
            err = str((data.get("error") or ""))
        return {"ok": False, "error": err or "no end block"}
    sent = end.get("sum_sent") if isinstance(end.get("sum_sent"), dict) else {}
    recv = end.get("sum_received") if isinstance(end.get("sum_received"), dict) else {}
    # bidir nests under streams — also check sum
    if not sent and isinstance(end.get("sum"), dict):
        sent = end["sum"]
    def _mbps(block: dict) -> float | None:
        try:
            bps = float(block.get("bits_per_second") or 0)
        except (TypeError, ValueError):
            return None
        return round(bps / 1e6, 2)
    return {
        "ok": True,
        "send_mbps": _mbps(sent),
        "recv_mbps": _mbps(recv),
        "seconds": float((sent or recv).get("seconds") or 0) or None,
    }


def iperf3_firewall(port: int, *, open_: bool) -> None:
    """Best-effort temporary allow of TCP port (ufw / iptables / nft)."""
    port = int(port)
    if open_:
        _run(["bash", "-lc",
              f"command -v ufw >/dev/null && ufw allow {port}/tcp comment l2x-iperf3 || true; "
              f"iptables -C INPUT -p tcp --dport {port} -j ACCEPT 2>/dev/null || "
              f"iptables -I INPUT -p tcp --dport {port} -j ACCEPT 2>/dev/null || true"], 15)
    else:
        _run(["bash", "-lc",
              f"command -v ufw >/dev/null && ufw delete allow {port}/tcp >/dev/null 2>&1 || true; "
              f"iptables -D INPUT -p tcp --dport {port} -j ACCEPT 2>/dev/null || true"], 15)


def iperf3_server_stop() -> None:
    global _IPERF_SERVER_PROC
    with _IPERF_LOCK:
        proc = _IPERF_SERVER_PROC
        _IPERF_SERVER_PROC = None
    if proc and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    _run(["bash", "-lc", "pkill -f 'iperf3 -s' 2>/dev/null || true"], 5)


def iperf3_server_start(port: int = 5201, *, one_off: bool = True) -> dict:
    """Start iperf3 server in background. one_off=True → exit after a single test."""
    ens = ensure_iperf3()
    if not ens.get("ok"):
        return ens
    bin_ = ens.get("path") or _iperf3_bin()
    iperf3_server_stop()
    port = max(1024, min(65535, int(port or 5201)))
    cmd = [bin_, "-s", "-p", str(port)]
    if one_off:
        cmd.append("-1")
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    global _IPERF_SERVER_PROC
    with _IPERF_LOCK:
        _IPERF_SERVER_PROC = proc
    time.sleep(0.25)
    if proc.poll() is not None:
        return {"ok": False, "error": f"iperf3 server exited code {proc.returncode}"}
    iperf3_firewall(port, open_=True)
    return {"ok": True, "port": port, "pid": proc.pid, "one_off": one_off}


def iperf3_client(
    host: str,
    port: int = 5201,
    *,
    seconds: int = 8,
    reverse: bool = False,
    bidir: bool = False,
) -> dict:
    """Run iperf3 client; return send/recv mbps. reverse=True → server sends (master→node when master is server)."""
    ens = ensure_iperf3()
    if not ens.get("ok"):
        return ens
    host = (host or "").strip()
    if not host:
        return {"ok": False, "error": "host required"}
    port = max(1024, min(65535, int(port or 5201)))
    seconds = max(3, min(30, int(seconds or 8)))
    bin_ = ens.get("path") or _iperf3_bin()
    cmd = [bin_, "-c", host, "-p", str(port), "-t", str(seconds), "-J", "--connect-timeout", "5000"]
    if bidir:
        cmd.append("--bidir")
    elif reverse:
        cmd.append("-R")
    r = _run(cmd, seconds + 25)
    parsed = _iperf3_parse(r.get("stdout") or "")
    if not parsed.get("ok"):
        err = parsed.get("error") or r.get("stderr") or "iperf3 failed"
        if r.get("stderr") and err == "iperf3 failed":
            err = (r["stderr"] or "")[:300]
        return {"ok": False, "error": err, "code": r.get("code")}
    # When master is server and node is client:
    #  normal: send=node→master (↑ from node), recv=master→node is empty on client sum_received often equals download from server side
    #  -R:    server pushes → client's recv = master→node (↓ to node)
    out = {
        "ok": True,
        "host": host,
        "port": port,
        "seconds": seconds,
        "reverse": bool(reverse),
        "bidir": bool(bidir),
        "send_mbps": parsed.get("send_mbps"),
        "recv_mbps": parsed.get("recv_mbps"),
    }
    if reverse:
        out["down_mbps"] = parsed.get("recv_mbps")  # master → node
        out["up_mbps"] = parsed.get("send_mbps")
    else:
        out["up_mbps"] = parsed.get("send_mbps")    # node → master
        out["down_mbps"] = parsed.get("recv_mbps")
    return out


def iperf3_run_pair(host: str, port: int = 5201, *, seconds: int = 8) -> dict:
    """Two one-shot tests: ↑ node→master then ↓ master→node (caller must restart server between, or use persistent server)."""
    up = iperf3_client(host, port, seconds=seconds, reverse=False)
    if not up.get("ok"):
        return {"ok": False, "error": up.get("error") or "up failed", "up": up}
    down = iperf3_client(host, port, seconds=seconds, reverse=True)
    if not down.get("ok"):
        return {"ok": False, "error": down.get("error") or "down failed", "up": up, "down": down}
    return {
        "ok": True,
        "up_mbps": up.get("up_mbps"),
        "down_mbps": down.get("down_mbps"),
        "seconds": seconds,
        "host": host,
        "port": port,
        "up": up,
        "down": down,
    }

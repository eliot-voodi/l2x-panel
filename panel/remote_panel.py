"""Remote node panel session jar + HTTP reverse-proxy helpers for Settings Node."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

# node_id → {cookie, exp, origin, base_path, cookie_name, user}
_JARS: dict[str, dict[str, Any]] = {}

_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    "content-encoding",
}

_SSL = ssl.create_default_context()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep 3xx in the proxy so the browser URL stays in sync with Location rewrite."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_SSL))


def panel_origin(node: dict) -> str:
    """https://host origin without base_path."""
    base = (node.get("url") or "").rstrip("/")
    if not base:
        domain = (node.get("domain") or "").strip()
        base = f"https://{domain}" if domain else ""
    if not base:
        return ""
    p = urlparse(base)
    if not p.scheme or not p.netloc:
        return ""
    return f"{p.scheme}://{p.netloc}"


def node_base_path(node: dict) -> str:
    return (node.get("base_path") or "").strip().strip("/")


def mount_path(master_bp: str, node_id: str) -> str:
    """Browser path prefix for proxied node UI (no trailing slash)."""
    mbp = (master_bp or "").rstrip("/")
    return f"{mbp}/settings-node/{node_id}/app"


def jar_get(node_id: str) -> dict | None:
    jar = _JARS.get(node_id)
    if not jar:
        return None
    if float(jar.get("exp") or 0) <= time.time() + 30:
        _JARS.pop(node_id, None)
        return None
    return jar


def jar_put(node_id: str, jar: dict) -> None:
    _JARS[node_id] = jar


def jar_clear(node_id: str) -> None:
    _JARS.pop(node_id, None)


def _parse_set_cookie(header: str) -> tuple[str, str]:
    """Return (name, value) from a Set-Cookie header (first segment only)."""
    first = (header or "").split(";", 1)[0].strip()
    if "=" not in first:
        return "", ""
    name, _, val = first.partition("=")
    return name.strip(), val.strip()


def ensure_session(node: dict, *, manage_request, confirm: str = "yes") -> dict:
    """Mint + redeem a remote admin session; cache cookie for proxying.

    ``manage_request`` is ``nodes.manage_request`` (injected to avoid cycles).
    """
    node_id = str(node.get("id") or "")
    if not node_id:
        return {"ok": False, "error": "no node id"}
    if node.get("nat"):
        return {"ok": False, "error": "NAT: HTTP proxy панели недоступен"}
    existing = jar_get(node_id)
    if existing:
        return {"ok": True, "cached": True, **{k: existing.get(k) for k in ("origin", "base_path", "user", "exp")}}

    mint = manage_request(node, action="mint_admin_session", params={"confirm": confirm}, timeout=30)
    if not mint.get("ok"):
        return {"ok": False, "error": mint.get("error") or "mint_admin_session failed"}

    origin = panel_origin(node)
    if not origin:
        return {"ok": False, "error": "нет URL/domain ноды"}
    redeem_path = str(mint.get("redeem_path") or "").strip()
    ticket = str(mint.get("ticket") or "").strip()
    if not redeem_path and ticket:
        rbp = str(mint.get("base_path") or node_base_path(node) or "").strip().strip("/")
        redeem_path = f"/{rbp}/agent/manage-session/{ticket}" if rbp else f"/agent/manage-session/{ticket}"
    if not redeem_path:
        return {"ok": False, "error": "mint: нет redeem_path"}
    if not redeem_path.startswith("http"):
        redeem_url = origin + (redeem_path if redeem_path.startswith("/") else "/" + redeem_path)
    else:
        redeem_url = redeem_path

    token = node.get("token") or ""
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "L2XPanel-NodeProxy/1.0",
        "Accept": "application/json",
    }
    req = urllib.request.Request(redeem_url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_SSL) as resp:
            raw = resp.read().decode("utf-8", "replace")
            set_cookies = []
            # http.client may expose get_all
            try:
                set_cookies = resp.headers.get_all("Set-Cookie") or []
            except Exception:
                sc = resp.headers.get("Set-Cookie")
                if sc:
                    set_cookies = [sc]
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {}
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read().decode("utf-8", "replace")[:400]
        except Exception:
            err_body = ""
        return {"ok": False, "error": f"redeem HTTP {exc.code}: {err_body or exc.reason}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"redeem: {exc}"}

    cookie_name = str(mint.get("cookie_name") or "session")
    cookie_val = ""
    for sc in set_cookies:
        n, v = _parse_set_cookie(sc)
        if n == cookie_name or (not cookie_val and n):
            cookie_name, cookie_val = n, v
            if n == str(mint.get("cookie_name") or "session"):
                break
    if not cookie_val:
        return {"ok": False, "error": "redeem: нет Set-Cookie session"}

    hours = float(mint.get("session_hours") or 2)
    exp = time.time() + max(600.0, hours * 3600.0 * 0.9)
    rbp = str(mint.get("base_path") or node_base_path(node) or "").strip().strip("/")
    jar = {
        "cookie_name": cookie_name,
        "cookie": cookie_val,
        "exp": exp,
        "origin": origin,
        "base_path": rbp,
        "user": str(mint.get("user") or body.get("user") or ""),
    }
    jar_put(node_id, jar)
    return {"ok": True, "cached": False, "origin": origin, "base_path": rbp, "user": jar["user"], "exp": exp}


def rewrite_set_cookie(value: str, mount: str) -> str:
    parts = []
    for part in value.split(";"):
        p = part.strip()
        low = p.lower()
        if low.startswith("path="):
            parts.append(f"Path={mount}/")
        elif low.startswith("domain="):
            continue  # host-only under master
        else:
            parts.append(p)
    return "; ".join(parts)


def rewrite_location(value: str, *, mount: str, origin: str, remote_bp: str) -> str:
    v = (value or "").strip()
    if not v:
        return v
    for prefix in (origin, origin + "/"):
        if v.startswith(prefix.rstrip("/")):
            v = v[len(origin):] or "/"
            break
    rbp = (remote_bp or "").strip().strip("/")
    prefix = f"/{rbp}" if rbp else ""
    if prefix and (v == prefix or v.startswith(prefix + "/")):
        rest = v[len(prefix):].lstrip("/")
        return f"{mount}/{rest}" if rest else f"{mount}/"
    if v.startswith("/") and not v.startswith(mount):
        # Absolute path on node without base_path strip
        if prefix and v.startswith(prefix):
            rest = v[len(prefix):].lstrip("/")
            return f"{mount}/{rest}" if rest else f"{mount}/"
        return mount + v
    return v


def rewrite_body(body: bytes, content_type: str, *, mount: str, origin: str, remote_bp: str) -> bytes:
    ct = (content_type or "").lower()
    if not any(x in ct for x in ("text/html", "javascript", "json", "css", "text/plain", "xml")):
        return body
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    rbp = (remote_bp or "").strip().strip("/")
    remote_prefix = f"/{rbp}" if rbp else ""
    # Absolute origin URLs
    if origin:
        text = text.replace(origin + remote_prefix, mount)
        text = text.replace(origin, mount)  # rare bare origin links
    if remote_prefix:
        # href="/bp/…"), action, src, fetch
        for quote in ('"', "'", "`"):
            text = text.replace(f"{quote}{remote_prefix}/", f"{quote}{mount}/")
            text = text.replace(f"{quote}{remote_prefix}{quote}", f"{quote}{mount}/{quote}")
        # url(/bp/…)
        text = text.replace(f"url({remote_prefix}/", f"url({mount}/")
        text = text.replace(f"url('{remote_prefix}/", f"url('{mount}/")
        text = text.replace(f'url("{remote_prefix}/', f'url("{mount}/')
    # Root-relative panel paths that omit base when empty remote_bp
    if not remote_prefix:
        pass
    return text.encode("utf-8")


def proxy_request(
    *,
    method: str,
    jar: dict,
    mount: str,
    rel_path: str,
    query: str = "",
    headers_in: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 60,
) -> dict:
    """Perform upstream request. Returns {status, headers:list, body, content_type, error?}."""
    origin = str(jar.get("origin") or "")
    rbp = str(jar.get("base_path") or "").strip().strip("/")
    rel = (rel_path or "").lstrip("/")
    if rbp:
        target_path = f"/{rbp}/{rel}" if rel else f"/{rbp}/"
    else:
        target_path = f"/{rel}" if rel else "/"
    target = origin + target_path + (f"?{query}" if query else "")

    headers: dict[str, str] = {}
    for k, v in (headers_in or {}).items():
        lk = k.lower()
        if lk in _HOP or lk.startswith("x-forwarded") or lk == "forwarded":
            continue
        if lk == "cookie":
            continue  # only jar cookie
        if lk == "referer" or lk == "origin":
            continue
        headers[k] = v
    host = urlparse(origin).netloc
    headers["Host"] = host
    headers["Cookie"] = f"{jar.get('cookie_name') or 'session'}={jar.get('cookie')}"
    headers["Accept-Encoding"] = "identity"
    headers["User-Agent"] = headers.get("User-Agent") or "L2XPanel-NodeProxy/1.0"

    req = urllib.request.Request(target, data=body if method not in ("GET", "HEAD") else None,
                                 method=method, headers=headers)
    try:
        # Do not follow redirects: browser must see rewritten Location (else URL stays on
        # /pihole-gate/... and relative Pi-hole assets resolve to a 404 path).
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
            resp_headers = list(resp.headers.items())
            content_type = resp.headers.get("Content-Type") or ""
            try:
                set_cookies = resp.headers.get_all("Set-Cookie") or []
            except Exception:
                sc = resp.headers.get("Set-Cookie")
                set_cookies = [sc] if sc else []
    except urllib.error.HTTPError as exc:
        raw = exc.read() if exc.fp else b""
        status = exc.code
        resp_headers = list(exc.headers.items()) if exc.headers else []
        content_type = (exc.headers.get("Content-Type") if exc.headers else "") or ""
        try:
            set_cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
        except Exception:
            set_cookies = []
        set_cookies = set_cookies or []
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "status": 502, "body": b"", "headers": [], "content_type": ""}

    # Refresh cookie if upstream rotated session
    for sc in set_cookies or []:
        n, v = _parse_set_cookie(sc)
        if n and v and n == (jar.get("cookie_name") or "session"):
            jar["cookie"] = v

    raw = rewrite_body(raw, content_type, mount=mount, origin=origin, remote_bp=rbp)
    out_headers: list[tuple[str, str]] = []
    for k, v in resp_headers:
        lk = k.lower()
        if lk in _HOP or lk in ("content-length", "content-encoding"):
            continue
        if lk == "location":
            out_headers.append(("Location", rewrite_location(v, mount=mount, origin=origin, remote_bp=rbp)))
        elif lk == "set-cookie":
            out_headers.append(("Set-Cookie", rewrite_set_cookie(v, mount)))
        elif lk == "content-type":
            out_headers.append(("Content-Type", v))
        else:
            out_headers.append((k, v))

    return {
        "ok": True,
        "status": status,
        "body": raw,
        "headers": out_headers,
        "content_type": content_type,
        "set_cookies": set_cookies or [],
    }

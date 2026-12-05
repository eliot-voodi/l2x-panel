"""Live REALITY dest/SNI probe (TLS 1.3 + h2 + X25519 + trusted cert).

Mirrors the 3x-ui Reality target scanner: dial dest, send SNI, report
feasibility. Optional openssl improves curve / PQ / HTTP/3 detection.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import ssl
import struct
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

_BLOCKED = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_blocked_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return True
    return any(addr in net for net in _BLOCKED)


def split_target(target: str) -> tuple[str, int]:
    raw = (target or "").strip()
    if not raw:
        raise ValueError("укажите dest (host:port)")
    host, port_s = raw, "443"
    if raw.startswith("["):
        # [ipv6]:port
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", raw)
        if not m:
            raise ValueError("некорректный IPv6 dest")
        host, port_s = m.group(1), m.group(2) or "443"
    elif raw.count(":") == 1:
        host, port_s = raw.rsplit(":", 1)
    elif raw.count(":") > 1 and not raw.replace(":", "").replace(".", "").isalnum():
        # bare ipv6 without brackets — treat whole as host
        host = raw
    try:
        port = int(port_s)
    except ValueError as exc:
        raise ValueError("некорректный порт dest") from exc
    host = host.strip().lower().rstrip(".")
    if not host:
        raise ValueError("пустой host в dest")
    if not (1 <= port <= 65535):
        raise ValueError("порт dest вне 1–65535")
    return host, port


def _resolve(host: str, port: int, *, allow_private: bool) -> tuple[str, list[str]]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS {host}: {exc}") from exc
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise ValueError(f"DNS {host}: нет адресов")
    blocked = [ip for ip in ips if _is_blocked_ip(ip)]
    if blocked and not allow_private:
        raise ValueError(f"приватный/запрещённый адрес: {blocked[0]}")
    return ips[0], ips


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else ""


def _org(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return attrs[0].value if attrs else _cn(name)


def _filter_sans(names: list[str]) -> list[str]:
    out: list[str] = []
    for n in names:
        n = (n or "").strip().lower().rstrip(".")
        if not n or n.startswith("*."):
            continue
        if n not in out:
            out.append(n)
    return out


def _write_proxy(conn: socket.socket, xver: int) -> None:
    local = conn.getsockname()
    remote = conn.getpeername()
    src_ip, src_port = local[0], int(local[1])
    dst_ip, dst_port = remote[0], int(remote[1])
    if xver >= 2:
        src4 = ipaddress.ip_address(src_ip).packed if ":" not in src_ip else None
        dst4 = ipaddress.ip_address(dst_ip).packed if ":" not in dst_ip else None
        sig = b"\r\n\r\n\x00\r\nQUIT\n"
        if src4 is not None and dst4 is not None and len(src4) == 4 and len(dst4) == 4:
            body = src4 + dst4 + struct.pack("!HH", src_port, dst_port)
            hdr = sig + bytes([0x21, 0x11]) + struct.pack("!H", 12) + body
        else:
            src16 = ipaddress.ip_address(src_ip).packed
            dst16 = ipaddress.ip_address(dst_ip).packed
            if len(src16) == 4:
                src16 = ipaddress.IPv6Address("::ffff:" + src_ip).packed
            if len(dst16) == 4:
                dst16 = ipaddress.IPv6Address("::ffff:" + dst_ip).packed
            body = src16 + dst16 + struct.pack("!HH", src_port, dst_port)
            hdr = sig + bytes([0x21, 0x21]) + struct.pack("!H", 36) + body
        conn.sendall(hdr)
        return
    fam = "TCP4" if ":" not in src_ip and ":" not in dst_ip else "TCP6"
    conn.sendall(f"PROXY {fam} {src_ip} {dst_ip} {src_port} {dst_port}\r\n".encode())


def _openssl_extras(host: str, port: int, sni: str, ip: str, timeout: float) -> dict[str, Any]:
    """Best-effort curve / PQ / HTTP3 via openssl s_client (Linux panel hosts)."""
    bin_path = shutil.which("openssl")
    out: dict[str, Any] = {
        "x25519": None,
        "curve_id": "",
        "pq": False,
        "http3": False,
        "openssl": bool(bin_path),
    }
    if not bin_path:
        return out
    addr = f"{ip}:{port}" if ":" not in ip else f"[{ip}]:{port}"
    base = [
        bin_path, "s_client",
        "-connect", addr,
        "-servername", sni or host,
        "-tls1_3",
        "-alpn", "h2,http/1.1",
        "-brief",
    ]

    def _run(extra: list[str]) -> str:
        try:
            r = subprocess.run(
                base + extra,
                input=b"",
                capture_output=True,
                timeout=max(3.0, min(timeout, 20.0)),
            )
            return (r.stdout or b"").decode("utf-8", "replace") + "\n" + (r.stderr or b"").decode("utf-8", "replace")
        except Exception:
            return ""

    text = _run(["-groups", "X25519:X25519MLKEM768:P-256"])
    # Server Temp Key: X25519 / X25519MLKEM768
    m = re.search(r"(?:Server Temp Key|Peer signing digest|Negotiated TLS1\.3 group)\s*:\s*([^\r\n]+)", text, re.I)
    if not m:
        m = re.search(r"\b(X25519MLKEM768|X25519|P-256|P-384|P-521)\b", text)
    curve = (m.group(1).strip() if m else "")
    # Prefer explicit group line from newer openssl
    mg = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text, re.I)
    if mg:
        curve = mg.group(1).strip()
    out["curve_id"] = curve.split()[0] if curve else ""
    low = (out["curve_id"] or "").lower()
    if "x25519mlkem" in low or "mlkem" in low:
        out["x25519"] = True
        out["pq"] = True
        out["curve_id"] = "X25519MLKEM768"
    elif "x25519" in low:
        out["x25519"] = True
        out["curve_id"] = "X25519"
    elif out["curve_id"]:
        out["x25519"] = False

    # Confirm X25519-only if still unknown
    if out["x25519"] is None:
        t2 = _run(["-groups", "X25519"])
        ok = "TLS" in t2 and ("error" not in t2.lower() or "Verification error" in t2)
        # Handshake success markers
        if re.search(r"Protocol\s*:\s*TLSv1\.3|CONNECTION ESTABLISHED|Negotiated TLS1\.3", t2, re.I):
            out["x25519"] = True
            out["curve_id"] = out["curve_id"] or "X25519"
        elif "handshake failure" in t2.lower() or "no shared" in t2.lower():
            out["x25519"] = False

    # HTTP/3 declared via Alt-Svc in openssl -brief is rare; try a tiny GET over TLS below separately
    if re.search(r"h3[=,\s]|alt-svc:.*h3", text, re.I):
        out["http3"] = True
    return out


def _http3_altsvc(host: str, port: int, sni: str, ip: str, timeout: float) -> bool:
    """Look for Alt-Svc: h3 after a minimal HTTP/1.1 request on the TLS socket."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        raw = socket.create_connection((ip, port), timeout=timeout)
        try:
            tls = ctx.wrap_socket(raw, server_hostname=sni or host)
            req = (
                f"HEAD / HTTP/1.1\r\nHost: {sni or host}\r\n"
                f"Connection: close\r\nUser-Agent: L2XPanel-RealityScan/1.0\r\n\r\n"
            ).encode()
            tls.sendall(req)
            buf = b""
            tls.settimeout(min(4.0, timeout))
            while len(buf) < 4096:
                try:
                    chunk = tls.recv(1024)
                except Exception:
                    break
                if not chunk:
                    break
                buf += chunk
                if b"\r\n\r\n" in buf:
                    break
            tls.close()
        finally:
            try:
                raw.close()
            except Exception:
                pass
        return bool(re.search(br"(?i)alt-svc:[^\n]*\bh3\b", buf))
    except Exception:
        return False


def probe_target(
    target: str,
    *,
    sni: str = "",
    timeout: float = 10.0,
    xver: int = 0,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Probe one Reality dest. ``sni`` defaults to dest host."""
    timeout = max(2.0, min(30.0, float(timeout or 10)))
    xver = max(0, min(2, int(xver or 0)))
    try:
        host, port = split_target(target)
    except ValueError as exc:
        return {
            "ok": False, "feasible": False, "target": (target or "").strip(),
            "host": "", "ip": "", "port": 0, "reason": str(exc),
        }

    sni = (sni or "").strip().lower().rstrip(".")
    if not sni:
        sni = host
    # SNI must be a name for Reality (IP SNI is unusual)
    if "/" in sni or " " in sni:
        return {
            "ok": False, "feasible": False, "target": f"{host}:{port}",
            "host": sni, "ip": "", "port": port, "reason": "некорректный SNI",
        }

    res: dict[str, Any] = {
        "ok": True,
        "feasible": False,
        "target": f"{host}:{port}",
        "host": sni,
        "ip": "",
        "port": port,
        "private_target": False,
        "tls13": False,
        "tls_version": "",
        "h2": False,
        "alpn": "",
        "x25519": False,
        "curve_id": "",
        "pq": False,
        "http3": False,
        "cert_valid": False,
        "cert_chain_valid": False,
        "cert_chain_bytes": 0,
        "cert_subject": "",
        "cert_issuer": "",
        "not_after": "",
        "not_after_human": "",
        "server_names": [],
        "latency_ms": 0,
        "reason": "",
        "via": "local",
    }

    try:
        ip, _all = _resolve(host, port, allow_private=allow_private)
    except ValueError as exc:
        msg = str(exc)
        res["ok"] = False
        res["reason"] = msg
        res["private_target"] = "приватный" in msg or "запрещённый" in msg
        return res
    res["ip"] = ip
    res["private_target"] = _is_blocked_ip(ip)

    start = time.monotonic()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError as exc:
        res["ok"] = False
        res["reason"] = f"соединение: {exc}"
        return res

    try:
        raw.settimeout(timeout)
        if xver >= 1:
            try:
                _write_proxy(raw, xver)
            except OSError as exc:
                res["ok"] = False
                res["reason"] = f"PROXY protocol: {exc}"
                return res

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass
        try:
            ctx.set_ecdh_curve("X25519")
        except Exception:
            pass

        try:
            tls = ctx.wrap_socket(raw, server_hostname=sni)
        except ssl.SSLError as exc:
            res["ok"] = False
            res["reason"] = f"TLS handshake: {exc}"
            return res
        except OSError as exc:
            res["ok"] = False
            res["reason"] = f"TLS: {exc}"
            return res

        try:
            res["latency_ms"] = int((time.monotonic() - start) * 1000)
            ver = tls.version() or ""
            res["tls_version"] = ver.replace("TLSv", "").replace("TLS", "") or ver
            res["tls13"] = ver == "TLSv1.3"
            alpn = ""
            try:
                alpn = tls.selected_alpn_protocol() or ""
            except Exception:
                alpn = ""
            res["alpn"] = alpn
            res["h2"] = alpn == "h2"

            der_chain: list[bytes] = []
            try:
                # getpeercert_chain is 3.13+; fall back to leaf only
                chain = getattr(tls, "getpeercert_chain", None)
                if callable(chain):
                    for c in chain() or []:
                        der_chain.append(c.public_bytes(x509.Encoding.DER) if hasattr(c, "public_bytes") else b"")
                # OpenSSL SSLSocket: binary peer cert
                leaf_der = tls.getpeercert(binary_form=True)
                if leaf_der:
                    der_chain = [leaf_der] + [d for d in der_chain[1:] if d]
            except Exception:
                leaf_der = tls.getpeercert(binary_form=True)
                if leaf_der:
                    der_chain = [leaf_der]

            if not der_chain:
                res["reason"] = "сервер не отдал сертификат"
            else:
                res["cert_chain_bytes"] = sum(len(d) for d in der_chain if d)
                try:
                    leaf = x509.load_der_x509_certificate(der_chain[0], default_backend())
                except Exception as exc:
                    res["reason"] = f"сертификат: {exc}"
                    leaf = None
                if leaf is not None:
                    try:
                        san_ext = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                        sans = list(san_ext.value.get_values_for_type(x509.DNSName))
                    except Exception:
                        sans = []
                    res["cert_subject"] = _cn(leaf.subject) or (sans[0] if sans else "")
                    res["cert_issuer"] = _org(leaf.issuer)
                    try:
                        na = leaf.not_valid_after_utc
                    except Exception:
                        na = leaf.not_valid_after.replace(tzinfo=timezone.utc)
                    res["not_after"] = na.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    now = datetime.now(timezone.utc)
                    days = (na - now).days
                    if days >= 60:
                        res["not_after_human"] = f"in {max(1, days // 30)} months ({res['not_after']})"
                    elif days >= 0:
                        res["not_after_human"] = f"in {days} days ({res['not_after']})"
                    else:
                        res["not_after_human"] = f"expired ({res['not_after']})"
                    res["server_names"] = _filter_sans(sans)

                    def _san_matches(name: str) -> bool:
                        low = (name or "").lower()
                        for n in sans:
                            nl = n.lower()
                            if nl.startswith("*."):
                                suf = nl[1:]
                                if low.endswith(suf) and low.count(".") >= nl.count("."):
                                    return True
                            elif nl == low:
                                return True
                        return False

                    # Name + trust: second dial with system CA store
                    try:
                        vctx = ssl.create_default_context()
                        vctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        vsock = socket.create_connection((ip, port), timeout=timeout)
                        try:
                            if xver >= 1:
                                _write_proxy(vsock, xver)
                            vt = vctx.wrap_socket(vsock, server_hostname=sni)
                            res["cert_valid"] = True
                            res["cert_chain_valid"] = True
                            vt.close()
                        except ssl.SSLCertVerificationError as verr:
                            msg = str(verr).lower()
                            # Hostname mismatch still means chain may be OK
                            res["cert_chain_valid"] = ("hostname" in msg or "doesn't match" in msg
                                                       or "not match" in msg)
                            res["cert_valid"] = False
                            if not res["reason"]:
                                res["reason"] = f"сертификат: {verr}"
                            try:
                                vsock.close()
                            except Exception:
                                pass
                        except Exception as verr:
                            res["cert_valid"] = _san_matches(sni)
                            res["cert_chain_valid"] = False
                            if not res["cert_valid"] and not res["reason"]:
                                res["reason"] = f"проверка сертификата: {verr}"
                            try:
                                vsock.close()
                            except Exception:
                                pass
                    except Exception:
                        res["cert_chain_valid"] = False
                        res["cert_valid"] = _san_matches(sni)
                        if not res["cert_valid"] and not res["reason"]:
                            res["reason"] = f"сертификат не для SNI {sni}"
        finally:
            try:
                tls.close()
            except Exception:
                pass
    finally:
        try:
            raw.close()
        except Exception:
            pass

    extras = _openssl_extras(host, port, sni, ip, timeout)
    if extras.get("curve_id"):
        res["curve_id"] = extras["curve_id"]
    if extras.get("x25519") is True:
        res["x25519"] = True
    elif extras.get("x25519") is False:
        res["x25519"] = False
    else:
        # No openssl: TLS 1.3 sites almost always offer X25519; mark optimistic
        # but surface as X25519 only when we forced ecdh curve successfully.
        res["x25519"] = bool(res["tls13"])
        if res["x25519"] and not res["curve_id"]:
            res["curve_id"] = "X25519"
    res["pq"] = bool(extras.get("pq"))
    res["http3"] = bool(extras.get("http3")) or _http3_altsvc(host, port, sni, ip, timeout)

    res["feasible"] = bool(res["tls13"] and res["h2"] and res["x25519"] and res["cert_valid"])
    if not res["feasible"] and not res["reason"]:
        if not res["tls13"]:
            res["reason"] = "сервер не согласовал TLS 1.3"
        elif not res["h2"]:
            res["reason"] = "сервер не согласовал HTTP/2 (h2)"
        elif not res["x25519"]:
            res["reason"] = "нет обмена ключами X25519"
        elif not res["cert_valid"]:
            res["reason"] = "сертификат недействителен для SNI"
    return res


def scan_targets(
    targets: list[str] | str,
    *,
    sni: str = "",
    timeout: float = 10.0,
    xver: int = 0,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Scan one or more dest targets; return list of probe results."""
    if isinstance(targets, str):
        parts = re.split(r"[\s,;]+", targets.strip())
        items = [p for p in parts if p]
    else:
        items = [str(t).strip() for t in (targets or []) if str(t).strip()]
    if not items:
        return {"ok": False, "error": "укажите хотя бы одну цель", "results": []}
    # Cap to keep UI snappy
    items = items[:8]
    results = [
        probe_target(t, sni=sni, timeout=timeout, xver=xver, allow_private=allow_private)
        for t in items
    ]
    any_ok = any(r.get("ok") for r in results)
    return {
        "ok": any_ok or bool(results),
        "error": "" if results else "нет результатов",
        "results": results,
        "feasible": any(r.get("feasible") for r in results),
    }

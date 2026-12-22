"""Happ JSON: «Все операторы» (AUTO + CDN failover, CDN→foreign dialerProxy)."""
from __future__ import annotations

import copy
import re
from typing import Any

import protocols as P


def _z(store: dict) -> dict:
    return (store.get("settings") or {}).get("zvire_cdn") or {}


def _split_lines(text: str) -> list[str]:
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _remark_matches(remark: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    rm = (remark or "").lower()
    for p in patterns:
        if p.lower() in rm:
            return True
    return False


def _is_zvire_edge_ep(ep: dict, z: dict) -> bool:
    rm = str(ep.get("remark") or "")
    if rm in ("CDN", "ORIGIN"):
        return True
    tag = str(ep.get("_inbound_tag") or "")
    if tag and tag == str(z.get("inbound_tag") or "cdn-xhttp-zvire"):
        return True
    addr = str(ep.get("address") or "").lower()
    for dom in (z.get("cdn_domain"), z.get("origin_domain")):
        if dom and dom.lower() in addr:
            return True
    return False


def _pick_cdn_ep(eps: list[dict]) -> dict | None:
    for e in eps:
        if str(e.get("remark") or "") == "CDN":
            return e
    for e in eps:
        if (e.get("net") == "xhttp") and (e.get("mode") == "packet-up"):
            return e
    return None


def _zvire_edge_endpoints(store: dict, client: dict) -> list[dict]:
    """CDN/ORIGIN из master inbound — не зависит от групп ядер клиента."""
    z = _z(store)
    tag = str(z.get("inbound_tag") or "cdn-xhttp-zvire")
    ib = next(
        (
            x for x in (store.get("inbounds") or [])
            if isinstance(x, dict) and x.get("tag") == tag and x.get("enabled", True)
        ),
        None,
    )
    if not ib:
        return []
    try:
        import xray_runtime as xray
    except Exception:
        return []
    host = str(z.get("origin_domain") or ib.get("share_host") or "").strip().lower()
    if not host:
        host = xray._panel_share_host(store)
    ib_use = xray._fill_inbound_share_host(store, ib, host)
    idents = xray.client_identities(store, client, ib_use)
    ident = next((i for i in idents if i.get("main")), None)
    if not ident and idents:
        ident = idents[0]
    if not ident:
        ident = {"uuid": client.get("uuid"), "email": client.get("email"), "main": True}
    base = P.endpoint_for(ib_use, ident, host, str(ib_use.get("remark") or tag))
    if not base:
        return []
    base["_inbound_tag"] = tag
    try:
        return list(P._apply_external_proxy(base, ib_use))
    except Exception:
        return [base]


def _system_outbounds() -> list[dict]:
    return [
        {"tag": "direct", "protocol": "freedom", "settings": {"userLevel": 8},
         "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}},
        {"tag": "block", "protocol": "blackhole"},
        {"tag": "dns-out", "protocol": "dns"},
    ]


def _routing_rules(main_bal: str) -> dict[str, Any]:
    return {
        "domainStrategy": "IPIfNonMatch",
        "balancers": [{
            "tag": main_bal,
            "selector": [],
            "fallbackTag": "",
            "strategy": {"type": "leastPing"},
        }],
        "rules": [
            {"type": "field", "inboundTag": ["socks", "http"], "port": 53, "outboundTag": "dns-out"},
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
            {"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
            {"type": "field", "network": "tcp,udp", "balancerTag": main_bal},
        ],
    }


def _inbounds_tpl() -> list[dict]:
    return [
        {
            "tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
        },
        {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": {}},
    ]


def _build_auto_cfg(
    auto_eps: list[dict],
    *,
    title: str,
    extras: dict | None,
    doh_url: str,
    doh_tunnel: bool,
) -> dict | None:
    if not auto_eps:
        return None
    cfg = P.xray_unified_client_config(
        auto_eps, extras,
        doh_url=doh_url, doh_in_tunnel=doh_tunnel,
        remarks=title, balancer_strategy="leastPing",
    )
    cfg["remarks"] = title
    return cfg


def _proxy_tags_from_cfg(cfg: dict) -> list[str]:
    skip = {"direct", "block", "dns-out", "fragment"}
    tags: list[str] = []
    for o in cfg.get("outbounds") or []:
        if not isinstance(o, dict):
            continue
        t = str(o.get("tag") or "")
        if not t or t in skip or t.startswith("LOOP-"):
            continue
        if o.get("protocol") in ("freedom", "blackhole", "dns"):
            continue
        tags.append(t)
    return tags


def _eps_for_cdn_dialer_chain(eps: list[dict]) -> list[dict]:
    """Лучший transport на каждый exit-host для dialerProxy через CDN (без WS/gRPC)."""
    by_addr: dict[str, dict] = {}
    for ep in sorted(eps, key=P._transport_rank):
        if not isinstance(ep, dict):
            continue
        addr = str(ep.get("address") or "").strip().lower()
        if not addr:
            continue
        net = str(ep.get("net") or "")
        if net in ("ws", "grpc", "httpupgrade"):
            continue
        if addr not in by_addr:
            by_addr[addr] = ep
    return list(by_addr.values())


def _chained_copies(
    outbounds: list[dict],
    tags: list[str],
    dialer_tag: str,
) -> tuple[list[dict], list[str]]:
    """Duplicate exit outbounds; dial foreign via CDN (dialerProxy)."""
    by_tag = {str(o.get("tag")): o for o in outbounds if o.get("tag")}
    chained: list[dict] = []
    chained_tags: list[str] = []
    for t in tags:
        src = by_tag.get(t)
        if not src:
            continue
        ob = copy.deepcopy(src)
        ntag = f"{t}-via-cdn"
        ob["tag"] = ntag
        st = ob.setdefault("streamSettings", {})
        so = st.setdefault("sockopt", {})
        so["dialerProxy"] = dialer_tag
        chained.append(ob)
        chained_tags.append(ntag)
    return chained, chained_tags


PROFILE_MAIN = "main"
PROFILE_AUTO = "auto"
PROFILE_CDN = "cdn"


def _operators_base_title(store: dict) -> str:
    z = _z(store)
    return str(z.get("operators_title") or "Все операторы").strip() or "Все операторы"


def _remark_with_prefix(store: dict, client: dict, title: str) -> str:
    z = _z(store)
    use_prefix = z.get("operators_use_bs_prefix", True) is not False
    if _client_in_bs_group(store, client) and use_prefix:
        prefix = str(z.get("bs_group_prefix") or "БС").strip() or "БС"
        return f"{prefix} · {title}"
    return title


def _profile_remark(store: dict, client: dict, *, suffix: str = "") -> str:
    """Имя профиля в Happ. operators_simple_names → только operators_title (без · AUTO/CDN)."""
    title = _operators_base_title(store)
    z = _z(store)
    if z.get("operators_simple_names"):
        return _remark_with_prefix(store, client, title)
    if suffix:
        return _remark_with_prefix(store, client, f"{title}{suffix}")
    return _remark_with_prefix(store, client, title)


def _client_has_bs_group(store: dict, client: dict) -> bool:
    try:
        import zvire_cdn as zc

        return zc.client_in_bs_group(store, client)
    except Exception:
        return False


def _client_in_bs_group(store: dict, client: dict) -> bool:
    z = _z(store)
    if not bool(z.get("operators_require_bs_group", True)):
        return True
    return _client_has_bs_group(store, client)


def _enabled_profile_keys(store: dict, client: dict | None = None) -> set[str]:
    try:
        import zvire_cdn as zc

        if client is not None:
            g = zc.client_bs_group(store, client)
            if isinstance(g, dict):
                raw = g.get("zvire_bs_profiles")
                if isinstance(raw, list) and raw:
                    return {str(k) for k in raw}
    except Exception:
        pass
    z = _z(store)
    keys = z.get("bs_profiles")
    if isinstance(keys, list) and keys:
        return {str(k) for k in keys}
    gid = str(z.get("bs_group_id") or "").strip()
    try:
        import xray_runtime as xray

        g = xray.get_group(store, gid) if gid else None
        if not g:
            for gr in xray.ensure_groups(store):
                if str(gr.get("name") or "").strip() == "БС" or gr.get("zvire_bs_group"):
                    g = gr
                    break
        raw = (g or {}).get("zvire_bs_profiles")
        if isinstance(raw, list) and raw:
            return {str(k) for k in raw}
    except Exception:
        pass
    return {PROFILE_MAIN, PROFILE_AUTO, PROFILE_CDN}


def _filter_profiles(profiles: list[dict], keys: set[str]) -> list[dict]:
    out: list[dict] = []
    for p in profiles:
        k = str(p.get("_zvire_profile") or "")
        if k and k not in keys:
            continue
        out.append(p)
    return out


def build_operators_profiles(
    store: dict,
    client: dict,
    auto_eps: list[dict],
    cdn_ep: dict,
    *,
    extras: dict | None,
    doh_url: str = "",
    doh_tunnel: bool = False,
) -> list[dict]:
    z = _z(store)
    title_main = _profile_remark(store, client)
    title_auto = _profile_remark(store, client, suffix=" · AUTO")
    title_cdn = _profile_remark(store, client, suffix=" · CDN")
    exit_patterns = _split_lines(str(z.get("cdn_exit_remarks_text") or ""))
    chain_exit = bool(z.get("cdn_chain_exit", True))

    profiles: list[dict] = []

    auto_cfg = _build_auto_cfg(
        auto_eps, title=title_auto, extras=extras, doh_url=doh_url, doh_tunnel=doh_tunnel,
    )
    if auto_cfg:
        auto_cfg["_zvire_profile"] = PROFILE_AUTO
        profiles.append(auto_cfg)

    cdn_direct = P.xray_client_config(cdn_ep, extras, doh_url=doh_url, doh_in_tunnel=doh_tunnel)
    cdn_direct["remarks"] = title_cdn
    cdn_direct["_zvire_profile"] = PROFILE_CDN
    profiles.append(cdn_direct)

    if not auto_cfg or not chain_exit:
        main = copy.deepcopy(auto_cfg or cdn_direct)
        main["remarks"] = title_main
        main["_zvire_profile"] = PROFILE_MAIN
        profiles.insert(0, main)
        return profiles

    used: set[str] = set()
    cdn_tag = "ZVIRE-CDN-ENTRY"
    used.add(cdn_tag)
    cdn_ob = P._endpoint_to_named_outbound(cdn_ep, cdn_tag)

    direct_tags: list[str] = []
    direct_outs: list[dict] = []
    rank = 0
    for ep in sorted(auto_eps, key=P._transport_rank):
        exit_ok = _remark_matches(str(ep.get("remark") or ""), exit_patterns)
        if not exit_ok:
            continue
        rank += 1
        tag = P._outbound_tag_for_ep(ep, rank, used)
        direct_tags.append(tag)
        direct_outs.append(P._endpoint_to_named_outbound(ep, tag))

    if not direct_tags:
        direct_tags = _proxy_tags_from_cfg(auto_cfg)
        for o in auto_cfg.get("outbounds") or []:
            if str(o.get("tag")) in direct_tags:
                direct_outs.append(copy.deepcopy(o))

    chained_outs, chained_tags = _chained_copies(direct_outs, direct_tags, cdn_tag)

    chain_eps = _eps_for_cdn_dialer_chain(
        [e for e in auto_eps if _remark_matches(str(e.get("remark") or ""), exit_patterns)]
        or list(auto_eps)
    )
    chain_used: set[str] = {cdn_tag}
    cdn_chain_tags: list[str] = []
    cdn_chain_outs: list[dict] = []
    cr = 0
    for ep in sorted(chain_eps, key=P._transport_rank):
        cr += 1
        tg = P._outbound_tag_for_ep(ep, cr, chain_used)
        cdn_chain_tags.append(tg)
        cdn_chain_outs.append(P._endpoint_to_named_outbound(ep, tg))
    cdn_chained_outs, cdn_chained_tags = _chained_copies(
        cdn_chain_outs, cdn_chain_tags, cdn_tag,
    )

    main_bal = "BAL-OPERATORS"
    # Direct + *-via-cdn in one pool: burstObservatory отсекает мёртвые direct;
    # остаются chained (dialerProxy → CDN, потом дозвон до зарубежной ноды).
    all_proxy_tags = list(direct_tags) + list(chained_tags)
    routing = _routing_rules(main_bal)
    routing["balancers"][0]["selector"] = list(all_proxy_tags)
    routing["balancers"][0]["fallbackTag"] = cdn_tag

    obs: list[dict] = list(direct_outs) + [cdn_ob] + list(chained_outs) + _system_outbounds()

    main_cfg: dict[str, Any] = {
        "remarks": title_main,
        "log": {"loglevel": "warning"},
        "dns": {
            "queryStrategy": "UseIPv4",
            "servers": P._client_dns_servers(doh_url=doh_url, doh_in_tunnel=doh_tunnel),
        },
        "inbounds": _inbounds_tpl(),
        "outbounds": obs,
        "routing": routing,
        "burstObservatory": {
            "subjectSelector": all_proxy_tags,
            "pingConfig": {
                "destination": "https://www.gstatic.com/generate_204",
                "httpMethod": "GET",
                "interval": "1m",
                "sampling": 1,
                "timeout": "5s",
            },
        },
    }
    main_cfg = P.apply_sub_json_extras(main_cfg, extras, ep=auto_eps[0] if auto_eps else cdn_ep)
    main_cfg["_zvire_profile"] = PROFILE_MAIN

    # CDN-only: dialerProxy → зарубежная нода (урезанный набор transport’ов)
    if cdn_chained_tags and bool(z.get("cdn_profile_use_chain", True)):
        bal = "BAL-CDN-EXIT"
        cdn_chained: dict[str, Any] = {
            "remarks": _profile_remark(store, client, suffix=" · CDN (зарубежный IP)"),
            "log": {"loglevel": "warning"},
            "dns": {
                "queryStrategy": "UseIPv4",
                "servers": P._client_dns_servers(doh_url=doh_url, doh_in_tunnel=doh_tunnel),
            },
            "inbounds": _inbounds_tpl(),
            "outbounds": [cdn_ob] + list(cdn_chained_outs) + _system_outbounds(),
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "balancers": [{
                    "tag": bal,
                    "selector": list(cdn_chained_tags),
                    "fallbackTag": cdn_tag,
                    "strategy": {"type": "leastPing"},
                }],
                "rules": _routing_rules(bal)["rules"],
            },
            "burstObservatory": {
                "subjectSelector": list(cdn_chained_tags),
                "pingConfig": {
                    "destination": "https://www.gstatic.com/generate_204",
                    "httpMethod": "GET",
                    "interval": "1m",
                    "sampling": 1,
                    "timeout": "8s",
                },
            },
        }
        cdn_chained = P.apply_sub_json_extras(
            cdn_chained, extras, ep=chain_eps[0] if chain_eps else cdn_ep,
        )
        cdn_chained["_zvire_profile"] = PROFILE_CDN
        profiles[-1] = cdn_chained

    profiles.insert(0, main_cfg)
    return profiles


def merge_happ_profiles(
    store: dict,
    client: dict,
    profiles: list,
    eps: list[dict],
    extras: dict | None,
    *,
    doh_url: str = "",
    doh_tunnel: bool = False,
) -> list:
    z = _z(store)
    if not z.get("enabled", True) or not z.get("operators_enabled", True):
        return profiles
    if not isinstance(profiles, list):
        return profiles

    if bool(z.get("operators_require_bs_group", True)) and not _client_in_bs_group(store, client):
        return profiles

    edge_eps = _zvire_edge_endpoints(store, client)
    cdn_ep = _pick_cdn_ep(edge_eps) or _pick_cdn_ep(eps)
    if not cdn_ep:
        return profiles

    auto_eps = [e for e in eps if isinstance(e, dict) and not _is_zvire_edge_ep(e, z)]
    auto_eps = [e for e in auto_eps if e.get("protocol") != "wireguard"]

    op_profiles = build_operators_profiles(
        store, client, auto_eps, cdn_ep,
        extras=extras, doh_url=doh_url, doh_tunnel=doh_tunnel,
    )
    keys = _enabled_profile_keys(store, client)
    op_profiles = _filter_profiles(op_profiles, keys)
    for p in op_profiles:
        p.pop("_zvire_profile", None)

    # Только БС без других групп — в подписке только Zvire-профили (3 галочки).
    try:
        import xray_runtime as xray

        gids = xray.client_group_ids(client)
    except Exception:
        gids = []
    bs_only = bool(gids) and len(gids) == 1 and _client_has_bs_group(store, client)
    if bs_only and z.get("bs_exclusive_sub", True) is not False:
        return op_profiles

    hide = bool(z.get("operators_hide_standalone_cdn", True))
    keep: list[dict] = []
    drop_remarks = {"CDN", "ORIGIN"}
    for p in profiles:
        if not isinstance(p, dict):
            continue
        rm = str(p.get("remarks") or "")
        if hide and rm in drop_remarks:
            continue
        if hide and rm == "AUTO" and z.get("operators_hide_global_auto", False):
            continue
        keep.append(p)

    return op_profiles + keep
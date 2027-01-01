"""parser.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.links.parser. Kept so every existing `from .parser import ...` / `gozar.parser` path keeps working during the transition.
"""

from .links.parser import (
    VALID_UTLS_FP,
    VALID_SS_METHODS,
    SS_METHOD_ALIASES,
    _b64d,
    _q,
    _clean_ws_path,
    _transport,
    _normalize_fp,
    _tls,
    _tag,
    _extract_port_and_clean_url,
    parse_vless,
    parse_trojan,
    parse_hysteria2,
    parse_tuic,
    parse_anytls,
    parse_wireguard,
    parse_shadowsocks,
    parse_vmess,
    _vmess_from_json,
    parse,
)

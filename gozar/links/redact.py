"""Mask credentials in share links (2.9.0).

`gozar export --redact` output is meant to be pasted into bug reports and
screenshots. The pool files themselves stay real (clients need the actual
credentials); this module only scrubs what gets PRINTED: the userinfo of
scheme:// links (UUID / password / key) and the `id` inside a vmess://
base64 body. Host, port, path, query and fragment survive, so a redacted
link still shows WHERE a node lives, just not its secret.
"""
from __future__ import annotations

import base64
import json

MASK = "REDACTED"


def _redact_vmess(s: str) -> str:
    try:
        obj = json.loads(base64.b64decode(s[len("vmess://"):]).decode("utf-8", "ignore"))
        if isinstance(obj, dict):
            for k in ("id", "uuid", "password", "pass"):
                if k in obj:
                    obj[k] = MASK
            body = base64.b64encode(
                json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode()
            return "vmess://" + body
    except Exception:                                    # noqa: BLE001
        pass
    return "vmess://" + MASK


def redact_line(line: str) -> str:
    """One share link with its credential masked; comments/blanks pass."""
    s = line.strip()
    if not s or s.startswith("#"):
        return line
    main, sep, frag = s.partition("#")
    if main.startswith("vmess://") and "@" not in main:
        out = _redact_vmess(main)
        return out + (sep + frag if sep else "")
    if "://" in main:
        head, at, tail = main.rpartition("@")
        if at and "://" in head:
            main = head.split("://", 1)[0] + f"://{MASK}@{tail}"
        else:
            main = main.split("://", 1)[0] + f"://{MASK}"
        # 2.9.6 (debug F8): a redacted link must be share-safe — for
        # wireguard the publickey/reserved query params are connection
        # material too (the private key sits in userinfo, masked above).
        if main.split("://", 1)[0] == "wireguard" and "?" in main:
            _h, _q = main.split("?", 1)
            _keep = [p for p in _q.split("&")
                     if p.split("=", 1)[0].lower()
                     not in ("publickey", "reserved", "privatekey")]
            main = _h + ("?" + "&".join(_keep) if _keep else "")
    return main + (sep + frag if sep else "")


def redact_lines(lines) -> list[str]:
    return [redact_line(l) for l in lines]

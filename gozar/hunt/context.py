"""hunt.context \u2014 the run-shared mutable state (2.9.4).

Lists/dict on purpose: cli and carrier set data_dir_hint[0] / _fetch_proxy[0] through the gozar.discover shim, and those mutations must land on the SAME objects the hunt reads. Never rebind these names, only mutate in place.
"""
from __future__ import annotations

data_dir_hint = [None]
_fetch_proxy = [None]  # carrier-mode: sources are fetched through the carrier
POOLS: dict[str, dict] = {}
def _pool(name: str, **adds) -> None:
    d = POOLS.setdefault(name, {"links": 0, "parsed": 0, "tested": 0})
    for k, v in adds.items():
        d[k] = d.get(k, 0) + v
PROBE_MODE = ["auto"]
RUN_TASK: list = [None]

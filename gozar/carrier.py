"""carrier.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.connect.carrier. Kept so every existing `from .carrier import ...` / `gozar.carrier` path keeps working during the transition.
"""

from .connect.carrier import (
    log,
    SAFE_CARRIER_TYPES,
    _TYPE_PRIORITY,
    CARRIER_MIN_KBPS,
    CANARY_URLS,
    UA,
    CarrierError,
    _lat_of,
    _proved,
    validate_candidate,
    pool_candidates,
    file_candidates,
    _tls_canary,
    deadline_bump_sec,
    _try,
    _choose,
    find_carrier,
    _finish,
    _hunt,
    CarrierServer,
    tun2_lists,
    write_tun2_outputs,
)

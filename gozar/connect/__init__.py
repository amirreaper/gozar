"""connect \u2014 compatibility shim (2.9.5).

The connect implementation lives in gozar.connect.connect; this package re-exports its names so `gozar.connect` keeps working as before. swap/carrier live beside it as gozar.connect.swap / gozar.connect.carrier.
"""

from .connect import (
    log,
    _prepare_nodes,
    _free_port,
    run_connect,
    _inbounds,
)

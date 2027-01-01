"""engines.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.probe.engines. Kept so every existing `from .engines import ...` / `gozar.engines` path keeps working during the transition.
"""

from .probe.engines import (
    _HERE,
    ENGINE_DIR,
    _INSTALLED,
    _SEARCH_PATHS,
    INSTALL_HINTS,
    _ensure_executable,
    _from_pip_package,
    find_binary,
    SINGBOX,
    first_version_line,
    source_of,
    require_singbox,
    _API,
    _arch_tag,
    confirm_install,
    _LATEST_PAGE,
    _asset_url,
    _tag_from_url,
    _latest_tag_via_redirect,
    install_official,
)

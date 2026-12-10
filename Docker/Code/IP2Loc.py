import os
from typing import Annotated

# Database path: env-overridable, defaults to the Docker/working-dir copy.
DB_PATH = os.getenv("IP2LOC_DB", "IP2LOCATION-LITE-DB11.BIN")

_db = None
_db_failed = False


def _get_db():
    """Lazily open the IP2Location DB. Returns None (once) if the package
    or the .BIN file is unavailable — the collector then runs country-free
    instead of dying at import time."""
    global _db, _db_failed
    if _db is not None or _db_failed:
        return _db
    try:
        import IP2Location
        if not os.path.isfile(DB_PATH):
            print(f"[ip2loc] database not found at {DB_PATH}; "
                  f"country fields disabled "
                  f"(set IP2LOC_TOKEN on the container to download it)")
            _db_failed = True
            return None
        _db = IP2Location.IP2Location(DB_PATH, "SHARED_MEMORY")
    except Exception as e:
        print(f"[ip2loc] disabled: {e}")
        _db_failed = True
    return _db


def ermWhatTheCountry(inpIpAddress: Annotated[str, "IP to geolocate"]) -> str:
    db = _get_db()
    if db is None:
        return ""
    try:
        return db.get_all(inpIpAddress).country_short or ""
    except Exception:
        return ""


def ermWhatTheISP(inpIpAddress: Annotated[str, "IP to geolocate"]) -> str:
    db = _get_db()
    if db is None:
        return ""
    try:
        return db.get_all(inpIpAddress).isp or ""
    except Exception:
        return ""

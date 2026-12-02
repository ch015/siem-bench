"""Value transforms used by mapping specs.

Every transform takes the raw source value and returns the converted value,
or ``None`` when the value cannot be converted (the target is then left
unset). Transforms are pure and deterministic.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

EMPTY_VALUES = {"", "-"}


def is_empty(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() in EMPTY_VALUES)


def t_str(v: Any) -> Any:
    return None if is_empty(v) else str(v).strip()


def t_int(v: Any) -> Any:
    if is_empty(v):
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def t_bool(v: Any) -> Any:
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    return {"true": True, "false": False}.get(s)


def t_lower(v: Any) -> Any:
    s = t_str(v)
    return None if s is None else s.lower()


def _win_split(v: Any) -> list[str] | None:
    s = t_str(v)
    if s is None:
        return None
    return re.split(r"[\\/]", s.rstrip("\\/"))


def t_win_basename(v: Any) -> Any:
    parts = _win_split(v)
    return parts[-1] if parts else None


def t_win_dirname(v: Any) -> Any:
    s = t_str(v)
    if s is None:
        return None
    idx = max(s.rstrip("\\/").rfind("\\"), s.rstrip("\\/").rfind("/"))
    return s[:idx] if idx > 0 else None


def t_file_ext(v: Any) -> Any:
    name = t_win_basename(v)
    if not name or "." not in name.strip("."):
        return None
    return name.rsplit(".", 1)[1]


_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f%z",  # e.g. "2020-11-02 04:12:58.165Z" (review m11)
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
)


def t_epoch_ms(v: Any) -> Any:
    """UTC timestamp string -> epoch milliseconds (sub-ms precision is truncated)."""
    s = t_str(v)
    if s is None:
        return None
    s = s.replace("Z", "+0000")
    if s.upper().endswith(" UTC"):  # "2022-12-06 18:44:28.652617 UTC" (SnapAttack exports in Splunk attack_data)
        s = s[:-4] + "+0000"
    # %f accepts at most 6 digits; EVTX SystemTime can carry 7 (100 ns).
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(s, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return int(dt.timestamp() * 1000)
    return None


def t_user_name(v: Any) -> Any:
    """``DOMAIN\\user`` -> ``user``."""
    s = t_str(v)
    if s is None:
        return None
    return s.split("\\", 1)[1] if "\\" in s else s


def t_user_domain(v: Any) -> Any:
    s = t_str(v)
    if s is None or "\\" not in s:
        return None
    return s.split("\\", 1)[0]


_HASH_ALGOS = {"MD5": 1, "SHA1": 2, "SHA256": 3, "SHA512": 4, "IMPHASH": 99}


def t_sysmon_hashes(v: Any) -> Any:
    """``SHA1=..,MD5=..`` -> list of OCSF fingerprint objects."""
    s = t_str(v)
    if s is None:
        return None
    out = []
    for part in s.split(","):
        if "=" not in part:
            continue
        algo, value = part.split("=", 1)
        algo = algo.strip().upper()
        if algo not in _HASH_ALGOS or not value.strip():
            continue
        fp: dict[str, Any] = {"algorithm_id": _HASH_ALGOS[algo], "value": value.strip()}
        if fp["algorithm_id"] == 99:
            fp["algorithm"] = algo
        out.append(fp)
    return out or None


_INTEGRITY = {"untrusted": 1, "low": 2, "medium": 3, "high": 4, "system": 5, "protected": 6}


def t_integrity_id(v: Any) -> Any:
    s = t_lower(v)
    if s is None:
        return None
    return _INTEGRITY.get(s, 99)


_MANDATORY_LABEL = {"S-1-16-0": 1, "S-1-16-4096": 2, "S-1-16-8192": 3, "S-1-16-12288": 4, "S-1-16-16384": 5, "S-1-16-20480": 6}


def t_mandatory_label_integrity_id(v: Any) -> Any:
    s = t_str(v)
    if s is None:
        return None
    return _MANDATORY_LABEL.get(s.upper(), 99)


_TOKEN_ELEVATION = {"%%1936": 1, "%%1937": 2, "%%1938": 3}


def t_token_elevation_type_id(v: Any) -> Any:
    s = t_str(v)
    if s is None:
        return None
    if s in _TOKEN_ELEVATION:
        return _TOKEN_ELEVATION[s]
    # Winlogbeat renders the message id: "TokenElevationTypeFull (2)" (review m8)
    m = re.fullmatch(r"TokenElevationType\w*\s*\(([123])\)", s)
    return int(m.group(1)) if m else 99


def t_win_level_severity_id(v: Any) -> Any:
    """Windows Level -> OCSF severity_id (Critical 5, Error 4, Warning 3, else Informational 1).

    A missing level yields None; specs set ``default: 1`` on the rule instead.
    """
    level = t_int(v)
    if level is None:
        return None
    return {1: 5, 2: 4, 3: 3}.get(level, 1)


def t_logon_type_id(v: Any) -> Any:
    """Windows LogonType -> OCSF logon_type_id (OCSF reuses Windows numbering; 0 -> System)."""
    n = t_int(v)
    if n is None:
        return None
    if n == 0:
        return 1
    return n if n in {2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13} else 99


_AUTH_PROTOCOL = {"ntlm": 1, "kerberos": 2}


def t_auth_protocol_id(v: Any) -> Any:
    s = t_lower(v)
    if s is None:
        return None
    return _AUTH_PROTOCOL.get(s, 99)


def t_elevated_token(v: Any) -> Any:
    s = t_str(v)
    return {"%%1842": True, "%%1843": False}.get(s or "")


_PROTOCOL_NUM = {"tcp": 6, "udp": 17, "icmp": 1}


def t_protocol_num(v: Any) -> Any:
    s = t_lower(v)
    return None if s is None else _PROTOCOL_NUM.get(s)


def t_direction_from_initiated(v: Any) -> Any:
    b = t_bool(v)
    return None if b is None else (2 if b else 1)


def t_ip_version_id(v: Any) -> Any:
    b = t_bool(v)
    return None if b is None else (6 if b else 4)


def t_reg_key_path(v: Any) -> Any:
    """Registry ``TargetObject`` -> key part (everything before the last ``\\``)."""
    return t_win_dirname(v)


def t_split_ws(v: Any) -> Any:
    """Whitespace-separated list (e.g. 4672 ``PrivilegeList``) -> list of strings."""
    s = t_str(v)
    if s is None:
        return None
    parts = s.split()
    return parts or None


def t_ip_unmap_v4(v: Any) -> Any:
    """IPv4-mapped IPv6 text (``::ffff:10.0.0.5``, as Kerberos events write it) -> ``10.0.0.5``."""
    s = t_str(v)
    if s is None:
        return None
    m = re.fullmatch(r"(?i)::ffff:(\d{1,3}(?:\.\d{1,3}){3})", s)
    return m.group(1) if m else s


TRANSFORMS: dict[str, Callable[[Any], Any]] = {
    "str": t_str,
    "int": t_int,
    "bool": t_bool,
    "lower": t_lower,
    "win_basename": t_win_basename,
    "win_dirname": t_win_dirname,
    "file_ext": t_file_ext,
    "epoch_ms": t_epoch_ms,
    "user_name": t_user_name,
    "user_domain": t_user_domain,
    "sysmon_hashes": t_sysmon_hashes,
    "integrity_id": t_integrity_id,
    "mandatory_label_integrity_id": t_mandatory_label_integrity_id,
    "token_elevation_type_id": t_token_elevation_type_id,
    "win_level_severity_id": t_win_level_severity_id,
    "logon_type_id": t_logon_type_id,
    "auth_protocol_id": t_auth_protocol_id,
    "elevated_token": t_elevated_token,
    "protocol_num": t_protocol_num,
    "direction_from_initiated": t_direction_from_initiated,
    "ip_version_id": t_ip_version_id,
    "reg_key_path": t_reg_key_path,
    "split_ws": t_split_ws,
    "ip_unmap_v4": t_ip_unmap_v4,
}


def apply(name: str | None, value: Any) -> Any:
    if name is None:
        return t_str(value)
    try:
        fn = TRANSFORMS[name]
    except KeyError as exc:  # pragma: no cover - guarded by spec lint
        raise ValueError(f"unknown transform {name!r}") from exc
    return fn(value)

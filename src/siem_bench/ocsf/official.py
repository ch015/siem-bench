"""Validation with the official OCSF JSON Schemas (v0.3 cross-check).

The schemas were downloaded from the OCSF schema server for OCSF 1.10.0
with the host profile and the windows extension
(``scripts/vendor_ocsf_jsonschema.py``; URLs and SHA-256 in
``siem_bench/data/ocsf-jsonschema-1.10.0/manifest.json``). They are
independent of this project's own validator (``ocsf.validate``), which
reads the vendored schema export instead: the two can be compared on the
same records.

Validation uses ``jsonschema`` (Draft 7). Each error is reported as
``<JSON path>: <keyword>`` (for example ``actor: required``), so the same
problem on many records counts as one kind.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from siem_bench.ocsf.schema import OCSF_VERSION

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / f"ocsf-jsonschema-{OCSF_VERSION}"


def manifest() -> dict[str, Any]:
    return json.loads((DATA_DIR / "manifest.json").read_text(encoding="utf-8"))


def verify_files() -> list[str]:
    """Files whose SHA-256 differs from the manifest (empty when all match)."""
    m = manifest()
    return [f for f, e in m["files"].items() if hashlib.sha256((DATA_DIR / f).read_bytes()).hexdigest() != e["sha256"]]


@lru_cache(maxsize=1)
def _by_class() -> dict[int, str]:
    return {int(e["class_uid"]): f for f, e in manifest()["files"].items()}


@lru_cache(maxsize=64)
def _validator(class_uid: int) -> Any:
    from jsonschema import Draft7Validator

    fname = _by_class().get(class_uid)
    if fname is None:
        return None
    schema = json.loads((DATA_DIR / fname).read_text(encoding="utf-8"))
    return Draft7Validator(schema)


def classes() -> list[int]:
    return sorted(_by_class())


def validate(record: Any) -> list[str]:
    """Error kinds for one record ([] when valid)."""
    if not isinstance(record, dict):
        return ["$: type"]
    uid = record.get("class_uid")
    if not isinstance(uid, int) or isinstance(uid, bool):
        return ["class_uid: missing"]
    v = _validator(uid)
    if v is None:
        return [f"class_uid: no vendored JSON Schema for class {uid}"]
    out = set()
    for err in v.iter_errors(record):
        path = ".".join(str(p) for p in err.absolute_path if not isinstance(p, int)) or "$"
        if err.validator == "required":
            # name the missing attribute, not only the parent object
            missing = err.message.split("'")[1] if "'" in err.message else "?"
            path = f"{path}.{missing}" if path != "$" else missing
        elif err.validator == "additionalProperties":
            extra = err.message.split("'")[1] if "'" in err.message else "?"
            path = f"{path}.{extra}" if path != "$" else extra
        out.add(f"{path}: {err.validator}")
    return sorted(out)

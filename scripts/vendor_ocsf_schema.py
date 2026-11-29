"""Download the compiled OCSF schema and write the subset siem-bench vendors.

Network step, not run by the tests. Usage:

    uv run python scripts/vendor_ocsf_schema.py

The output file is committed; its SHA-256 and the SHA-256 of the raw export
are recorded in specs/ocsf/CONFIG so a later run can be compared.
"""

from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

OCSF_VERSION = "1.10.0"
EXPORT_URL = (
    f"https://schema.ocsf.io/{OCSF_VERSION}/export/schema?extensions=win&profiles=host"
)
# All classes of the configuration are vendored (IMPL-REVIEW m4): a mapper that
# picks a legitimate class outside the scored types must not be reported as
# "class_unknown" or as hallucinating every attribute.
CLASSES = None  # None = every class in the export
KEEP_ATTR_KEYS = ("type", "object_type", "is_array", "requirement", "profile", "caption")
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "src/siem_bench/ocsf/data" / f"ocsf-{OCSF_VERSION}-win-host.json"


def slim_attrs(attrs: dict) -> dict:
    out = {}
    for name, a in sorted(attrs.items()):
        if name.startswith("$"):
            continue
        s = {k: a[k] for k in KEEP_ATTR_KEYS if k in a}
        if "enum" in a:
            keys = list(a["enum"])
            if all(k.lstrip("-").isdigit() for k in keys):
                s["enum"] = sorted(int(k) for k in keys)
            else:
                s["enum"] = sorted(keys)
        out[name] = s
    return out


def main() -> int:
    with urllib.request.urlopen(EXPORT_URL, timeout=120) as resp:  # noqa: S310
        raw = resp.read()
    export = json.loads(raw)
    if export.get("version") != OCSF_VERSION:
        print(f"unexpected version {export.get('version')}", file=sys.stderr)
        return 1
    classes = {"base_event": export["base_event"]}
    for name in CLASSES or sorted(export["classes"]):
        classes[name] = export["classes"][name]
    objects_all = export["objects"]
    needed: set[str] = set()
    stack = [c["attributes"] for c in classes.values()]
    while stack:
        for a in stack.pop().values():
            ot = a.get("object_type") if isinstance(a, dict) else None
            if ot and ot in objects_all and ot not in needed:
                needed.add(ot)
                stack.append(objects_all[ot]["attributes"])
    subset = {
        "version": OCSF_VERSION,
        "source": EXPORT_URL,
        "note": "Compiled OCSF schema (Apache-2.0), all classes and the objects they use. "
        "Descriptions removed; enum values reduced to their keys. See NOTICE.",
        "classes": {
            name: {
                "uid": c.get("uid", 0),
                "name": c.get("name", name),
                "caption": c.get("caption"),
                "attributes": slim_attrs(c["attributes"]),
            }
            for name, c in sorted(classes.items())
        },
        "objects": {
            name: {"caption": objects_all[name].get("caption"), "attributes": slim_attrs(objects_all[name]["attributes"])}
            for name in sorted(needed)
        },
        "types": {k: {"type": v.get("type", k)} for k, v in sorted(export["types"].items())},
    }
    data = (json.dumps(subset, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()
    OUT.write_bytes(data)
    print("export_sha256", hashlib.sha256(raw).hexdigest())
    print("subset_sha256", hashlib.sha256(data).hexdigest())
    print("classes", len(subset["classes"]), "objects", len(subset["objects"]), "bytes", len(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

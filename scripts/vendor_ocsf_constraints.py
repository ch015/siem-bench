"""Extract OCSF ``constraints`` and enum captions from the pinned schema export (v0.3).

The reduced schema (scripts/vendor_ocsf_schema.py) drops class and object
constraints. The v0.3 cross-check against the official JSON Schemas showed
they matter (e.g. Authentication needs ``service`` or ``dst_endpoint``), so
they are vendored separately:

    uv run python scripts/vendor_ocsf_constraints.py [--export FILE]

The converter also writes the caption siblings OCSF defines next to each
id (``class_name``, ``category_name``, ``activity_name``, ``type_name``,
``severity``, ``status``); pySigma-pipeline-ocsf matches some log sources
by ``class_name``. The reduced schema dropped enum captions, so they are
vendored here as well.

Without ``--export`` the export is downloaded from ``export_url`` in
specs/ocsf/CONFIG. Either way its SHA-256 must equal ``export_sha256``.
Output: src/siem_bench/ocsf/data/ocsf-1.10.0-constraints.json and
ocsf-1.10.0-captions.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src" / "siem_bench" / "ocsf" / "data" / "ocsf-1.10.0-constraints.json"
CAPTIONS = ROOT / "src" / "siem_bench" / "ocsf" / "data" / "ocsf-1.10.0-captions.json"


def _enum(attr: dict) -> dict[str, str]:
    return {k: v["caption"] for k, v in sorted((attr or {}).get("enum", {}).items(), key=lambda kv: int(kv[0])) if v.get("caption")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", help="local copy of the pinned export (checked against export_sha256)")
    args = ap.parse_args()
    pin = yaml.safe_load((ROOT / "specs" / "ocsf" / "CONFIG").read_text())
    if args.export:
        raw = Path(args.export).read_bytes()
    else:
        req = urllib.request.Request(pin["export_url"], headers={"User-Agent": "siem-bench-vendor"})
        with urllib.request.urlopen(req, timeout=600) as r:  # noqa: S310 - fixed https URL from the pin file
            raw = r.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != pin["export_sha256"]:
        raise SystemExit(f"export sha256 {digest} != pinned {pin['export_sha256']}")
    doc = json.loads(raw)
    out = {
        "ocsf_version": doc["version"],
        "source": pin["export_url"],
        "export_sha256": digest,
        "classes": {name: c["constraints"] for name, c in sorted(doc["classes"].items()) if c.get("constraints")},
        "objects": {name: o["constraints"] for name, o in sorted(doc["objects"].items()) if o.get("constraints")},
    }
    OUT.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(out['classes'])} classes, {len(out['objects'])} objects -> {OUT}")
    classes = {}
    for c in [*doc["classes"].values()]:
        a = c["attributes"]
        cat = _enum(a.get("category_uid"))
        classes[str(c["uid"])] = {
            "class_name": c["caption"],
            "category_name": next(iter(cat.values()), None),
            "activity_name": _enum(a.get("activity_id")),
            "type_name": _enum(a.get("type_uid")),
            "severity": _enum(a.get("severity_id")),
            "status": _enum(a.get("status_id")),
        }
    cap = {"ocsf_version": doc["version"], "source": pin["export_url"], "export_sha256": digest, "classes": dict(sorted(classes.items(), key=lambda kv: int(kv[0])))}
    CAPTIONS.write_text(json.dumps(cap, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(classes)} classes -> {CAPTIONS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

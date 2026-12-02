"""Vendor the official OCSF JSON Schemas for the classes the converter emits (v0.3).

Source: the OCSF schema server (https://schema.ocsf.io), endpoint
``/schema/<version>/classes/<class>?profiles=host&extensions=win``, which
serves a draft-07 JSON Schema per event class. Each response is checked
(JSON, draft-07, title = the class caption from the vendored OCSF schema),
written minified with sorted keys, and recorded in a manifest with the
SHA-256 of the response bytes and of the written file.

    uv run python scripts/vendor_ocsf_jsonschema.py            # fetch and write
    uv run python scripts/vendor_ocsf_jsonschema.py --check    # verify files against the manifest

Network use: only schema.ocsf.io. The files are generated data (Apache-2.0,
see NOTICE).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from siem_bench.convert.converter import load_mapping_set  # noqa: E402
from siem_bench.ocsf.schema import OCSF_VERSION, load_schema  # noqa: E402

OUT = ROOT / "src" / "siem_bench" / "data" / f"ocsf-jsonschema-{OCSF_VERSION}"
QUERY = "profiles=host&extensions=win"
URL = "https://schema.ocsf.io/schema/{version}/classes/{name}?" + QUERY


def classes() -> list[tuple[int, str, str]]:
    schema = load_schema("C1")
    uids = sorted({s.doc.class_uid for s in load_mapping_set().values()} | {0})
    out = []
    for uid in uids:
        c = schema.class_by_uid(uid)
        out.append((uid, c.name, c.caption or c.name))
    return out


def fetch(name: str) -> bytes:
    req = urllib.request.Request(URL.format(version=OCSF_VERSION, name=name), headers={"User-Agent": "siem-bench-vendor"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:  # noqa: S310 - fixed https host
                return resp.read()
        except OSError:
            if attempt == 2:
                raise
            time.sleep(10)
    raise RuntimeError("unreachable")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    manifest_path = OUT / "manifest.json"
    if args.check:
        m = json.loads(manifest_path.read_text())
        bad = [f for f, e in m["files"].items() if hashlib.sha256((OUT / f).read_bytes()).hexdigest() != e["sha256"]]
        print("ok" if not bad else f"mismatch: {bad}")
        return 1 if bad else 0
    OUT.mkdir(parents=True, exist_ok=True)
    files = {}
    for uid, name, caption in classes():
        raw = fetch(name)
        doc = json.loads(raw)
        if doc.get("$schema") != "http://json-schema.org/draft-07/schema#" or doc.get("title") != caption:
            raise SystemExit(f"{name}: unexpected response (schema {doc.get('$schema')!r}, title {doc.get('title')!r})")
        fname = name.replace("/", "__") + ".json"
        data = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        (OUT / fname).write_bytes(data)
        files[fname] = {
            "class_uid": uid,
            "class": name,
            "url": URL.format(version=OCSF_VERSION, name=name),
            "response_sha256": hashlib.sha256(raw).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        print(f"{uid}\t{name}\t{len(raw)} bytes", flush=True)
    manifest = {
        "ocsf_version": OCSF_VERSION,
        "query": QUERY,
        "source": "https://schema.ocsf.io (OCSF schema server), JSON Schema draft-07 per class",
        "retrieved": dt.date.today().isoformat(),
        "license": "Apache-2.0 (OCSF schema)",
        "files": dict(sorted(files.items())),
    }
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

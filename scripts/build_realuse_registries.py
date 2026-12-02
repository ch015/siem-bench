"""Build the dataset registries for the v0.3 real-use runs (developer tool; uses the `gh` CLI).

* specs/datasets/evtx-attack-samples.yaml: every .evtx file of
  sbousseaden/EVTX-ATTACK-SAMPLES at a pinned commit. Each file is
  downloaded once; its git blob SHA-1 must equal the tree entry of the
  pinned commit, and its SHA-256 and size are recorded.
* specs/datasets/splunk-attack-data.yaml: Windows event datasets of
  splunk/attack_data (Git LFS) at a pinned commit, from the technique
  folders below, where the dataset YAML says ``sourcetype: XmlWinEventLog``
  and the source is Sysmon, Security, System or PowerShell. SHA-256 and size
  come from the LFS pointer at the pinned commit (``oid sha256:``); the
  download is checked against them by ``siem-bench fetch``.

    uv run python scripts/build_realuse_registries.py [evtx|attack-data]

Neither dataset is redistributed (see NOTICE).
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
EAS_REPO, EAS_COMMIT = "sbousseaden/EVTX-ATTACK-SAMPLES", "4ceed2f4706daf601c212a8f91c113dd85349a2c"
AD_REPO, AD_COMMIT = "splunk/attack_data", "282ddc739c551822584515f10fc7849d1f736bba"
AD_TECHNIQUES = [
    "T1003.001", "T1003.002", "T1003.003", "T1021.002", "T1053.005", "T1055", "T1059.001", "T1070.001", "T1098",
    "T1110.001", "T1110.003", "T1136.001", "T1218.011", "T1543.003", "T1547.001", "T1558.003", "T1562.001", "T1569.002",
]
AD_SOURCES = ("Sysmon", "Security", "System", "PowerShell")
AD_MAX_FILE = 60 * 1024 * 1024
AD_MAX_TOTAL = 600 * 1024 * 1024


def gh(path: str) -> object:
    out = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def raw(repo: str, commit: str, path: str) -> bytes:
    url = f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(path)}"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "siem-bench-registry"}), timeout=300) as r:  # noqa: S310
        return r.read()


def build_evtx() -> None:
    tree = gh(f"repos/{EAS_REPO}/git/trees/{EAS_COMMIT}?recursive=1")
    assert not tree.get("truncated")
    files = []
    for e in tree["tree"]:
        if e["type"] != "blob" or not e["path"].lower().endswith(".evtx"):
            continue
        data = raw(EAS_REPO, EAS_COMMIT, e["path"])
        blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # noqa: S324 - git object id, not security
        if blob != e["sha"] or len(data) != e["size"]:
            raise SystemExit(f"{e['path']}: download does not match the pinned tree")
        files.append({"id": e["path"].rsplit(".", 1)[0], "path": e["path"], "sha256": hashlib.sha256(data).hexdigest(),
                      "size": len(data), "metadata": e["path"].split("/", 1)[0] if "/" in e["path"] else None})
        print(f"{len(files)}\t{e['path']}", flush=True)
    doc = {
        "id": "evtx-attack-samples",
        "repo": EAS_REPO,
        "commit": EAS_COMMIT,
        "base_url": f"https://raw.githubusercontent.com/{EAS_REPO}/{EAS_COMMIT}/",
        "format": "evtx",
        "license_note": "GPL-3.0 (LICENSE.GPL in the repository). Not redistributed: `siem-bench fetch` downloads the files and checks SHA-256; "
                        "converted records are not committed.",
        "files": files,
    }
    _write(ROOT / "specs" / "datasets" / "evtx-attack-samples.yaml", doc,
           "# EVTX-ATTACK-SAMPLES: every .evtx at the pinned commit (scripts/build_realuse_registries.py evtx).\n"
           "# Each file's git blob id was checked against the pinned tree when the registry was built.\n")


def _walk(path: str) -> list[dict]:
    out = []
    for e in gh(f"repos/{AD_REPO}/contents/{urllib.parse.quote(path)}?ref={AD_COMMIT}"):
        if e["type"] == "dir":
            out += _walk(e["path"])
        else:
            out.append(e)
    return out


def build_attack_data() -> None:
    files = []
    total = 0
    for t in AD_TECHNIQUES:
        entries = _walk(f"datasets/attack_techniques/{t}")
        for y in [e for e in entries if e["name"].endswith(".yml")]:
            meta = yaml.safe_load(raw(AD_REPO, AD_COMMIT, y["path"]))
            for ds in meta.get("datasets") or []:
                if ds.get("sourcetype") != "XmlWinEventLog" or not any(s in str(ds.get("source")) for s in AD_SOURCES):
                    continue
                path = ds["path"].lstrip("/")
                pointer = raw(AD_REPO, AD_COMMIT, path).decode("utf-8", errors="replace")
                if not pointer.startswith("version https://git-lfs.github.com/spec/v1"):
                    continue
                fields = dict(line.split(" ", 1) for line in pointer.strip().splitlines())
                size = int(fields["size"])
                if size > AD_MAX_FILE or total + size > AD_MAX_TOTAL or any(f["path"] == path for f in files):
                    continue
                total += size
                files.append({"id": path.removeprefix("datasets/attack_techniques/").rsplit(".", 1)[0], "path": path,
                              "sha256": fields["oid"].removeprefix("sha256:"), "size": size, "metadata": f"{t} {ds.get('source')}"})
                print(f"{len(files)}\t{size}\t{path}", flush=True)
    doc = {
        "id": "splunk-attack-data",
        "repo": AD_REPO,
        "commit": AD_COMMIT,
        "base_url": f"https://media.githubusercontent.com/media/{AD_REPO}/{AD_COMMIT}/",
        "format": "xml",
        "license_note": "Apache-2.0. Not redistributed: `siem-bench fetch` downloads the Git LFS objects and checks SHA-256.",
        "files": files,
    }
    _write(ROOT / "specs" / "datasets" / "splunk-attack-data.yaml", doc,
           "# Splunk attack_data: XmlWinEventLog datasets (Sysmon/Security/System/PowerShell) of the technique folders listed in\n"
           "# scripts/build_realuse_registries.py, at the pinned commit. sha256/size are the Git LFS pointer's oid/size.\n")
    print(f"total {total} bytes")


def _write(path: Path, doc: dict, header: str) -> None:
    path.write_text(header + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=200), encoding="utf-8")
    print(f"-> {path} ({len(doc['files'])} files)")


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "both"
    if which in ("evtx", "both"):
        build_evtx()
    if which in ("attack-data", "both"):
        build_attack_data()

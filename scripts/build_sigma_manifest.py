"""Build specs/sigma/sigmahq-rules.json from an extracted SigmaHQ archive (maintainer step).

Usage:
    curl -L -o sigma.tar.gz https://codeload.github.com/SigmaHQ/sigma/tar.gz/<commit>
    mkdir x && tar -xzf sigma.tar.gz -C x
    uv run python scripts/build_sigma_manifest.py x/sigma-<commit> <commit> > specs/sigma/sigmahq-rules.json

Records the path and SHA-256 of every ``.yml`` file under the listed
subdirectories. Rule contents are not copied into this repository.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

SUBDIRS = ["rules/windows"]


def main(argv: list[str]) -> int:
    root, commit = Path(argv[1]), argv[2]
    files = {}
    for sub in SUBDIRS:
        for p in sorted((root / sub).rglob("*.yml")):
            files[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    doc = {"repo": "https://github.com/SigmaHQ/sigma", "commit": commit, "subdirs": SUBDIRS, "count": len(files), "files": files}
    json.dump(doc, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

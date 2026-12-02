"""Glue between the experiment runner and the detection-impact computation."""

from __future__ import annotations

import csv
import hashlib
import sys
import time
from importlib import metadata
from pathlib import Path
from typing import Any

from siem_bench import jsonutil
from siem_bench.detection import impact, rules as rules_mod
from siem_bench.gold.spec import GoldSpec
from siem_bench.ocsf.schema import OcsfSchema

PACKAGES = ("pysigma", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows", "pysigma-pipeline-ocsf")
DEFAULT_STATUS = ["stable", "test"]


def _versions() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for p in PACKAGES:
        try:
            out[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            out[p] = None
    return out


def _ocsf_pipeline_commit() -> str | None:
    """Commit of the git-installed pySigma-pipeline-ocsf, from PEP 610 direct_url.json."""
    try:
        dist = metadata.distribution("pysigma-pipeline-ocsf")
        text = dist.read_text("direct_url.json")
    except metadata.PackageNotFoundError:
        return None
    if not text:
        return None
    import json

    info = json.loads(text)
    return (info.get("vcs_info") or {}).get("commit_id")


def _code_fingerprint() -> str:
    base = Path(__file__).resolve().parent
    h = hashlib.sha256()
    for p in sorted(base.glob("*.py")):
        h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def load_rules(cfg: dict[str, Any], data_dir: Path) -> tuple[list[rules_mod.RuleFile], dict[str, Any]]:
    rc = cfg["rules"]
    if "dir" in rc:
        files = rules_mod.load_rule_dir(rc["dir"])
        info = {"kind": "dir", "dir": Path(rc["dir"]).name, "files": len(files)}
    elif "source" in rc:
        src = rules_mod.load_source(rc["source"])
        files = rules_mod.load_source_rules(src, data_dir)
        info = {
            "kind": "sigmahq",
            "repo": src.repo,
            "release": src.release,
            "commit": src.commit,
            "license": src.license,
            "subdirs": src.subdirs,
            "files": len(files),
        }
    else:
        raise ValueError("detection.rules needs `dir` or `source`")
    h = hashlib.sha256()
    for f in files:
        h.update(f.rel_path.encode() + b"\0" + f.sha256.encode() + b"\n")
    info["rules_sha256"] = h.hexdigest()
    return files, info


def run_detection(
    cfg: dict[str, Any],
    data_dir: Path,
    schema: OcsfSchema,
    specs: dict[str, GoldSpec],
    events: list[dict[str, Any]],
    gold: dict[str, dict[str, Any]],
    outputs: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.time()
    files, rule_info = load_rules(cfg, data_dir)
    scope = rules_mod.Scope.load(cfg["scope"])
    statuses = [s.lower() for s in cfg.get("status", DEFAULT_STATUS)]
    sel = rules_mod.select_rules(files, scope, statuses)
    classes = sorted({s.doc.class_uid for s in specs.values()})
    prep = impact.prepare(sel, schema, classes)
    t1 = time.time()
    rule_types = {r.rule_id: frozenset(scope.types_for(r.category, r.service)) for r in sel.rules}
    summary, detail = impact.compute(prep, impact.DetectionInput(events=events, gold=gold, outputs=outputs, specs=specs, rule_types=rule_types))
    t2 = time.time()
    print(
        f"detection: {len(sel.rules)} rules selected, {summary['rules_evaluated']} evaluated on {len(events)} records "
        f"(convert {t1 - t0:.1f}s, evaluate {t2 - t1:.1f}s)",
        file=sys.stderr,
    )
    report = {
        "rules": rule_info,
        "status_filter": statuses,
        "scope": jsonutil.sha256_file(cfg["scope"]),
        "selection": {
            "candidates": sel.candidates,
            "selected": len(sel.rules),
            "excluded": sel.excluded,
            "modifier_rule_counts_in_scope": sel.in_scope_modifier_rules,
        },
        "convertibility": prep.convertibility,
        "pipelines": {"packages": _versions(), "pysigma_pipeline_ocsf_commit": _ocsf_pipeline_commit()},
        "evaluator_fingerprint": _code_fingerprint(),
        **summary,
    }
    detail["selection_excluded_paths"] = sel.excluded_paths
    detail["conversion_excluded"] = {p.rule.rule_id: p.reason for p in prep.rules if not p.included}
    detail["ocsf_not_converted"] = {
        p.rule.rule_id: {"reason": p.ocsf.conv.reason, "detail": p.ocsf.conv.detail} for p in prep.rules if p.included and not p.ocsf.conv.ok
    }
    return report, detail


REVIEW_COLUMNS = ["delta", "rule_id", "rule_title", "record_uid", "event_type", "review_cause", "reviewer", "notes"]
REVIEW_CAUSES = "gold_error | mapper_matches_pipeline | chance | rule_or_pipeline_issue | other"


def write_review_form(path: Path, detail: dict[str, Any], events: list[dict[str, Any]]) -> int:
    """Gained alerts need a human decision (DESIGN.md §6.4). This writes the blank form; nothing is filled in."""
    types = {e["uid"]: e["type_key"] for e in events}
    titles = {r: v["title"] for r, v in detail.get("per_rule", {}).items()}
    rows = 0
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(f"# Review form (status: PENDING, not reviewed). review_cause: {REVIEW_CAUSES}\n")
        w = csv.writer(fh)
        w.writerow(REVIEW_COLUMNS)
        for delta, pairs in sorted(detail.get("gained", {}).items()):
            for rid, uid in pairs:
                w.writerow([delta, rid, titles.get(rid, ""), uid, types.get(uid, ""), "", "", ""])
                rows += 1
    return rows

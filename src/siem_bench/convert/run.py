"""``siem-bench convert``: read logs, write OCSF NDJSON, write the mapping report.

Outputs in ``--out-dir``:

* ``ocsf.ndjson`` (``.ndjson.gz`` with ``--gzip``): one OCSF record per line,
  or with ``--per-file`` one ``ocsf/<input>.ndjson`` per input file;
* ``convert-report.json`` (machine-readable), ``convert-report.md`` and
  ``convert-report.html`` (one self-contained page).

``--per-file --resume`` skips input files whose output and statistics were
already written by an earlier (interrupted) run and merges their
statistics into the report.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from siem_bench import __version__, jsonutil
from siem_bench.convert import converter as cv
from siem_bench.detection import tiers as tiers_mod
from siem_bench.inputs import windows as win
from siem_bench.ocsf import official
from siem_bench.ocsf.schema import OCSF_VERSION, load_schema
from siem_bench.userreport import pct, render_html, render_markdown

TIERS_FILE = Path(__file__).resolve().parent.parent / "data" / "tiers" / "sigmahq-r2026-07-01.json"
VALIDATE_CHOICES = ("own", "official", "both", "none")
FAIL_ON = ("invalid", "skipped", "unsupported")


@dataclass
class ConvertOptions:
    inputs: list[str]
    out_dir: Path
    fmt: str = "auto"
    unsupported: str = "base"
    validate: str = "own"
    tiers_file: Path | None = None
    per_file: bool = False
    resume: bool = False
    gzip_out: bool = False
    limit: int | None = None
    progress: bool = True
    fail_on: list[str] = field(default_factory=list)


@dataclass
class OfficialStats:
    valid: int = 0
    invalid: int = 0
    issues: Counter = field(default_factory=Counter)
    agreement: Counter = field(default_factory=Counter)  # (own_valid, official_valid) -> records

    def to_state(self) -> dict[str, Any]:
        return {"valid": self.valid, "invalid": self.invalid, "issues": dict(self.issues), "agreement": dict(self.agreement)}

    def merge(self, s: dict[str, Any]) -> None:
        self.valid += s["valid"]
        self.invalid += s["invalid"]
        self.issues.update(s["issues"])
        self.agreement.update(s["agreement"])


def load_tiers(path: Path | None) -> tuple[dict[str, set[str]], dict[str, Any] | None]:
    p = path or TIERS_FILE
    if not p.exists():
        return {}, None
    doc = jsonutil.load_json(p)
    return tiers_mod.tier1_sets(doc), {"file": p.name, "rules": doc.get("rules", {}), "source": doc.get("source")}


def _safe_name(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", label).strip("_") or "input"


def _open_out(path: Path, gz: bool) -> TextIO:
    path.parent.mkdir(parents=True, exist_ok=True)
    if gz:
        return gzip.open(path, "wt", encoding="utf-8")  # type: ignore[return-value]
    return open(path, "w", encoding="utf-8")


def run_convert(opts: ConvertOptions) -> dict[str, Any]:
    if opts.validate not in VALIDATE_CHOICES:
        raise ValueError(f"--validate must be one of {VALIDATE_CHOICES}")
    schema = load_schema("C1")
    conv = cv.Converter(schema, unsupported=opts.unsupported, validate=opts.validate in ("own", "both"))
    off = OfficialStats()
    do_official = opts.validate in ("official", "both")
    if do_official:
        bad = official.verify_files()
        if bad:
            raise win.InputError(f"vendored OCSF JSON Schema files do not match their manifest: {bad}")
    stats = win.ReadStats()
    roots = [Path(p) for p in opts.inputs]
    files = win.expand_paths(roots)
    labels: dict[Path, str] = {}
    seen: Counter = Counter()
    for f in files:
        lab = win._label(f, roots)
        seen[lab] += 1
        labels[f] = lab if seen[lab] == 1 else f"{lab}#{seen[lab]}"
    opts.out_dir.mkdir(parents=True, exist_ok=True)
    ext = ".ndjson.gz" if opts.gzip_out else ".ndjson"
    t0 = time.monotonic()
    written = 0
    base = 0
    skipped_unsupported = 0
    resumed = 0
    single: TextIO | None = None
    if not opts.per_file:
        single = _open_out(opts.out_dir / f"ocsf{ext}", opts.gzip_out)
    try:
        for f in files:
            lab = labels[f]
            part = opts.out_dir / "ocsf" / (_safe_name(lab) + ext)
            state_file = opts.out_dir / "ocsf" / (_safe_name(lab) + ".state.json")
            if opts.per_file and opts.resume and state_file.exists() and part.exists():
                st = jsonutil.load_json(state_file)
                cv.merge_state(conv, st["converter"])
                off.merge(st["official"])
                stats.files += 1
                stats.records += st["read"]["records"]
                stats.errors += st["read"]["errors"]
                stats.error_kinds.update(st["read"]["error_kinds"])
                written += st["written"]
                base += st["base"]
                skipped_unsupported += st["skipped_unsupported"]
                resumed += 1
                continue
            sub_conv = cv.Converter(schema, specs=conv.specs, unsupported=opts.unsupported, validate=conv.validate) if opts.per_file else conv
            sub_off = OfficialStats() if opts.per_file else off
            sub_stats = win.ReadStats() if opts.per_file else stats
            fw, fb, fs = 0, 0, 0
            out = _open_out(part.with_suffix(part.suffix + ".part"), opts.gzip_out) if opts.per_file else single
            try:
                for ev in win.iter_file(f, opts.fmt, sub_stats, lab):
                    if opts.limit is not None and written + fw >= opts.limit:
                        break
                    res = sub_conv.convert(ev)
                    if res.record is None:
                        fs += 1
                        continue
                    if not res.supported:
                        fb += 1
                    if do_official:
                        errs = official.validate(res.record)
                        if errs:
                            sub_off.invalid += 1
                            sub_off.issues.update(f"{res.type_key} {e}" for e in errs)
                        else:
                            sub_off.valid += 1
                        if conv.validate:
                            sub_off.agreement[f"own_{'valid' if not res.issues else 'invalid'}/official_{'valid' if not errs else 'invalid'}"] += 1
                    out.write(jsonutil.dumps(res.record) + "\n")
                    fw += 1
                    if opts.progress and (written + fw) % 100000 == 0:
                        el = time.monotonic() - t0
                        print(f"convert: {written + fw} records, {el:.0f}s, {(written + fw) / el:.0f} records/s", flush=True,
                              file=__import__("sys").stderr)
            finally:
                if opts.per_file:
                    out.close()
            written += fw
            base += fb
            skipped_unsupported += fs
            if opts.per_file:
                os.replace(part.with_suffix(part.suffix + ".part"), part)
                st = {"input": lab, "read": {"records": sub_stats.records, "errors": sub_stats.errors, "error_kinds": dict(sub_stats.error_kinds)},
                      "written": fw, "base": fb, "skipped_unsupported": fs, "converter": cv.state(sub_conv), "official": sub_off.to_state()}
                state_file.write_text(jsonutil.dumps(st) + "\n", encoding="utf-8")
                cv.merge_state(conv, st["converter"])
                off.merge(st["official"])
                stats.files += 1
                stats.records += sub_stats.records
                stats.errors += sub_stats.errors
                stats.error_kinds.update(sub_stats.error_kinds)
                stats.by_format.update(sub_stats.by_format)
                for ex in sub_stats.examples:
                    if len(stats.examples) < win.MAX_EXAMPLES:
                        stats.examples.append(ex)
            if opts.limit is not None and written >= opts.limit:
                break
    finally:
        if single is not None:
            single.close()
    elapsed = time.monotonic() - t0
    tiers, tiers_info = load_tiers(opts.tiers_file)
    report = build_report(opts, conv, stats, off if do_official else None, tiers, tiers_info, written=written, base=base,
                          skipped_unsupported=skipped_unsupported, elapsed=elapsed, resumed=resumed)
    exit_code(report, opts.fail_on)
    write_reports(opts.out_dir, report)
    return report


def build_report(opts: ConvertOptions, conv: cv.Converter, stats: win.ReadStats, off: OfficialStats | None, tiers: dict[str, set[str]],
                 tiers_info: dict[str, Any] | None, *, written: int, base: int, skipped_unsupported: int, elapsed: float, resumed: int) -> dict[str, Any]:
    rows = conv.type_rows(tiers)
    supported_records = sum(r["records"] for r in rows if r["supported"])
    unsupported_records = sum(r["records"] for r in rows if not r["supported"])
    t1_missing = []
    for r in rows:
        for fdict in r["fields"]:
            if fdict["tier1"] and fdict["status"] != "mapped":
                t1_missing.append({"type_key": r["type_key"], "field": fdict["field"], "occurrences": fdict["occurrences"], "status": fdict["status"]})
    t1_missing.sort(key=lambda x: (-x["occurrences"], x["type_key"], x["field"]))
    report: dict[str, Any] = {
        "tool": {"name": "siem-bench", "version": __version__, "command": "convert"},
        "ocsf": {"version": OCSF_VERSION, "profiles": ["host"], "extensions": ["win"]},
        "options": {"format": opts.fmt, "unsupported": opts.unsupported, "validate": opts.validate, "per_file": opts.per_file,
                    "gzip": opts.gzip_out, "limit": opts.limit},
        "input": stats.summary(),
        "output": {
            "path": f"ocsf/<input>.ndjson{'.gz' if opts.gzip_out else ''}" if opts.per_file else f"ocsf.ndjson{'.gz' if opts.gzip_out else ''}",
            "records_written": written,
            "records_with_mapping": supported_records,
            "records_base_event": base,
            "records_skipped_unsupported": skipped_unsupported,
            "resumed_files": resumed,
        },
        "throughput": {"seconds": round(elapsed, 3), "records_per_second": round(stats.records / elapsed, 1) if elapsed > 0 else None,
                       "note": "wall clock for read + convert + validate + write"},
        "tiers": tiers_info,
        "types": rows,
        "unsupported_types": [{"type_key": r["type_key"], "records": r["records"]} for r in rows if not r["supported"]],
        "fields_not_mapped": conv.not_mapped_fields(60),
        "tier1_fields_not_mapped": t1_missing[:60],
        "validation": conv.validation_summary() if conv.validate else None,
        "official_validation": None,
    }
    if off is not None:
        report["official_validation"] = {
            "validator": "official OCSF JSON Schema (schema.ocsf.io, OCSF 1.10.0, profiles=host, extensions=win) with jsonschema Draft 7",
            "valid_records": off.valid,
            "invalid_records": off.invalid,
            "issues": [{"key": k, "count": n} for k, n in off.issues.most_common(40)],
            "agreement_with_own_validator": dict(sorted(off.agreement.items())),
        }
    report["unsupported_records"] = unsupported_records
    return report


def exit_code(report: dict[str, Any], fail_on: list[str]) -> int:
    reasons = []
    if "invalid" in fail_on:
        if (report.get("validation") or {}).get("invalid_records") or (report.get("official_validation") or {}).get("invalid_records"):
            reasons.append("invalid")
    if "skipped" in fail_on and report["input"]["records_skipped"]:
        reasons.append("skipped")
    if "unsupported" in fail_on and report["unsupported_records"]:
        reasons.append("unsupported")
    report["exit"] = {"fail_on": fail_on, "failed": reasons, "code": 1 if reasons else 0}
    return 1 if reasons else 0


def _blocks(r: dict[str, Any]) -> list[tuple[Any, ...]]:
    inp, out = r["input"], r["output"]
    b: list[tuple[Any, ...]] = [("h2", "Summary")]
    val = r.get("validation")
    offv = r.get("official_validation")
    kv = [
        ("Input files", inp["files"]),
        ("Records read", inp["records_read"]),
        ("Records skipped (unreadable)", inp["records_skipped"]),
        ("Records written (OCSF)", out["records_written"]),
        ("… with a mapping for their event type", out["records_with_mapping"]),
        ("… as Base Event (no mapping for the type)", out["records_base_event"]),
        ("Records left out (no mapping, --unsupported skip)", out["records_skipped_unsupported"]),
        ("Output", out["path"]),
        ("OCSF", f"{r['ocsf']['version']} + host profile + windows extension"),
        ("Throughput", f"{r['throughput']['records_per_second']} records/s ({r['throughput']['seconds']} s)"),
    ]
    if val:
        kv.append(("Schema check (own validator)", f"{val['valid_records']} valid, {val['invalid_records']} invalid"))
    if offv:
        kv.append(("Schema check (official OCSF JSON Schema)", f"{offv['valid_records']} valid, {offv['invalid_records']} invalid"))
    if r.get("exit"):
        kv.append(("Exit code", f"{r['exit']['code']} (fail-on: {', '.join(r['exit']['fail_on']) or 'none'}; failed: {', '.join(r['exit']['failed']) or 'none'})"))
    b.append(("kv", kv))
    b.append(("h2", "Event types"))
    b.append(("p", "Mapping rate: share of non-empty source field occurrences written to an OCSF attribute (not to unmapped). "
                   "Tier-1: the fields Sigma rules read for that type (computed from the pinned SigmaHQ rules)."))
    b.append(("table", ["Event type", "OCSF class", "Records", "Mapping rate", "Tier-1 mapping rate", "Fields not mapped"],
              [[t["type_key"], t["class_uid"] if t["supported"] else "0 (Base Event)" if t["class_uid"] == 0 else "(skipped)", t["records"],
                pct(t["mapping_rate"]), pct(t["tier1_mapping_rate"]),
                sum(1 for f in t["fields"] if f["status"] != "mapped")] for t in r["types"]]))
    if r["unsupported_types"]:
        b.append(("h3", "Event types without a mapping"))
        b.append(("p", "Written as OCSF Base Event (class_uid 0) with every field under unmapped, unless --unsupported skip."))
        b.append(("table", ["Event type", "Records"], [[u["type_key"], u["records"]] for u in r["unsupported_types"]]))
    b.append(("h2", "Tier-1 fields that do not reach an OCSF attribute"))
    b.append(("p", "These fields are read by Sigma rules; after conversion they are only in unmapped (or dropped), so OCSF-based rules cannot use them."))
    b.append(("table", ["Event type", "Field", "Occurrences", "Status"],
              [[x["type_key"], x["field"], x["occurrences"], x["status"]] for x in r["tier1_fields_not_mapped"]]))
    b.append(("h2", "All fields that do not reach an OCSF attribute (top 60)"))
    b.append(("table", ["Event type", "Field", "Occurrences", "Status"],
              [[x["type_key"], x["field"], x["occurrences"], x["status"]] for x in r["fields_not_mapped"]]))
    if val:
        b.append(("h2", "Schema validation (own validator)"))
        b.append(("table", ["Event type / issue / path", "Records", "Message"], [[i["key"], i["count"], i["message"]] for i in val["issues"]]))
    if offv:
        b.append(("h2", "Schema validation (official OCSF JSON Schema)"))
        b.append(("table", ["Event type / path: keyword", "Records"], [[i["key"], i["count"]] for i in offv["issues"]]))
        if offv["agreement_with_own_validator"]:
            b.append(("h3", "Agreement between the two validators (records)"))
            b.append(("table", ["Own / official", "Records"], [[k, v] for k, v in offv["agreement_with_own_validator"].items()]))
    if inp["records_skipped"]:
        b.append(("h2", "Unreadable records"))
        b.append(("table", ["Kind", "Where", "Message"], [[e["kind"], e["where"], e["message"]] for e in inp["skip_examples"]]))
    return b


def write_reports(out_dir: Path, report: dict[str, Any]) -> None:
    (out_dir / "convert-report.json").write_text(json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    sub = f"siem-bench {report['tool']['version']} · OCSF {report['ocsf']['version']}"
    blocks = _blocks(report)
    (out_dir / "convert-report.md").write_text(render_markdown("siem-bench convert report", sub, blocks), encoding="utf-8")
    (out_dir / "convert-report.html").write_text(render_html("siem-bench convert report", sub, blocks), encoding="utf-8")

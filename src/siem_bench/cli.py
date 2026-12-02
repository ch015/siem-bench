"""Command-line interface: ``siem-bench <command>``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from siem_bench import __version__, jsonutil

DEFAULT_REGISTRY = "specs/datasets/otrf-atomic-windows.yaml"
DEFAULT_SPECS = "specs/gold/dev"
DEFAULT_SPLIT_FILE = "specs/splits/otrf-atomic-windows.json"


def _select_ids(args: argparse.Namespace, reg) -> list[str]:
    from siem_bench import splits

    ids = [f.id for f in reg.files]
    if args.split:
        doc = splits.load_split_file(args.split_file, args.registry)
        ids = splits.split_ids(doc["assignment"], args.split)
    if args.ids:
        wanted = set(args.ids)
        ids = [i for i in ids if i in wanted]
    if args.select:
        ids = splits.select(ids, n=args.select, seed=args.select_seed)
    return ids


def cmd_fetch(args: argparse.Namespace) -> int:
    from siem_bench.datasets.fetch import fetch_file
    from siem_bench.datasets.registry import load_registry

    from siem_bench.datasets.fetch import verify_local

    if args.experiment:
        from siem_bench.experiment import load_experiment, registry_dataset_ids

        exp = load_experiment(args.experiment)
        jobs = [(spec["registry"], registry_dataset_ids(spec)) for spec in exp.inputs if spec["kind"] == "registry"]
        data_dir = exp.data_dir
    else:
        jobs = [(args.registry, _select_ids(args, load_registry(args.registry)))]
        data_dir = Path(args.data_dir)
    total = 0
    for registry_path, ids in jobs:
        reg = load_registry(registry_path)
        for i in ids:
            r = fetch_file(reg, reg.get(i), data_dir)
            print(f"{r.status}\t{r.id}")
        # Re-verify after all downloads so a later file cannot silently replace an earlier one (review M2).
        for i in ids:
            verify_local(reg, reg.get(i), data_dir)
        total += len(ids)
    print(f"{total} file(s) on disk and verified against their registry SHA-256")
    return 0


def cmd_splits(args: argparse.Namespace) -> int:
    from siem_bench import splits
    from siem_bench.datasets.registry import load_registry

    reg = load_registry(args.registry)
    doc = splits.split_document(reg, args.registry, seed=args.seed, test_fraction=args.test_fraction)
    if args.write:
        Path(args.write).parent.mkdir(parents=True, exist_ok=True)
        Path(args.write).write_text(jsonutil.dumps(doc, indent=1) + "\n", encoding="utf-8")
        print(f"wrote {args.write}")
    else:
        print(jsonutil.dumps(doc, indent=1))
    return 0


def cmd_profile(args: argparse.Namespace) -> int:
    from siem_bench.adapters import otrf
    from siem_bench.datasets.fetch import verify_local
    from siem_bench.datasets.profile import profile
    from siem_bench.datasets.registry import load_registry

    def events():
        if args.input:
            for p in args.input:
                yield from otrf.iter_jsonl(p, Path(p).stem)
            return
        reg = load_registry(args.registry)
        for i in _select_ids(args, reg):
            yield from otrf.iter_zip(verify_local(reg, reg.get(i), Path(args.data_dir)), i)

    print(jsonutil.dumps(profile(events()), indent=1))
    return 0


def cmd_lint(args: argparse.Namespace) -> int:
    from siem_bench.gold.spec import lint, load_specs
    from siem_bench.ocsf import load_schema

    from siem_bench.ocsf.schema import verify_vendored

    if Path(args.ocsf_pin).exists():
        verify_vendored(args.ocsf_pin)
    schema = load_schema(args.config)
    problems = [p for s in load_specs(Path(args.specs)).values() for p in lint(s, schema)]
    for p in problems:
        print(p)
    print("ok" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_map(args: argparse.Namespace) -> int:
    from siem_bench.adapters import otrf
    from siem_bench.mappers import get_mapper

    mapper = get_mapper(args.mapper)
    for ev in otrf.iter_jsonl(args.input, args.dataset or Path(args.input).stem):
        print(jsonutil.dumps({"uid": ev["uid"], "type_key": ev["type_key"], "ocsf": mapper.map(ev)}))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    from siem_bench.ocsf import load_schema, validate_event

    schema = load_schema(args.config)
    bad = checked = skipped = 0
    rows = jsonutil.read_jsonl(args.input)
    for n, row in enumerate(rows, start=1):
        ev = row["ocsf"] if isinstance(row, dict) and "ocsf" in row else row
        if ev is None:
            skipped += 1  # mapper produced no output for this record (review m6)
            continue
        checked += 1
        if args.official:
            from siem_bench.ocsf import official

            errs = official.validate(ev)
            if errs:
                bad += 1
                for e in errs:
                    print(f"line {n}: {e}")
            continue
        issues = validate_event(ev, schema)
        if issues:
            bad += 1
            for i in issues:
                print(f"line {n}: {i.code} {i.path}: {i.message}")
    which = "official OCSF JSON Schema" if args.official else schema.config
    print(f"{checked - bad}/{checked} valid ({which}), {skipped} skipped (no output)")
    return 1 if bad else 0


def cmd_run(args: argparse.Namespace) -> int:
    from siem_bench.experiment import load_experiment, run

    exp = load_experiment(args.config)
    report = run(exp, Path(args.out) if args.out else None, command=" ".join(sys.argv))
    out = Path(report["_out_dir"])
    print(f"wrote {out / 'report.json'}, {out / 'report.md'}, {out / 'manifest.json'}")
    for name, m in report["mappers"].items():
        mt = m["metrics"]
        print(
            f"{name:18s} field_f1={mt['field_f1']} class_acc={mt['class_accuracy']} "
            f"schema_valid={mt['schema_validity_rate']} queryable_cov={mt['queryable_coverage']} records={m['records']}"
        )
    det = report.get("detection")
    if det:
        a = det["alerts"]
        print(
            f"detection: rules={det['rules_evaluated']} alerts native={a['native']} gold*repr={a['gold_star_repr']} gold*={a['gold_star']} gold={a['gold']} "
            f"lost schema={det['delta_schema']['lost']} g1_value={det['delta_g1_value']['lost']} pipeline={det['delta_pipeline']['lost']}"
        )
        for name, m in det["mappers"].items():
            print(f"  {name:16s} alerts={m['alerts']} lost_vs_gold={m['delta_mapper']['lost']} gained_vs_gold={m['delta_mapper']['gained']}")
    return 0


def cmd_fetch_sigma(args: argparse.Namespace) -> int:
    from siem_bench.detection.fetch import fetch_sigma
    from siem_bench.detection.rules import load_source

    src = load_source(args.source)
    r = fetch_sigma(src, Path(args.data_dir))
    dest = src.local_dir(Path(args.data_dir))
    if r.get("cached"):
        print(f"cached\t{r['cached']} file(s) already verified in {dest}")
    else:
        print(f"downloaded\t{r['written']} file(s) from {src.repo} {src.release} ({src.commit[:12]}) to {dest}, each SHA-256 verified")
    return 0


def cmd_crosscheck(args: argparse.Namespace) -> int:
    from siem_bench.detection import crosscheck, impact
    from siem_bench.detection import rules as rules_mod
    from siem_bench.detection.run import load_rules
    from siem_bench.experiment import _load_events, _sample, load_experiment
    from siem_bench.gold.spec import load_specs
    from siem_bench.ocsf import load_schema

    exp = load_experiment(args.experiment)
    if not exp.detection:
        raise SystemExit("experiment has no `detection` section")
    specs = load_specs(exp.specs_dir)
    events, _ = _load_events(exp)
    events = [e for e in _sample(events, args.max_per_type or exp.max_records_per_type_per_dataset) if e["type_key"] in specs]
    files, _ = load_rules(exp.detection, exp.data_dir)
    sel = rules_mod.select_rules(files, rules_mod.Scope.load(exp.detection["scope"]), [s.lower() for s in exp.detection.get("status", ["stable", "test"])])
    prep = impact.prepare(sel, load_schema(exp.ocsf_config), sorted({s.doc.class_uid for s in specs.values()}))
    from siem_bench.gold.spec import generate
    from siem_bench.ocsf import validate_event

    schema = load_schema(exp.ocsf_config)
    gold = {}
    for e in events:
        g, _ = generate(specs[e["type_key"]], e)
        if not validate_event(g, schema):  # same exclusion as the runner
            gold[e["uid"]] = g
    events = [e for e in events if e["uid"] in gold]
    res = crosscheck.crosscheck(prep, events, gold)
    text = jsonutil.dumps(res, indent=1)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)  # e.g. results/ in a fresh checkout (review J1)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def cmd_review_form(args: argparse.Namespace) -> int:
    from siem_bench.experiment import _load_events, load_experiment
    from siem_bench.gold import review
    from siem_bench.gold.spec import load_specs

    exp = load_experiment(args.experiment)
    specs = load_specs(exp.specs_dir)
    events, _ = _load_events(exp)
    chosen = review.pick([e for e in events if e["type_key"] in specs], args.per_type, args.seed)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    n = review.write_form(Path(args.out), specs, chosen)
    print(f"wrote {n} field rows for {len(chosen)} records to {args.out} (status: PENDING; see docs/review-procedure.md)")
    return 0


def cmd_review_summary(args: argparse.Namespace) -> int:
    from siem_bench.gold import review

    print(jsonutil.dumps(review.summarize([Path(p) for p in args.forms]), indent=1))
    return 0


def _fail_on(value: str | None, choices: tuple[str, ...]) -> list[str]:
    items = [v.strip() for v in (value or "").split(",") if v.strip()]
    bad = [v for v in items if v not in choices]
    if bad:
        raise UsageError(f"--fail-on: unknown value(s) {bad}; choose from {', '.join(choices)}")
    return items


class UsageError(Exception):
    pass


def cmd_convert(args: argparse.Namespace) -> int:
    from siem_bench.convert import run as crun

    if args.resume and not args.per_file:
        raise UsageError("--resume needs --per-file (resume works per input file)")
    opts = crun.ConvertOptions(
        inputs=args.inputs, out_dir=Path(args.out_dir), fmt=args.format, unsupported=args.unsupported, validate=args.validate,
        tiers_file=Path(args.tiers) if args.tiers else None, per_file=args.per_file, resume=args.resume, gzip_out=args.gzip,
        limit=args.limit, progress=not args.quiet, fail_on=_fail_on(args.fail_on, crun.FAIL_ON),
    )
    report = crun.run_convert(opts)
    o, v, off = report["output"], report.get("validation"), report.get("official_validation")
    inp, tp = report["input"], report["throughput"]
    rate = f"{tp['records_per_second']} records/s" if tp["records_per_second"] is not None else "rate n/a (under 1 s)"
    print(f"read {inp['records_read']} records from {inp['files']} file(s) ({inp['records_skipped']} records and "
          f"{inp.get('files_skipped', 0)} files skipped) in {tp['seconds']}s, {rate}")
    print(f"wrote {o['records_written']} OCSF records ({o['records_with_mapping']} mapped, {o['records_base_event']} Base Event) -> {Path(args.out_dir) / o['path']}")
    if v:
        print(f"own validator: {v['valid_records']} valid, {v['invalid_records']} invalid")
    if off:
        print(f"official OCSF JSON Schema: {off['valid_records']} valid, {off['invalid_records']} invalid")
    print(f"report: {Path(args.out_dir) / 'convert-report.html'} (.md, .json)")
    return report["exit"]["code"]


def cmd_sigma_impact(args: argparse.Namespace) -> int:
    from siem_bench.detection import user_impact as ui

    fail_on = _fail_on(args.fail_on, ui.FAIL_ON)
    opts = ui.ImpactOptions(rules_dir=Path(args.rules), logs=args.logs, out_dir=Path(args.out_dir), fmt=args.format,
                            statuses=args.status.split(",") if args.status else None, max_events=args.max_events)
    report = ui.run_sigma_impact(opts)
    code = ui.exit_code(report, fail_on)
    ui.write_reports(Path(args.out_dir), report, Path(args.rules), with_sarif=not args.no_sarif)
    for sid, paths in report["rules_input"]["duplicate_ids"].items():
        print(f"siem-bench: warning: Sigma id {sid} is used by {len(paths)} rules ({', '.join(paths)}); reported separately", file=sys.stderr)
    if report["exit"].get("message"):
        print(f"siem-bench: error: {report['exit']['message']}; report: {Path(args.out_dir) / 'sigma-impact.html'}", file=sys.stderr)
        return code
    sm = report["summary"]
    print(f"{sm['rules_evaluated']} rules on {report['logs_input']['records_evaluated']} records "
          f"({report['timing']['total_s']}s): native {sm['alerts']['native']} alerts, OCSF {sm['alerts']['ocsf']} alerts, "
          f"lost {sm['lost']} ({sm['rules_with_lost']} rules), gained {sm['gained']} ({sm['rules_with_gained']} rules)")
    print(f"report: {Path(args.out_dir) / 'sigma-impact.html'} (.md, .json{'' if args.no_sarif else ', .sarif'})")
    return code


def cmd_tiers(args: argparse.Namespace) -> int:
    from siem_bench.detection import rules as rules_mod
    from siem_bench.detection import tiers
    from siem_bench.detection.rules import load_rule_files

    if args.rules:
        files = load_rule_files(args.rules)
        source = {"kind": "dir", "dir": Path(args.rules).name}
    else:
        src = rules_mod.load_source(args.rules_source)
        files = rules_mod.load_source_rules(src, Path(args.data_dir))
        source = {"kind": "sigmahq", "repo": src.repo, "release": src.release, "commit": src.commit, "license": src.license}
    doc = tiers.compute(files)
    doc["source"] = source
    if args.compare_specs:
        from siem_bench.gold.spec import load_specs

        doc["comparison_with_spec_tiers"] = tiers.compare_with_specs(doc, load_specs(Path(args.compare_specs)))
    text = jsonutil.dumps(doc, indent=1) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"{len(doc['types'])} event types, {doc['rules']['selected']} rules -> {args.out}")
    else:
        print(text, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="siem-bench",
        description="Convert Windows logs to OCSF 1.10 and measure what the conversion does to your Sigma rules; "
        "also the OCSF normalization benchmark (see README).",
        epilog="Exit codes: 0 success; 1 a --fail-on condition was met (convert, sigma-impact) or a check failed "
        "(lint-specs, validate); 2 usage or input error (bad option, missing or unreadable file); 3 internal error.",
    )
    p.add_argument("--version", action="version", version=f"siem-bench {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    sp = sub.add_parser(
        "convert",
        help="convert Windows logs (EVTX, event XML, Winlogbeat/Elastic, Splunk, NXLog JSON) to OCSF NDJSON with a mapping report",
        description="Convert Windows event logs to OCSF 1.10 NDJSON and report, per event type and field, what reached an OCSF "
        "attribute. Inputs: .evtx files, event XML (one <Event> per line, e.g. Splunk XmlWinEventLog, or wevtutil output), "
        "JSON Lines / JSON arrays of evtx_dump, Winlogbeat/Elastic (_source), Splunk (_raw XML) or NXLog records; .gz is "
        "read directly; directories are read recursively.",
    )
    sp.add_argument("inputs", nargs="+", metavar="INPUT", help="log files or directories")
    sp.add_argument("--out-dir", default="siem-bench-out", help="output directory (default: %(default)s)")
    sp.add_argument("--format", default="auto", choices=["auto", "evtx", "xml", "json"], help="input format (default: sniff each file)")
    sp.add_argument("--unsupported", default="base", choices=["base", "skip"],
                    help="event types without a mapping: write an OCSF Base Event with all fields in unmapped (base, default) or leave them out (skip)")
    sp.add_argument("--validate", default="own", choices=["own", "official", "both", "none"],
                    help="schema check of every output record: own validator (fast, default), the official OCSF JSON Schema, both, or none")
    sp.add_argument("--tiers", help="tier-1 field file from `siem-bench tiers` (default: the one computed from the pinned SigmaHQ release)")
    sp.add_argument("--per-file", action="store_true", help="write one ocsf/<input>.ndjson per input file (needed for --resume)")
    sp.add_argument("--resume", action="store_true", help="with --per-file: skip input files finished by an earlier run")
    sp.add_argument("--gzip", action="store_true", help="gzip the NDJSON output")
    sp.add_argument("--limit", type=int, help="stop after N output records")
    sp.add_argument("--fail-on", help="exit 1 if any of: invalid (schema check failed), skipped (unreadable records), unsupported (records without a mapping); comma-separated")
    sp.add_argument("--quiet", action="store_true", help="no progress lines")
    sp.set_defaults(func=cmd_convert)

    sp = sub.add_parser(
        "sigma-impact",
        help="compare what your Sigma rules fire on, original fields vs the OCSF conversion, with causes",
        description="Evaluate a folder of Sigma rules on your logs twice: on the original Windows fields (pySigma Windows "
        "pipelines) and on the OCSF conversion (pySigma-pipeline-ocsf), and explain each lost or gained alert as a schema, "
        "value or pipeline difference. Single-event rules only; all records are held in memory.",
    )
    sp.add_argument("--rules", required=True, help="folder of Sigma rules (.yml/.yaml, searched recursively)")
    sp.add_argument("--logs", required=True, nargs="+", help="log files or directories (same formats as convert)")
    sp.add_argument("--out-dir", default="siem-bench-impact", help="output directory (default: %(default)s)")
    sp.add_argument("--format", default="auto", choices=["auto", "evtx", "xml", "json"])
    sp.add_argument("--status", help="only rules with these statuses, comma-separated (default: all)")
    sp.add_argument("--max-events", type=int, help="evaluate at most N records with a mapping")
    sp.add_argument("--fail-on", help="exit 1 if any of: lost, gained, changed, not-converted; comma-separated")
    sp.add_argument("--no-sarif", action="store_true", help="do not write sigma-impact.sarif")
    sp.set_defaults(func=cmd_sigma_impact)

    sp = sub.add_parser("tiers", help="compute tier-1 fields (fields Sigma rules read) per event type",
                        description="Count, per event type, which source fields single-event Sigma rules read.")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--rules", help="folder of Sigma rules")
    g.add_argument("--rules-source", default="specs/sigma/sigmahq.yaml", help="pinned SigmaHQ source (default: %(default)s; run fetch-sigma first)")
    sp.add_argument("--data-dir", default="data")
    sp.add_argument("--compare-specs", help="also compare with the hand tiers of a G1 spec folder (e.g. specs/gold/dev)")
    sp.add_argument("--out", help="write JSON here instead of stdout")
    sp.set_defaults(func=cmd_tiers)

    def selection(sp):
        sp.add_argument("--registry", default=DEFAULT_REGISTRY)
        sp.add_argument("--data-dir", default="data")
        sp.add_argument("--split", choices=["dev", "test"], help="use the pinned split file")
        sp.add_argument("--split-file", default=DEFAULT_SPLIT_FILE)
        sp.add_argument("--ids", nargs="*")
        sp.add_argument("--select", type=int, help="pick N datasets, stratified by tactic")
        sp.add_argument("--select-seed", default="v0.1-select")

    sp = sub.add_parser("fetch", help="download registry files (network) and verify SHA-256")
    selection(sp)
    sp.add_argument("--experiment", help="fetch exactly the registry datasets an experiment uses")
    sp.set_defaults(func=cmd_fetch)

    sp = sub.add_parser("fetch-sigma", help="download the pinned SigmaHQ rules (network) and verify each file's SHA-256")
    sp.add_argument("--source", default="specs/sigma/sigmahq.yaml")
    sp.add_argument("--data-dir", default="data")
    sp.set_defaults(func=cmd_fetch_sigma)

    sp = sub.add_parser("crosscheck-sqlite", help="compare the native Sigma evaluator with pySigma-backend-sqlite (dev dependency)")
    sp.add_argument("--experiment", required=True)
    sp.add_argument("--max-per-type", type=int, help="sample at most N records per (dataset, type)")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_crosscheck)

    sp = sub.add_parser("review-form", help="export a blank gold review form (human review; see docs/review-procedure.md)")
    sp.add_argument("--experiment", required=True)
    sp.add_argument("--per-type", type=int, default=20)
    sp.add_argument("--seed", default="review-v1")
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_review_form)

    sp = sub.add_parser("review-summary", help="count verdicts in filled gold review forms")
    sp.add_argument("forms", nargs="+")
    sp.set_defaults(func=cmd_review_summary)

    sp = sub.add_parser("splits", help="print the dataset-level dev/test split")
    sp.add_argument("--registry", default=DEFAULT_REGISTRY)
    sp.add_argument("--seed", default="siem-bench-v0.1")
    sp.add_argument("--test-fraction", type=float, default=0.3)
    sp.add_argument("--write", help="write the split document (e.g. specs/splits/otrf-atomic-windows.json)")
    sp.set_defaults(func=cmd_splits)

    sp = sub.add_parser("profile", help="event-type profile of local data")
    selection(sp)
    sp.add_argument("--input", nargs="*", help="OTRF-style JSONL files instead of the registry")
    sp.set_defaults(func=cmd_profile)

    sp = sub.add_parser("lint-specs", help="check G1 specs against the OCSF schema")
    sp.add_argument("--specs", default=DEFAULT_SPECS)
    sp.add_argument("--config", default="C1", choices=["C0", "C1"])
    sp.add_argument("--ocsf-pin", default="specs/ocsf/CONFIG")
    sp.set_defaults(func=cmd_lint)

    sp = sub.add_parser("map", help="map an OTRF-style JSONL file and print OCSF JSONL")
    sp.add_argument("--mapper", default="rule-ref")
    sp.add_argument("--input", required=True)
    sp.add_argument("--dataset")
    sp.set_defaults(func=cmd_map)

    sp = sub.add_parser("validate", help="validate OCSF JSONL against the vendored schema (or the official OCSF JSON Schema)")
    sp.add_argument("--input", required=True)
    sp.add_argument("--config", default="C1", choices=["C0", "C1"])
    sp.add_argument("--official", action="store_true", help="use the vendored official OCSF JSON Schemas (C1: host profile, windows extension)")
    sp.set_defaults(func=cmd_validate)

    sp = sub.add_parser("run", help="run an experiment config")
    sp.add_argument("config")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from siem_bench.detection.rules import RulesError
    from siem_bench.inputs import InputError

    try:
        return int(args.func(args) or 0)
    except (UsageError, InputError, RulesError, OSError) as exc:  # review m9: any file-system error is exit 2
        print(f"siem-bench: error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("siem-bench: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - last resort: a clear message and exit code 3
        print(f"siem-bench: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("Please open a GitHub issue with the command line and `siem-bench --version`; set SIEM_BENCH_DEBUG=1 for a traceback.", file=sys.stderr)
        if os.environ.get("SIEM_BENCH_DEBUG"):
            raise
        return 3


if __name__ == "__main__":
    raise SystemExit(main())

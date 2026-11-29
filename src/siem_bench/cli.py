"""Command-line interface: ``siem-bench <command>``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from siem_bench import __version__, jsonutil

DEFAULT_REGISTRY = "specs/datasets/otrf-atomic-windows.yaml"
DEFAULT_SPECS = "specs/gold/dev"


def _select_ids(args: argparse.Namespace, reg) -> list[str]:
    from siem_bench import splits

    ids = [f.id for f in reg.files]
    if args.split:
        ids = splits.split_ids(splits.assign(ids, seed=args.seed, test_fraction=args.test_fraction), args.split)
    if args.ids:
        wanted = set(args.ids)
        ids = [i for i in ids if i in wanted]
    if args.limit:
        ids = ids[: args.limit]
    return ids


def cmd_fetch(args: argparse.Namespace) -> int:
    from siem_bench.datasets.fetch import fetch_file
    from siem_bench.datasets.registry import load_registry

    reg = load_registry(args.registry)
    ids = _select_ids(args, reg)
    for i in ids:
        r = fetch_file(reg, reg.get(i), Path(args.data_dir))
        print(f"{r.status}\t{r.id}")
    print(f"{len(ids)} file(s) verified against {args.registry}")
    return 0


def cmd_splits(args: argparse.Namespace) -> int:
    from siem_bench import splits
    from siem_bench.datasets.registry import load_registry

    reg = load_registry(args.registry)
    a = splits.assign([f.id for f in reg.files], seed=args.seed, test_fraction=args.test_fraction)
    doc = {"registry": reg.id, "seed": args.seed, "test_fraction": args.test_fraction, "dev": splits.split_ids(a, "dev"), "test": splits.split_ids(a, "test")}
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
    bad = 0
    rows = jsonutil.read_jsonl(args.input)
    for n, row in enumerate(rows, start=1):
        ev = row.get("ocsf", row) if isinstance(row, dict) and "ocsf" in row else row
        if ev is None:
            continue
        issues = validate_event(ev, schema)
        if issues:
            bad += 1
            for i in issues:
                print(f"line {n}: {i.code} {i.path}: {i.message}")
    print(f"{len(rows) - bad}/{len(rows)} valid ({schema.config})")
    return 1 if bad else 0


def cmd_run(args: argparse.Namespace) -> int:
    from siem_bench.experiment import load_experiment, run

    exp = load_experiment(args.config)
    out = Path(args.out) if args.out else Path("results") / exp.name
    report = run(exp, out, command=" ".join(sys.argv))
    print(f"wrote {out / 'report.json'}, {out / 'report.md'}, {out / 'manifest.json'}")
    for name, m in report["mappers"].items():
        mt = m["metrics"]
        print(
            f"{name:18s} field_f1={mt['field_f1']} class_acc={mt['class_accuracy']} "
            f"schema_valid={mt['schema_validity_rate']} queryable_cov={mt['queryable_coverage']} records={m['records']}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="siem-bench", description="OCSF normalization benchmark (v0.1)")
    p.add_argument("--version", action="version", version=f"siem-bench {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def selection(sp):
        sp.add_argument("--registry", default=DEFAULT_REGISTRY)
        sp.add_argument("--data-dir", default="data")
        sp.add_argument("--split", choices=["dev", "test"])
        sp.add_argument("--seed", default="siem-bench-v0.1")
        sp.add_argument("--test-fraction", type=float, default=0.3)
        sp.add_argument("--ids", nargs="*")
        sp.add_argument("--limit", type=int)

    sp = sub.add_parser("fetch", help="download registry files (network) and verify SHA-256")
    selection(sp)
    sp.set_defaults(func=cmd_fetch)

    sp = sub.add_parser("splits", help="print the dataset-level dev/test split")
    sp.add_argument("--registry", default=DEFAULT_REGISTRY)
    sp.add_argument("--seed", default="siem-bench-v0.1")
    sp.add_argument("--test-fraction", type=float, default=0.3)
    sp.set_defaults(func=cmd_splits)

    sp = sub.add_parser("profile", help="event-type profile of local data")
    selection(sp)
    sp.add_argument("--input", nargs="*", help="OTRF-style JSONL files instead of the registry")
    sp.set_defaults(func=cmd_profile)

    sp = sub.add_parser("lint-specs", help="check G1 specs against the OCSF schema")
    sp.add_argument("--specs", default=DEFAULT_SPECS)
    sp.add_argument("--config", default="C1", choices=["C0", "C1"])
    sp.set_defaults(func=cmd_lint)

    sp = sub.add_parser("map", help="map an OTRF-style JSONL file and print OCSF JSONL")
    sp.add_argument("--mapper", default="rule-ref")
    sp.add_argument("--input", required=True)
    sp.add_argument("--dataset")
    sp.set_defaults(func=cmd_map)

    sp = sub.add_parser("validate", help="validate OCSF JSONL against the vendored schema")
    sp.add_argument("--input", required=True)
    sp.add_argument("--config", default="C1", choices=["C0", "C1"])
    sp.set_defaults(func=cmd_validate)

    sp = sub.add_parser("run", help="run an experiment config")
    sp.add_argument("config")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())

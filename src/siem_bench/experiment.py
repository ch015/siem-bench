"""Run an experiment config end to end (DESIGN.md §8.1, v0.1 subset).

Steps: load inputs -> G0 (adapter) -> optional per-(dataset, type) sampling
-> gold generation from G1 specs -> each mapper -> mapping and loss
counters -> dataset-cluster bootstrap -> report.json / report.md /
manifest.json. ``report.json`` is byte-identical across runs with the same
inputs; times and host details go to ``manifest.json`` only.
"""

from __future__ import annotations

import hashlib
import platform
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from siem_bench import __version__, jsonutil
from siem_bench.adapters import otrf
from siem_bench.datasets.fetch import verify_local
from siem_bench.datasets.registry import load_registry
from siem_bench.gold.spec import GoldSpec, generate, lint, load_specs
from siem_bench.mappers import get_mapper
from siem_bench.mappers.base import MapperError
from siem_bench.ocsf import load_schema, validate_event
from siem_bench.scoring import loss, mapping, stats
from siem_bench import splits as splits_mod

BENCHMARK_ID = "siem-bench-0.1"


@dataclass
class Experiment:
    name: str
    ocsf_config: str
    specs_dir: Path
    mappers: list[str]
    inputs: list[dict[str, Any]]
    max_records_per_type_per_dataset: int | None = None
    resamples: int = stats.DEFAULT_RESAMPLES
    seed: int = 0
    gold_status: str = "silver"
    write_outputs: bool = True
    data_dir: Path = Path("data")
    raw: dict[str, Any] = field(default_factory=dict)


def load_experiment(path: str | Path) -> Experiment:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    sampling = raw.get("sampling") or {}
    boot = raw.get("bootstrap") or {}
    return Experiment(
        name=raw["name"],
        ocsf_config=raw.get("ocsf_config", "C1"),
        specs_dir=Path(raw.get("specs", "specs/gold/dev")),
        mappers=list(raw["mappers"]),
        inputs=list(raw["inputs"]),
        max_records_per_type_per_dataset=sampling.get("max_records_per_type_per_dataset"),
        resamples=int(boot.get("resamples", stats.DEFAULT_RESAMPLES)),
        seed=int(boot.get("seed", 0)),
        gold_status=raw.get("gold_status", "silver"),
        write_outputs=bool(raw.get("write_outputs", True)),
        data_dir=Path(raw.get("data_dir", "data")),
        raw=raw,
    )


def _load_events(exp: Experiment) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    events: list[dict[str, Any]] = []
    inputs_meta: list[dict[str, Any]] = []
    for spec in exp.inputs:
        kind = spec["kind"]
        if kind == "otrf-jsonl":
            p = Path(spec["path"])
            evs = list(otrf.iter_jsonl(p, spec["dataset"]))
            inputs_meta.append({"kind": kind, "path": str(spec["path"]), "dataset": spec["dataset"], "sha256": jsonutil.sha256_file(p), "records": len(evs)})
            events.extend(evs)
        elif kind == "registry":
            reg = load_registry(spec["registry"])
            ids = [f.id for f in reg.files]
            if "split" in spec:
                assignment = splits_mod.assign(ids, seed=str(spec["split_seed"]), test_fraction=float(spec.get("test_fraction", 0.3)))
                ids = splits_mod.split_ids(assignment, spec["split"])
            if spec.get("ids"):
                ids = [i for i in ids if i in set(spec["ids"])]
            if spec.get("limit"):
                ids = ids[: int(spec["limit"])]
            for ds in ids:
                f = reg.get(ds)
                p = verify_local(reg, f, exp.data_dir)
                evs = list(otrf.iter_zip(p, ds))
                inputs_meta.append({"kind": kind, "registry": reg.id, "commit": reg.commit, "dataset": ds, "sha256": f.sha256, "records": len(evs)})
                events.extend(evs)
        else:
            raise ValueError(f"unknown input kind {kind!r}")
    return events, inputs_meta


def _sample(events: list[dict[str, Any]], cap: int | None) -> list[dict[str, Any]]:
    if not cap:
        return events
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        groups[(ev["dataset"], ev["type_key"])].append(ev)
    keep = []
    for key in sorted(groups):
        ranked = sorted(groups[key], key=lambda e: hashlib.sha256(e["uid"].encode()).hexdigest())
        keep.extend(ranked[:cap])
    return sorted(keep, key=lambda e: e["uid"])


def _summaries(by_cluster: dict[str, Counter], exp: Experiment) -> dict[str, Any]:
    total = sum(by_cluster.values(), Counter())
    out: dict[str, Any] = {"metrics": stats.compute(total), "ci": {}}
    for name in stats.CI_METRICS:
        out["ci"][name] = stats.cluster_bootstrap(by_cluster, stats.METRICS[name], resamples=exp.resamples, seed=exp.seed)
    out["loss_status"] = {s: int(total.get(f"fields_{s}", 0)) for s in loss.STATUSES}
    out["loss_status"]["unspecified"] = int(total.get("fields_unspecified", 0))
    out["issues"] = {k.split(":", 1)[1]: int(v) for k, v in sorted(total.items()) if k.startswith("issue:")}
    out["records"] = int(total.get("records", 0))
    return out


def run(exp: Experiment, out_dir: Path, *, command: str = "") -> dict[str, Any]:
    started = time.time()
    schema = load_schema(exp.ocsf_config)
    specs: dict[str, GoldSpec] = load_specs(exp.specs_dir)
    problems = [p for s in specs.values() for p in lint(s, schema)]
    if problems:
        raise ValueError("spec lint failed:\n" + "\n".join(problems))
    events, inputs_meta = _load_events(exp)
    events = _sample(events, exp.max_records_per_type_per_dataset)
    mappers = [get_mapper(m) for m in exp.mappers]
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, list[Any]] = {m.name: [] for m in mappers}
    gold_rows: list[Any] = []
    unscored_types: Counter = Counter()
    gold_invalid: Counter = Counter()
    per: dict[str, dict[str, dict[str, Counter]]] = {m.name: {"dataset": defaultdict(Counter), "type": defaultdict(Counter)} for m in mappers}
    per_type_dataset: dict[str, dict[str, dict[str, Counter]]] = {m.name: defaultdict(lambda: defaultdict(Counter)) for m in mappers}
    scored = 0
    for ev in events:
        spec = specs.get(ev["type_key"])
        if spec is None:
            unscored_types[ev["type_key"]] += 1
            continue
        scored += 1
        gold, assignments = generate(spec, ev)
        if validate_event(gold, schema):
            gold_invalid[ev["type_key"]] += 1
        if exp.write_outputs:
            gold_rows.append({"uid": ev["uid"], "ocsf": gold})
        alternatives = spec.alternatives()
        for m in mappers:
            error = False
            try:
                pred = m.map(ev)
            except MapperError:
                pred, error = None, True
            c = mapping.score_record(ev, gold, pred, schema=schema, unscored=spec.unscored, alternatives=alternatives, error=error)
            c.update(loss.score_record(ev, spec, assignments, pred))
            per[m.name]["dataset"][ev["dataset"]].update(c)
            per[m.name]["type"][ev["type_key"]].update(c)
            per_type_dataset[m.name][ev["type_key"]][ev["dataset"]].update(c)
            if exp.write_outputs:
                outputs[m.name].append({"uid": ev["uid"], "ocsf": pred})
    report: dict[str, Any] = {
        "benchmark": BENCHMARK_ID,
        "siem_bench_version": __version__,
        "experiment": exp.name,
        "ocsf": {"version": schema.version, "config": schema.config, "profiles": list(schema.profiles)},
        "gold_status": exp.gold_status,
        "specs": {k: jsonutil.sha256_file(s.path) for k, s in sorted(specs.items()) if s.path},
        "inputs": inputs_meta,
        "counts": {
            "events": len(events),
            "scored_events": scored,
            "unscored_events_by_type": dict(sorted(unscored_types.items())),
            "gold_invalid_by_type": dict(sorted(gold_invalid.items())),
        },
        "bootstrap": {"resamples": exp.resamples, "seed": exp.seed, "cluster": "dataset"},
        "mappers": {},
    }
    for m in mappers:
        entry = _summaries(per[m.name]["dataset"], exp)
        entry["description"] = m.description
        entry["by_type"] = {}
        for t in sorted(per_type_dataset[m.name]):
            s = _summaries(per_type_dataset[m.name][t], exp)
            entry["by_type"][t] = {"records": s["records"], "metrics": s["metrics"], "ci": {"field_f1": s["ci"]["field_f1"]}, "loss_status": s["loss_status"]}
        entry["by_dataset"] = {d: {"records": int(c["records"]), "metrics": stats.compute(c)} for d, c in sorted(per[m.name]["dataset"].items())}
        report["mappers"][m.name] = entry
    data = jsonutil.dumps(report, indent=1) + "\n"
    (out_dir / "report.json").write_text(data, encoding="utf-8")
    from siem_bench.report import render_markdown

    (out_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    if exp.write_outputs:
        jsonutil.write_jsonl(out_dir / "gold.jsonl", gold_rows)
        for name, rows in outputs.items():
            jsonutil.write_jsonl(out_dir / f"outputs.{name}.jsonl", rows)
    manifest = {
        "run_id": jsonutil.sha256_bytes(data.encode())[:16],
        "report_sha256": jsonutil.sha256_bytes(data.encode()),
        "experiment": exp.raw,
        "command": command,
        "started_unix": round(started, 3),
        "finished_unix": round(time.time(), 3),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "siem_bench_version": __version__,
        "git_commit": _git_commit(),
    }
    (out_dir / "manifest.json").write_text(jsonutil.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return report


def _git_commit() -> str | None:
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() or None

"""Run an experiment config end to end (DESIGN.md §8.1, v0.1 subset).

Steps: load inputs -> G0 (adapter) -> optional per-(dataset, type) sampling
-> gold generation from G1 specs -> each mapper -> mapping and loss
counters -> dataset-cluster bootstrap -> report.json / report.md /
manifest.json. ``report.json`` is byte-identical across runs with the same
inputs; times and host details go to ``manifest.json`` only.

Relative paths in an experiment file are resolved against the directory of
that file (review m15). ``report.json`` carries fingerprints of everything
that can change the numbers: expanded specs (includes merged), mapper
mapping files, the vendored schema and ``uv.lock`` (review M4).
"""

from __future__ import annotations

import hashlib
import platform
import subprocess
import sys
import time
import uuid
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
from siem_bench.ocsf import schema as schema_mod
from siem_bench.scoring import loss, mapping, stats
from siem_bench import splits as splits_mod

BENCHMARK_ID = "siem-bench-0.2"
PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Experiment:
    name: str
    ocsf_config: str
    specs_dir: Path
    mappers: list[Any]
    inputs: list[dict[str, Any]]
    max_records_per_type_per_dataset: int | None = None
    resamples: int = stats.DEFAULT_RESAMPLES
    seed: int = 0
    gold_status: str = "silver"
    write_outputs: bool = True
    data_dir: Path = Path("data")
    ocsf_pin: Path | None = None
    base_dir: Path = Path(".")
    raw: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] | None = None


def _resolve(base: Path, value: str | None) -> Path | None:
    if value is None:
        return None
    p = Path(value)
    return p if p.is_absolute() else (base / p).resolve()


def _mapper_spec(m: Any, base: Path, ocsf_config: str) -> Any:
    if isinstance(m, str):
        return m
    m = dict(m)
    for key in ("fixtures", "cache"):
        if m.get(key):
            m[key] = str(_resolve(base, m[key]))
    if m.get("samples"):
        m["samples"] = [str(_resolve(base, p)) for p in m["samples"]]
    m.setdefault("ocsf_config", ocsf_config)
    return m


def load_experiment(path: str | Path) -> Experiment:
    path = Path(path).resolve()
    base = path.parent
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    sampling = raw.get("sampling") or {}
    boot = raw.get("bootstrap") or {}
    inputs = []
    for spec in raw["inputs"]:
        spec = dict(spec)
        for key in ("path", "registry", "split_file"):
            if key in spec:
                spec[key] = str(_resolve(base, spec[key]))
        inputs.append(spec)
    detection = None
    if raw.get("detection"):
        detection = dict(raw["detection"])
        rules = dict(detection.get("rules") or {})
        for key in ("dir", "source"):
            if key in rules:
                rules[key] = str(_resolve(base, rules[key]))
        detection["rules"] = rules
        detection["scope"] = str(_resolve(base, detection.get("scope", "../specs/sigma/logsources.yaml")))
    return Experiment(
        name=raw["name"],
        ocsf_config=raw.get("ocsf_config", "C1"),
        specs_dir=_resolve(base, raw.get("specs", "../specs/gold/dev")),
        mappers=[_mapper_spec(m, base, raw.get("ocsf_config", "C1")) for m in raw["mappers"]],
        inputs=inputs,
        max_records_per_type_per_dataset=sampling.get("max_records_per_type_per_dataset"),
        resamples=int(boot.get("resamples", stats.DEFAULT_RESAMPLES)),
        seed=int(boot.get("seed", 0)),
        gold_status=raw.get("gold_status", "silver"),
        write_outputs=bool(raw.get("write_outputs", True)),
        data_dir=_resolve(base, raw.get("data_dir", "../data")),
        ocsf_pin=_resolve(base, raw.get("ocsf_pin")),
        base_dir=base,
        raw=raw,
        detection=detection,
    )


def _with_total_budget(exp: Experiment) -> list[Any]:
    """Live LLM mappers share one run-level USD cap, ``llm_max_usd_total`` (review m2)."""
    live = [m for m in exp.mappers if isinstance(m, dict) and m.get("provider") == "anthropic"]
    if not live:
        return list(exp.mappers)
    from siem_bench.llm.budget import TotalBudget
    from siem_bench.llm.providers import LIVE_ENV, ProviderError
    import os

    if os.environ.get(LIVE_ENV) != "1":
        raise ProviderError(f"live LLM calls are opt-in: set {LIVE_ENV}=1 (and budget caps) to enable provider `anthropic`")
    if exp.raw.get("llm_max_usd_total") is None:
        raise ValueError("an experiment with live LLM mappers needs `llm_max_usd_total` (USD cap over all of them)")
    total = TotalBudget(max_usd=float(exp.raw["llm_max_usd_total"]))
    return [{**m, "_total": total} if m in live else m for m in exp.mappers]


def registry_dataset_ids(spec: dict[str, Any]) -> list[str]:
    """Dataset ids selected by a ``kind: registry`` input (also used by ``fetch --experiment``)."""
    reg = load_registry(spec["registry"])
    ids = [f.id for f in reg.files]
    if "split" in spec:
        if "split_file" not in spec:
            raise ValueError("a registry input with `split` needs `split_file` (see `siem-bench splits --write`)")
        doc = splits_mod.load_split_file(spec["split_file"], spec["registry"])
        ids = splits_mod.split_ids(doc["assignment"], spec["split"])
    if spec.get("ids"):
        wanted = set(spec["ids"])
        ids = [i for i in ids if i in wanted]
    if spec.get("select"):
        ids = splits_mod.select(ids, n=int(spec["select"]["n"]), seed=str(spec["select"]["seed"]))
    return ids


def _load_events(exp: Experiment) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    events: list[dict[str, Any]] = []
    inputs_meta: list[dict[str, Any]] = []
    for spec in exp.inputs:
        kind = spec["kind"]
        if kind == "otrf-jsonl":
            p = Path(spec["path"])
            evs = list(otrf.iter_jsonl(p, spec["dataset"]))
            inputs_meta.append({"kind": kind, "path": Path(spec["path"]).name, "dataset": spec["dataset"], "sha256": jsonutil.sha256_file(p), "records": len(evs)})
            events.extend(evs)
        elif kind == "registry":
            reg = load_registry(spec["registry"])
            for ds in registry_dataset_ids(spec):
                f = reg.get(ds)
                p = verify_local(reg, f, exp.data_dir)
                evs = list(otrf.iter_zip(p, ds))
                meta = {"kind": kind, "registry": reg.id, "commit": reg.commit, "dataset": ds, "sha256": f.sha256, "records": len(evs)}
                inputs_meta.append(meta)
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


def _write_abort(out_dir: Path, run_id: str, exc: Exception, mappers: list[Any]) -> None:
    """A live LLM run stopped (cap or API failure): keep what was spent (review m2)."""
    doc = {
        "run_id": run_id,
        "aborted": f"{type(exc).__name__}: {exc}",
        "llm": {m.name: m.usage() for m in mappers if hasattr(m, "usage")},
        "note": "spend so far; responses are in each mapper's cache file and are reused on the next run",
    }
    (out_dir / "aborted.json").write_text(jsonutil.dumps(doc, indent=1) + "\n", encoding="utf-8")


def spec_fingerprint(spec: GoldSpec) -> str:
    """Hash of the spec after includes are merged, so edits to include files count."""
    return jsonutil.sha256_bytes(jsonutil.dumps(spec.doc.raw).encode())


def _git_state() -> dict[str, Any]:
    def git(*args: str) -> str | None:
        try:
            r = subprocess.run(["git", "-C", str(PROJECT_ROOT), *args], capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout if r.returncode == 0 else None

    commit = git("rev-parse", "HEAD")
    status = git("status", "--porcelain")
    return {"commit": commit.strip() if commit else None, "dirty": None if status is None else bool(status.strip())}


def run(exp: Experiment, out_dir: Path | None = None, *, command: str = "") -> dict[str, Any]:
    started = time.time()
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(started)) + "-" + uuid.uuid4().hex[:8]
    if out_dir is None:
        out_dir = Path("results") / exp.name / run_id
    if exp.ocsf_pin is not None:
        schema_mod.verify_vendored(exp.ocsf_pin)
    schema = load_schema(exp.ocsf_config)
    specs: dict[str, GoldSpec] = load_specs(exp.specs_dir)
    problems = [p for s in specs.values() for p in lint(s, schema)]
    if problems:
        raise ValueError("spec lint failed:\n" + "\n".join(problems))
    events, inputs_meta = _load_events(exp)
    events = _sample(events, exp.max_records_per_type_per_dataset)
    mapper_specs = _with_total_budget(exp)
    mappers = [get_mapper(m) for m in mapper_specs]
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, list[Any]] = {m.name: [] for m in mappers}
    gold_rows: list[Any] = []
    unscored_types: Counter = Counter()
    gold_invalid: Counter = Counter()
    per: dict[str, dict[str, dict[str, Counter]]] = {m.name: {"dataset": defaultdict(Counter), "type": defaultdict(Counter)} for m in mappers}
    per_type_dataset: dict[str, dict[str, dict[str, Counter]]] = {m.name: defaultdict(lambda: defaultdict(Counter)) for m in mappers}
    scored = 0
    det_events: list[dict[str, Any]] = []
    det_gold: dict[str, dict[str, Any]] = {}
    det_outputs: dict[str, dict[str, Any]] = {m.name: {} for m in mappers}
    for ev in events:
        spec = specs.get(ev["type_key"])
        if spec is None:
            unscored_types[ev["type_key"]] += 1
            continue
        gold, assignments = generate(spec, ev)
        if validate_event(gold, schema):
            # DESIGN.md §5.3: invalid gold is not accepted; such records are not scored (review m5)
            gold_invalid[ev["type_key"]] += 1
            continue
        scored += 1
        if exp.detection is not None:
            det_events.append(ev)
            det_gold[ev["uid"]] = gold
        if exp.write_outputs:
            gold_rows.append({"uid": ev["uid"], "ocsf": gold})
        alternatives = spec.alternatives()
        for m in mappers:
            error = False
            try:
                pred = m.map(ev)
            except MapperError:
                pred, error = None, True
            except Exception as exc:
                from siem_bench.llm.budget import BudgetExceeded
                from siem_bench.llm.providers import LiveCallFailed

                if isinstance(exc, (BudgetExceeded, LiveCallFailed)):
                    _write_abort(out_dir, run_id, exc, mappers)
                raise
            c = mapping.score_record(ev, gold, pred, schema=schema, unscored=spec.unscored, alternatives=alternatives, error=error)
            c.update(loss.score_record(ev, spec, assignments, pred, schema))
            per[m.name]["dataset"][ev["dataset"]].update(c)
            per[m.name]["type"][ev["type_key"]].update(c)
            per_type_dataset[m.name][ev["type_key"]][ev["dataset"]].update(c)
            if exp.detection is not None:
                det_outputs[m.name][ev["uid"]] = pred
            if exp.write_outputs:
                outputs[m.name].append({"uid": ev["uid"], "ocsf": pred})
    report: dict[str, Any] = {
        "benchmark": BENCHMARK_ID,
        "siem_bench_version": __version__,
        "experiment": exp.name,
        "ocsf": {"version": schema.version, "config": schema.config, "profiles": list(schema.profiles)},
        "gold_status": exp.gold_status,
        "specs": {k: spec_fingerprint(s) for k, s in sorted(specs.items())},
        "fingerprints": {
            "mappers": {m.name: m.fingerprint() for m in mappers},
            "ocsf_schema": schema_mod.vendored_sha256(),
            "uv_lock": jsonutil.sha256_file(PROJECT_ROOT / "uv.lock") if (PROJECT_ROOT / "uv.lock").exists() else None,
        },
        "inputs": inputs_meta,
        "counts": {
            "events": len(events),
            "scored_events": scored,
            "unscored_events_by_type": dict(sorted(unscored_types.items())),
            "gold_invalid_by_type": dict(sorted(gold_invalid.items())),
            "gold_invalid_excluded": sum(gold_invalid.values()),
        },
        "bootstrap": {"resamples": exp.resamples, "seed": exp.seed, "cluster": "dataset"},
        "mappers": {},
    }
    for m in mappers:
        entry = _summaries(per[m.name]["dataset"], exp)
        entry["description"] = m.description
        if hasattr(m, "usage"):
            entry["llm"] = m.usage()
        entry["by_type"] = {}
        for t in sorted(per_type_dataset[m.name]):
            s = _summaries(per_type_dataset[m.name][t], exp)
            entry["by_type"][t] = {"records": s["records"], "metrics": s["metrics"], "ci": {"field_f1": s["ci"]["field_f1"]}, "loss_status": s["loss_status"]}
        type_f1 = [v["metrics"]["field_f1"] for v in entry["by_type"].values() if v["metrics"]["field_f1"] is not None]
        entry["metrics"]["field_f1_macro_by_type"] = round(sum(type_f1) / len(type_f1), 6) if type_f1 else None
        entry["by_dataset"] = {d: {"records": int(c["records"]), "metrics": stats.compute(c)} for d, c in sorted(per[m.name]["dataset"].items())}
        report["mappers"][m.name] = entry
    detail = None
    if exp.detection is not None:
        from siem_bench.detection import run as det_run

        report["detection"], detail = det_run.run_detection(
            exp.detection, exp.data_dir, schema, specs, det_events, det_gold, det_outputs
        )
    data = jsonutil.dumps(report, indent=1) + "\n"
    (out_dir / "report.json").write_text(data, encoding="utf-8")
    from siem_bench.report import render_markdown

    (out_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    if detail is not None:
        from siem_bench.detection import run as det_run

        (out_dir / "detection.json").write_text(jsonutil.dumps(detail, indent=1) + "\n", encoding="utf-8")
        det_run.write_review_form(out_dir / "review-gained-alerts.csv", detail, det_events)
    if exp.write_outputs:
        jsonutil.write_jsonl(out_dir / "gold.jsonl", gold_rows)
        for name, rows in outputs.items():
            jsonutil.write_jsonl(out_dir / f"outputs.{name}.jsonl", rows)
    manifest = {
        "run_id": run_id,
        "out_dir": str(out_dir),
        "report_sha256": jsonutil.sha256_bytes(data.encode()),
        "experiment": exp.raw,
        "command": command,
        "started_unix": round(started, 3),
        "finished_unix": round(time.time(), 3),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "siem_bench_version": __version__,
        "git": _git_state(),
    }
    (out_dir / "manifest.json").write_text(jsonutil.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return {**report, "_out_dir": str(out_dir)}

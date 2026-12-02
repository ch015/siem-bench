"""``siem-bench sigma-impact``: how converting your logs to OCSF changes what your Sigma rules fire on.

Inputs: a folder of Sigma rules (``.yml`` / ``.yaml``) and Windows logs in
any format ``siem_bench.inputs`` reads. The logs are converted with the
converter mapping set; then, for every record whose event type has a
mapping, each rule in scope is evaluated four ways (DESIGN.md §6.4, with the
converter in the role of G1):

==============  ============================================================
``native``      the rule with pySigma's Windows pipelines on the original
                fields (what a SIEM on raw Windows events would alert on)
``repr``        the same, but only on fields the converter places in an
                OCSF attribute (``unmapped``, dropped and unknown fields
                removed)
``converted``   the same native rule on the converted OCSF values, read
                back through the converter's field table
``ocsf``        the rule converted with pySigma-pipeline-ocsf (pinned
                commit), on the OCSF record (what an OCSF-native SIEM using
                the official pipeline would alert on)
==============  ============================================================

``lost`` = native alerts missing in ``ocsf``; ``gained`` = ``ocsf`` alerts
missing in ``native``. The three steps in between explain them:
schema (the field has no OCSF place in the mapping), value (the converter
changed the value: transform or normalisation) and pipeline (the official
pipeline reads another path or class than the converter writes, or cannot
convert the rule).

Limits: single-event rules only (correlation, aggregation and ``near``
rules are listed as excluded); log sources outside the converter's event
types are out of scope; all records are held in memory (see README for
measured sizes).
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from siem_bench import __version__
from siem_bench.convert import converter as cv
from siem_bench.detection import impact
from siem_bench.detection import rules as rules_mod
from siem_bench.detection.rules import RulesError, load_rule_files
from siem_bench.detection import run as det_run
from siem_bench.detection.tiers import ALL_STATUSES, SCOPE_FILE
from siem_bench.inputs import windows as win
from siem_bench.ocsf.schema import OCSF_VERSION, load_schema
from siem_bench.userreport import render_html, render_markdown

SET_LABELS = {"native": "native", "gold_star_repr": "repr", "gold_star": "converted", "gold": "ocsf"}
FAIL_ON = ("lost", "gained", "changed", "not-converted")
EXAMPLES = 5


@dataclass
class ImpactOptions:
    rules_dir: Path
    logs: list[str]
    out_dir: Path
    fmt: str = "auto"
    statuses: list[str] | None = None
    max_events: int | None = None


def run_sigma_impact(opts: ImpactOptions) -> dict[str, Any]:
    t0 = time.monotonic()
    schema = load_schema("C1")
    files = load_rule_files(opts.rules_dir)
    scope = rules_mod.Scope.load(SCOPE_FILE)
    statuses = [s.lower() for s in (opts.statuses or ALL_STATUSES)]
    sel = rules_mod.select_rules(files, scope, statuses)
    conv = cv.Converter(schema, validate=False)
    stats = win.ReadStats()
    events: list[dict[str, Any]] = []
    ocsf: dict[str, dict[str, Any]] = {}
    unsupported: Counter = Counter()
    seen_uid: Counter = Counter()
    for ev in win.iter_events(opts.logs, opts.fmt, stats):
        if opts.max_events is not None and len(events) >= opts.max_events:
            break
        seen_uid[ev["uid"]] += 1
        if seen_uid[ev["uid"]] > 1:
            ev["uid"] = f"{ev['uid']}#{seen_uid[ev['uid']]}"
        res = conv.convert(ev)
        if res.skip:  # review K1: ECS-only Elastic documents carry none of the event's fields
            stats.error(res.skip, ev["uid"], "Winlogbeat/Elastic document without winlog.event_data (ECS fields only)")
            continue
        if not res.supported:
            unsupported[ev["type_key"]] += 1
            continue
        events.append(ev)
        ocsf[ev["uid"]] = res.record
    t_read = time.monotonic()
    classes = sorted({s.doc.class_uid for s in conv.specs.values()})
    prep = impact.prepare(sel, schema, classes)
    rule_types = {r.rule_id: frozenset(scope.types_for(r.category, r.service)) for r in sel.rules}
    summary, detail = impact.compute(prep, impact.DetectionInput(events=events, gold=ocsf, outputs={}, specs=conv.specs, rule_types=rule_types))
    t_eval = time.monotonic()
    type_counts = Counter(e["type_key"] for e in events)
    _explain_unknown(detail, prep, events, ocsf, conv.specs)
    report = _build(opts, sel, prep, summary, detail, rule_types, type_counts, unsupported, stats, files,
                    {e["uid"]: e for e in events})
    report["timing"] = {"read_convert_s": round(t_read - t0, 2), "evaluate_s": round(t_eval - t_read, 2), "total_s": round(t_eval - t0, 2),
                        "records": len(events), "rules_evaluated": summary["rules_evaluated"]}
    return report


def _rule_fields(pr: impact.PreparedRule) -> list[str]:
    out: dict[str, None] = {}
    for c in pr.native.values():
        for f in c.fields:
            if f not in ("EventID", "Channel"):
                out.setdefault(f, None)
    return list(out)


def _explain_unknown(detail: dict[str, Any], prep: impact.Prepared, events: list[dict[str, Any]], ocsf: dict[str, dict[str, Any]],
                     specs: dict[str, Any]) -> None:
    """Review m7: when single-field substitution finds no cause, name the rule fields that changed in that step.

    Only the sigma-impact report gets this (the v0.2 benchmark output stays as it was): rows without causes
    get ``changed_fields``, which _causes turns into a ``multiple: A + B`` label.
    """
    from siem_bench.detection import evaluator as ev
    from siem_bench.detection import pipelines as pl

    by_uid = {e["uid"]: e for e in events}
    by_rule = {p.rule.rule_id: p for p in prep.rules}
    tables: dict[str, Any] = {}

    def views(e: dict[str, Any]) -> tuple[Any, Any, Any]:
        t = tables.setdefault(e["type_key"], pl.G1Table(specs[e["type_key"]]))
        nat = ev.NativeAccessor(e)
        return nat, impact.ReprAccessor(nat, t), ev.MappedAccessor(ocsf[e["uid"]], t)

    def norm(vals: list[Any]) -> list[str]:
        return sorted(ev.as_text(v) for v in vals)

    for key, step in (("delta_schema_lost", 0), ("lost", 1), ("gained", 1)):
        rows = detail["delta_schema_lost"] if key == "delta_schema_lost" else detail["delta_g1_value"][key]
        for row in rows:
            if row.get("causes") or row["rule"] not in by_rule:
                continue
            nat, rep_, conv_ = views(by_uid[row["uid"]])
            before, after = (nat, rep_) if step == 0 else (rep_, conv_)
            row["changed_fields"] = sorted(f for f in _rule_fields(by_rule[row["rule"]]) if norm(before.get(f)) != norm(after.get(f)))


def _causes(rows: list[dict[str, Any]], key: str) -> dict[str, Counter]:
    out: dict[str, Counter] = defaultdict(Counter)
    for row in rows:
        cs = row.get("causes") or []
        if not cs:
            changed = row.get("changed_fields")
            out[row["rule"]]["multiple: " + " + ".join(changed) if changed else "multiple_or_unknown"] += 1
        for c in cs:
            if isinstance(c, str):
                label = c
            else:
                label = f"{c.get('src') or c.get('field')} ({c.get(key) or c.get('judgment') or c.get('label')})"
            out[row["rule"]][label] += 1
    return out


def _build(opts: ImpactOptions, sel: rules_mod.Selection, prep: impact.Prepared, summary: dict[str, Any], detail: dict[str, Any],
           rule_types: dict[str, frozenset[str]], type_counts: Counter, unsupported: Counter, stats: win.ReadStats,
           files: list[rules_mod.RuleFile], by_uid: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    alerts = {k: Counter(r for r, _ in v) for k, v in detail["alerts"].items()}
    sets = {k: {tuple(x) for x in v} for k, v in detail["alerts"].items()}
    lost_pairs = sets["native"] - sets["gold"]
    gained_pairs = sets["gold"] - sets["native"]
    lost = Counter(r for r, _ in lost_pairs)
    gained = Counter(r for r, _ in gained_pairs)
    schema_c = _causes(detail["delta_schema_lost"], "judgment")
    value_lost_c = _causes(detail["delta_g1_value"]["lost"], "label")
    value_gained_c = _causes(detail["delta_g1_value"]["gained"], "label")
    pipe_c = _causes(detail["delta_pipeline_lost"], "")
    pipe_gained = Counter(r for r, _ in detail["gained"]["delta_pipeline"])
    rules = []
    for p in prep.rules:
        r = p.rule
        rid = r.rule_id
        types = sorted(rule_types.get(rid, ()))
        n_events = sum(type_counts.get(t, 0) for t in types)
        row: dict[str, Any] = {
            "id": rid, "sigma_id": rid.split("@", 1)[0], "title": r.title, "path": r.rel_path, "level": r.level, "status": r.status,
            "logsource": r.category or f"service:{r.service}", "event_types": types, "records_of_these_types": n_events,
        }
        if not p.included:
            row["result"] = f"not evaluated ({p.reason})"
            rules.append(row)
            continue
        row.update({SET_LABELS[k]: alerts[k].get(rid, 0) for k in SET_LABELS})
        row["lost"] = lost.get(rid, 0)
        row["gained"] = gained.get(rid, 0)
        # review m7: where to look (input label:record, the event's EventRecordID), up to EXAMPLES per rule
        for kind, pairs in (("lost_examples", lost_pairs), ("gained_examples", gained_pairs)):
            uids = sorted(u for x, u in pairs if x == rid)[:EXAMPLES]
            if uids:
                row[kind] = [_example(u, (by_uid or {}).get(u)) for u in uids]
        ocsf_ok = p.ocsf.conv.ok
        row["ocsf_conversion"] = "ok" if ocsf_ok and not p.ocsf.invalid_type_uids else (
            f"invalid type_uid {p.ocsf.invalid_type_uids}" if ocsf_ok else f"not converted: {p.ocsf.conv.reason}")
        causes: dict[str, dict[str, int]] = {}
        for name, src in (("schema_lost", schema_c), ("value_lost", value_lost_c), ("value_gained", value_gained_c), ("pipeline_lost", pipe_c)):
            if rid in src:
                causes[name] = dict(src[rid].most_common(8))
        if pipe_gained.get(rid):
            causes["pipeline_gained"] = {"alerts": pipe_gained[rid]}
        row["causes"] = causes
        if row["lost"] and row["gained"]:
            row["result"] = "changed"
        elif row["lost"]:
            row["result"] = "lost" if row["ocsf"] else "lost (all)"
        elif row["gained"]:
            row["result"] = "gained"
        elif row["native"]:
            row["result"] = "same"
        elif not ocsf_ok:
            row["result"] = "no alerts (OCSF conversion failed)"
        elif n_events == 0:
            row["result"] = "no records of its event types"
        else:
            row["result"] = "no alerts"
        rules.append(row)
    rules.sort(key=lambda x: (-(x.get("lost", 0) + x.get("gained", 0)), -x.get("native", 0), x["title"]))
    result_counts = Counter(r["result"].split(" (")[0] if r["result"].startswith("not evaluated") else r["result"] for r in rules)
    return {
        "tool": {"name": "siem-bench", "version": __version__, "command": "sigma-impact"},
        "ocsf": {"version": OCSF_VERSION, "pipeline": "pySigma-pipeline-ocsf", "pipeline_commit": det_run._ocsf_pipeline_commit(),
                 "packages": det_run._versions()},
        "rules_input": {"files": len(files), "selected": len(sel.rules), "excluded": sel.excluded, "excluded_paths": sel.excluded_paths,
                        "statuses": opts.statuses or ALL_STATUSES, "duplicate_ids": sel.duplicate_ids},
        "logs_input": {**stats.summary(), "records_evaluated": sum(type_counts.values()), "records_by_type": dict(sorted(type_counts.items())),
                       "records_without_mapping": dict(sorted(unsupported.items()))},
        "summary": {
            "rules_evaluated": summary["rules_evaluated"],
            "alerts": {SET_LABELS[k]: v for k, v in summary["alerts"].items()},
            "rules_fired": {SET_LABELS[k]: v for k, v in summary["rules_fired"].items()},
            "lost": len(lost_pairs),
            "gained": len(gained_pairs),
            "rules_with_lost": len(lost),
            "rules_with_gained": len(gained),
            "steps": {"schema": summary["delta_schema"], "value": summary["delta_g1_value"], "pipeline": summary["delta_pipeline"]},
            "rule_preservation": summary["rule_preservation"].get("gold"),
            "ocsf_conversion": prep.convertibility,
            "predicate_errors": summary["predicate_errors"],
            "results": dict(sorted(result_counts.items())),
        },
        "attribution": summary["attribution"],
        "rules": rules,
    }


def _example(uid: str, e: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {"record": uid}
    if e is not None:
        out["event_record_id"] = e["System"].get("EventRecordID")
        out["type"] = e["type_key"]
    return out


def emptiness(report: dict[str, Any]) -> str | None:
    """Review m6: a run that evaluated nothing must not pass a CI gate."""
    if report["summary"]["rules_evaluated"] == 0:
        return "no rule was evaluated (no single-event rule with a supported Windows log source in --rules)"
    if report["logs_input"]["records_evaluated"] == 0:
        return "no record was evaluated (no record of a supported event type with its fields in --logs)"
    return None


def exit_code(report: dict[str, Any], fail_on: list[str]) -> int:
    s = report["summary"]
    empty = emptiness(report)
    if empty:
        report["exit"] = {"fail_on": fail_on, "failed": ["nothing evaluated"], "code": 2, "message": empty}
        return 2
    failed = []
    if "lost" in fail_on and s["lost"]:
        failed.append("lost")
    if "gained" in fail_on and s["gained"]:
        failed.append("gained")
    if "changed" in fail_on and (s["lost"] or s["gained"]):
        failed.append("changed")
    if "not-converted" in fail_on and any(r.get("ocsf_conversion", "ok") != "ok" for r in report["rules"] if "ocsf_conversion" in r):
        failed.append("not-converted")
    report["exit"] = {"fail_on": fail_on, "failed": failed, "code": 1 if failed else 0}
    return 1 if failed else 0


def _fmt_causes(c: dict[str, dict[str, int]]) -> str:
    parts = []
    for k, v in c.items():
        parts.append(f"{k}: " + ", ".join(f"{a} ×{n}" for a, n in v.items()))
    return "; ".join(parts)


def blocks(r: dict[str, Any]) -> list[tuple[Any, ...]]:
    s = r["summary"]
    li = r["logs_input"]
    b: list[tuple[Any, ...]] = []
    if r.get("exit", {}).get("message"):
        b.append(("note", f"Nothing was compared: {r['exit']['message']}. Exit code 2."))
    if r["rules_input"].get("duplicate_ids"):
        b.append(("note", "Several rules share a Sigma id; they are reported separately as <id>@<path>: "
                  + "; ".join(f"{k}: {', '.join(v)}" for k, v in r["rules_input"]["duplicate_ids"].items())))
    if r["logs_input"]["skip_reasons"].get("no_event_data"):
        b.append(("note", f"{r['logs_input']['skip_reasons']['no_event_data']} Winlogbeat/Elastic documents had no winlog.event_data "
                  "(ECS fields only) and were not evaluated."))
    b.append(("h2", "Summary"))
    b.append(("kv", [
        ("Rule files", r["rules_input"]["files"]),
        ("Rules evaluated (single-event, log source in scope)", s["rules_evaluated"]),
        ("Rules not evaluated", ", ".join(f"{k} {v}" for k, v in r["rules_input"]["excluded"].items()) or "0"),
        ("Records evaluated", li["records_evaluated"]),
        ("Records without a mapping (not evaluated)", sum(li["records_without_mapping"].values())),
        ("Alerts on original fields (native)", s["alerts"]["native"]),
        ("Alerts on OCSF (pySigma-pipeline-ocsf)", s["alerts"]["ocsf"]),
        ("Lost (native, not OCSF)", f"{s['lost']} alerts in {s['rules_with_lost']} rules"),
        ("Gained (OCSF, not native)", f"{s['gained']} alerts in {s['rules_with_gained']} rules"),
        ("Rules that fired on native and still fire on OCSF", "n/a" if s["rule_preservation"] is None else f"{s['rule_preservation'] * 100:.1f}%"),
        ("Rules the OCSF pipeline converts cleanly", "n/a" if s["ocsf_conversion"]["rule_convertibility"] is None else f"{s['ocsf_conversion']['rule_convertibility'] * 100:.1f}%"),
        ("Exit code", f"{r['exit']['code']} (fail-on: {', '.join(r['exit']['fail_on']) or 'none'}; failed: {', '.join(r['exit']['failed']) or 'none'})" if r.get("exit") else "0"),
    ]))
    b.append(("h2", "Where alerts change"))
    b.append(("p", "Each step evaluates the same rules on the same records. schema: the field has no OCSF attribute in the mapping. "
                   "value: the converter changed the value (type conversion, '-' to empty, path split). "
                   "pipeline: pySigma-pipeline-ocsf reads another class or path than the converter writes."))
    st = s["steps"]
    b.append(("table", ["Step", "Lost", "Gained"], [
        ["native → repr (schema)", st["schema"]["lost"], st["schema"]["gained"]],
        ["repr → converted (value)", st["value"]["lost"], st["value"]["gained"]],
        ["converted → ocsf (pipeline)", st["pipeline"]["lost"], st["pipeline"]["gained"]],
    ]))
    att = r["attribution"]
    for key, title in (("delta_schema_lost", "Schema causes (lost)"), ("delta_g1_value_lost", "Value causes (lost)"),
                       ("delta_g1_value_gained", "Value causes (gained)"), ("delta_pipeline_lost", "Pipeline causes (lost, candidates)")):
        if att.get(key):
            b.append(("h3", title))
            b.append(("table", ["Event type, field or cause", "Alerts"], [[k, v] for k, v in att[key].items()]))
    changed = [x for x in r["rules"] if x.get("lost") or x.get("gained")]
    b.append(("h2", f"Rules whose alerts change ({len(changed)})"))
    b.append(("table", ["Rule", "Log source", "native", "ocsf", "lost", "gained", "Causes", "Example records (input:record, EventRecordID)"],
              [[x["title"], x["logsource"], x["native"], x["ocsf"], x["lost"], x["gained"], _fmt_causes(x["causes"]),
                ", ".join(f"{e['record']} ({e.get('event_record_id')})" for e in (x.get("lost_examples") or x.get("gained_examples") or []))]
               for x in changed[:300]]))
    same = [x for x in r["rules"] if x.get("result") == "same"]
    b.append(("h2", f"Rules that fire the same on both ({len(same)})"))
    b.append(("table", ["Rule", "Log source", "Alerts"], [[x["title"], x["logsource"], x["native"]] for x in same[:300]]))
    nc = [x for x in r["rules"] if x.get("ocsf_conversion") not in (None, "ok")]
    b.append(("h2", f"Rules pySigma-pipeline-ocsf cannot convert cleanly ({len(nc)})"))
    b.append(("table", ["Rule", "Log source", "Conversion"], [[x["title"], x["logsource"], x["ocsf_conversion"]] for x in nc[:300]]))
    b.append(("h2", "Rule results"))
    b.append(("table", ["Result", "Rules"], [[k, v] for k, v in s["results"].items()]))
    b.append(("h2", "Records by event type"))
    b.append(("table", ["Event type", "Records"], [[k, v] for k, v in li["records_by_type"].items()]
              + [[f"{k} (no mapping)", v] for k, v in li["records_without_mapping"].items()]))
    return b


def sarif(r: dict[str, Any], rules_dir: Path) -> dict[str, Any]:
    """SARIF 2.1.0: one result per rule whose alerts change or that the OCSF pipeline cannot convert."""
    descriptors = []
    results = []
    for x in r["rules"]:
        if "native" not in x:
            continue
        msgs = []
        level = None
        if x["lost"]:
            msgs.append(f"{x['lost']} alert(s) on the original fields are lost on OCSF")
            level = "warning"
        if x["gained"]:
            msgs.append(f"{x['gained']} alert(s) appear only on OCSF")
            level = level or "note"
        if x["ocsf_conversion"] != "ok":
            msgs.append(f"pySigma-pipeline-ocsf: {x['ocsf_conversion']}")
            level = level or "note"
        if not msgs:
            continue
        if x["causes"]:
            msgs.append("causes: " + _fmt_causes(x["causes"]))
        descriptors.append({"id": x["id"], "name": x["title"], "shortDescription": {"text": x["title"]}})
        results.append({
            "ruleId": x["id"],
            "level": level,
            "message": {"text": f"{x['title']}: " + "; ".join(msgs)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": x["path"], "uriBaseId": "RULES"}}}],
            "properties": {"native": x["native"], "ocsf": x["ocsf"], "lost": x["lost"], "gained": x["gained"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "siem-bench sigma-impact", "version": r["tool"]["version"],
                                "informationUri": "https://github.com/ch015/siem-bench", "rules": descriptors}},
            "originalUriBaseIds": {"RULES": {"description": {"text": f"the --rules folder ({rules_dir.name})"}}},
            "results": results,
        }],
    }


def write_reports(out_dir: Path, report: dict[str, Any], rules_dir: Path, with_sarif: bool) -> None:
    import json

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sigma-impact.json").write_text(json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    sub = f"siem-bench {report['tool']['version']} · OCSF {report['ocsf']['version']} · pySigma-pipeline-ocsf {str(report['ocsf']['pipeline_commit'])[:12]}"
    bl = blocks(report)
    (out_dir / "sigma-impact.md").write_text(render_markdown("siem-bench sigma-impact report", sub, bl), encoding="utf-8")
    (out_dir / "sigma-impact.html").write_text(render_html("siem-bench sigma-impact report", sub, bl), encoding="utf-8")
    if with_sarif:
        (out_dir / "sigma-impact.sarif").write_text(json.dumps(sarif(report, rules_dir), indent=1) + "\n", encoding="utf-8")

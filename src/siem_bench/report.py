"""Markdown rendering of report.json."""

from __future__ import annotations

from typing import Any

MAIN = [
    ("field_f1", "Field F1 (path+value)"),
    ("field_precision", "Field precision"),
    ("field_recall", "Field recall"),
    ("structural_f1", "Structural F1 (path only)"),
    ("class_accuracy", "Class accuracy"),
    ("activity_accuracy", "Activity accuracy"),
    ("schema_validity_rate", "Schema validity"),
    ("hallucinated_attribute_rate", "Hallucinated attribute rate"),
    ("unsupported_value_rate", "Unsupported value rate"),
    ("source_field_coverage", "Source field coverage"),
    ("queryable_coverage", "Queryable coverage"),
    ("weighted_retention", "Weighted retention"),
    ("critical_field_loss_rate", "Critical field loss (tier-1, provisional)"),
    ("no_output_rate", "No-output rate"),
]


def _fmt(v: Any) -> str:
    return "–" if v is None else f"{v:.3f}"


def _ci(ci: dict[str, Any] | None) -> str:
    if not ci:
        return ""
    if ci.get("ci95"):
        lo, hi = ci["ci95"]
        flag = f" ({ci['flag']})" if ci.get("flag") else ""
        return f"[{lo:.3f}, {hi:.3f}]{flag}"
    return f"n/a ({ci.get('flag') or 'no data'}, {ci.get('clusters')} clusters)"


def render_markdown(report: dict[str, Any]) -> str:
    names = list(report["mappers"])
    lines = [
        f"# siem-bench report: {report['experiment']}",
        "",
        f"- benchmark: `{report['benchmark']}` (siem-bench {report['siem_bench_version']})",
        f"- OCSF {report['ocsf']['version']}, configuration {report['ocsf']['config']}",
        f"- gold status: **{report['gold_status']}**"
        + (" (generated from G1 specs, not human-reviewed)" if report["gold_status"] == "silver" else ""),
        f"- events: {report['counts']['events']}, scored: {report['counts']['scored_events']}",
        f"- bootstrap: {report['bootstrap']['resamples']} resamples by {report['bootstrap']['cluster']}, seed {report['bootstrap']['seed']}",
        "",
        "## Overall",
        "",
        "| metric | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for key, label in MAIN:
        cells = []
        for n in names:
            m = report["mappers"][n]
            cell = _fmt(m["metrics"].get(key))
            if key in m["ci"]:
                cell += " " + _ci(m["ci"][key])
            cells.append(cell)
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines += ["", "## Loss status (field counts)", "", "| status | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for s in ("queryable", "unmapped", "raw_only", "misplaced", "lost", "unspecified"):
        lines.append(f"| {s} | " + " | ".join(str(report["mappers"][n]["loss_status"].get(s, 0)) for n in names) + " |")
    lines += ["", "## Field F1 by event type", "", "| type | records | " + " | ".join(names) + " |", "|---|---|" + "---|" * len(names)]
    types = sorted({t for n in names for t in report["mappers"][n]["by_type"]})
    for t in types:
        rec = next(report["mappers"][n]["by_type"][t]["records"] for n in names if t in report["mappers"][n]["by_type"])
        cells = [_fmt(report["mappers"][n]["by_type"].get(t, {}).get("metrics", {}).get("field_f1")) for n in names]
        lines.append(f"| {t} | {rec} | " + " | ".join(cells) + " |")
    unscored = report["counts"]["unscored_events_by_type"]
    if unscored:
        lines += ["", "## Events without a G1 spec (not scored)", ""]
        lines += [f"- {t}: {n}" for t, n in sorted(unscored.items(), key=lambda kv: (-kv[1], kv[0]))[:15]]
    if any(report["counts"]["gold_invalid_by_type"].values()):
        lines += ["", "## WARNING: gold records failing schema validation", ""]
        lines += [f"- {t}: {n}" for t, n in report["counts"]["gold_invalid_by_type"].items()]
    llm = {n: report["mappers"][n]["llm"] for n in names if report["mappers"][n].get("llm")}
    if llm:
        lines += ["", "## LLM mappers", ""]
        for n, u in llm.items():
            synthetic = u.get("synthetic_records")
            tag = " **(replay of SYNTHETIC fixtures: not a model result)**" if synthetic else ""
            lines.append(
                f"- `{n}`: provider {u.get('provider')}{tag}; calls answered {u.get('hits', u.get('budget', {}).get('calls'))}, "
                f"missing {u.get('misses', 0)}, failures {u.get('failures') or {}}"
            )
            if u.get("budget"):
                b = u["budget"]
                lines.append(f"  - spend: {b['calls']} calls, {b['input_tokens']} in / {b['output_tokens']} out tokens, ${b['usd']:.4f} (caps {b['caps']})")
    det = report.get("detection")
    if det:
        lines += _detection_md(det)
    lines += [
        "",
        "## Notes",
        "",
        "- Tiers (and so weighted retention and critical field loss) are hand-assigned and provisional in v0.1.",
        "- `rule-ref` and the G1 specs were written by the same author; see DESIGN.md §11.",
        "",
    ]
    return "\n".join(lines)


def _rate(d: dict[str, Any]) -> str:
    lr = "–" if d.get("lost_rate") is None else f"{d['lost_rate']:.3f}"
    gr = "–" if d.get("gained_rate") is None else f"{d['gained_rate']:.3f}"
    return f"{d['lost']} ({lr}) | {d['gained']} ({gr})"


def _detection_md(det: dict[str, Any]) -> list[str]:
    r = det["rules"]
    src = f"{r.get('repo', r.get('dir'))} {r.get('release', '')} {str(r.get('commit', ''))[:12]}".strip()
    sel = det["selection"]
    conv = det["convertibility"]
    a = det["alerts"]
    lines = [
        "",
        "## Detection impact (Sigma)",
        "",
        f"- rules: {src}; {sel['candidates']} files, {sel['selected']} selected, {det['rules_evaluated']} evaluated; excluded {sel['excluded']}",
        f"- records: {det['records']} ({det['records_by_type']})",
        f"- OCSF pipeline: {conv['ocsf_pipeline']}; rule convertibility {_fmt(conv['rule_convertibility'])}",
        f"- alerts: native {a['native']}, gold*repr {a['gold_star_repr']}, gold* {a['gold_star']}, gold {a['gold']}; rules fired: {det['rules_fired']}",
    ]
    if det.get("predicate_errors"):
        lines.append(f"- **WARNING: rule predicates raised exceptions (counted as non-matches): {det['predicate_errors']}**")
    lines += [
        "",
        "| decomposition | Lost (rate) | Gained (rate) |",
        "|---|---|---|",
        f"| Δ_schema (native → gold*repr: field has no OCSF place in G1) | {_rate(det['delta_schema'])} |",
        f"| Δ_g1_value (gold*repr → gold*: G1 changed the value) | {_rate(det['delta_g1_value'])} |",
        f"| Δ_pipeline (gold* → gold) | {_rate(det['delta_pipeline'])} |",
    ]
    for n, m in det["mappers"].items():
        lines.append(f"| Δ_mapper {n} (gold → mapper) | {_rate(m['delta_mapper'])} |")
    lines += ["", "| set | rule-level preservation vs native |", "|---|---|"]
    lines.append(f"| gold*repr | {_fmt(det['rule_preservation']['gold_star_repr'])} |")
    lines.append(f"| gold* | {_fmt(det['rule_preservation']['gold_star'])} |")
    lines.append(f"| gold | {_fmt(det['rule_preservation']['gold'])} |")
    for n, m in det["mappers"].items():
        lines.append(f"| {n} | {_fmt(m['rule_preservation'])} |")
    at = det["attribution"]
    for title, d in (("Δ_schema lost: causes", at["delta_schema_lost"]), ("Δ_g1_value lost: causes", at["delta_g1_value_lost"]),
                     ("Δ_g1_value gained: causes", at["delta_g1_value_gained"]), ("Δ_pipeline lost: causes (candidates)", at["delta_pipeline_lost"])):
        if d:
            lines += ["", f"### {title}", ""] + [f"- {k}: {v}" for k, v in list(d.items())[:12]]
    for n, m in det["mappers"].items():
        if m["attribution_lost"]:
            lines += ["", f"### Δ_mapper lost ({n}): causes", ""] + [f"- {k}: {v}" for k, v in list(m["attribution_lost"].items())[:12]]
    lines += ["", "Gained alerts are listed in `review-gained-alerts.csv` for human review (status: pending)."]
    return lines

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
    lines += [
        "",
        "## Notes",
        "",
        "- Tiers (and so weighted retention and critical field loss) are hand-assigned and provisional in v0.1.",
        "- `rule-ref` and the G1 specs were written by the same author; see DESIGN.md §11.",
        "",
    ]
    return "\n".join(lines)

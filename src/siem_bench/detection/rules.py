"""Sigma rule sources, scope and selection (DESIGN.md §8.2).

A rule source is either a directory of ``.yml`` files (synthetic rules for
tests and the offline sample) or a pinned SigmaHQ commit described by
``specs/sigma/sigmahq.yaml`` and fetched by ``siem-bench fetch-sigma``.

Selection filters, applied in this order, each counted by reason:

1. ``parse_error``: pySigma cannot parse the file,
2. ``correlation``: correlation rule (not single-event),
3. ``out_of_scope_logsource``: logsource not served by any event type with
   a G1 spec (``specs/sigma/logsources.yaml``),
4. ``out_of_scope_eventid``: a service rule (e.g. ``service: security``)
   whose ``EventID`` values do not include any covered event ID,
5. ``status``: status not in the experiment's list (default stable, test),
6. ``not_single_event``: ``timeframe`` set or an aggregation / ``near`` in
   the condition (old Sigma syntax),
7. evaluator limits are counted later, at conversion (``unsupported``).
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from sigma.rule import SigmaRule

from siem_bench import jsonutil


@dataclass(frozen=True)
class RuleFile:
    rel_path: str
    text: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()


@dataclass
class Scope:
    categories: dict[str, list[str]]
    services: dict[str, list[str]]

    @classmethod
    def load(cls, path: str | Path) -> Scope:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        return cls(categories=dict(raw.get("categories") or {}), services=dict(raw.get("services") or {}))

    def types_for(self, category: str | None, service: str | None) -> list[str]:
        if category:
            return list(self.categories.get(category, []))
        if service:
            return list(self.services.get(service, []))
        return []


@dataclass
class SelectedRule:
    rel_path: str
    rule_id: str
    title: str
    status: str
    level: str | None
    category: str | None
    service: str | None
    text: str
    tags: list[str] = field(default_factory=list)
    modifiers: list[str] = field(default_factory=list)


@dataclass
class Selection:
    rules: list[SelectedRule]
    excluded: dict[str, int]
    excluded_paths: dict[str, list[str]]
    in_scope_modifier_rules: dict[str, int]
    candidates: int
    # review K2: Sigma ids used by more than one selected rule -> their files. Such rules get the key
    # "<id>@<path>" so their alerts are never merged; unique ids keep the plain id.
    duplicate_ids: dict[str, list[str]] = field(default_factory=dict)


def load_rule_dir(directory: str | Path, subdirs: list[str] | None = None) -> list[RuleFile]:
    base = Path(directory)
    roots = [base / s for s in subdirs] if subdirs else [base]
    out = []
    for root in roots:
        for p in sorted(root.rglob("*.yml")):
            out.append(RuleFile(rel_path=p.relative_to(base).as_posix(), text=p.read_text(encoding="utf-8")))
    return sorted(out, key=lambda r: r.rel_path)


class RulesError(Exception):
    """The rules folder is missing or holds no rule files (exit code 2)."""


def load_rule_files(directory: str | Path) -> list[RuleFile]:
    base = Path(directory)
    if not base.is_dir():
        raise RulesError(f"{base}: not a directory of Sigma rules")
    out = []
    for p in sorted(list(base.rglob("*.yml")) + list(base.rglob("*.yaml"))):
        if p.is_file() and not any(part.startswith(".") for part in p.relative_to(base).parts):
            out.append(RuleFile(rel_path=p.relative_to(base).as_posix(), text=p.read_text(encoding="utf-8", errors="replace")))
    if not out:
        raise RulesError(f"{base}: no .yml/.yaml files found")
    return out


def _modifiers(rule: SigmaRule) -> set[str]:
    names: set[str] = set()

    def walk(x: Any) -> None:
        if hasattr(x, "detection_items"):
            for i in x.detection_items:
                walk(i)
        else:
            for m in getattr(x, "modifiers", []):
                names.add(m.__name__.removeprefix("Sigma").removesuffix("Modifier").lower())

    for d in rule.detection.detections.values():
        walk(d)
    return names


def _event_ids(rule: SigmaRule) -> set[int]:
    ids: set[int] = set()

    def walk(x: Any) -> None:
        if hasattr(x, "detection_items"):
            for i in x.detection_items:
                walk(i)
        elif getattr(x, "field", None) == "EventID":
            for v in x.value:
                n = getattr(v, "number", None)
                if n is not None:
                    ids.add(int(n))

    for d in rule.detection.detections.values():
        walk(d)
    return ids


def _type_event_id(type_key: str) -> int | None:
    try:
        return int(type_key.split(":", 1)[1])
    except (IndexError, ValueError):
        return None


def select_rules(files: list[RuleFile], scope: Scope, statuses: list[str]) -> Selection:
    excluded: Counter = Counter()
    excluded_paths: dict[str, list[str]] = {}
    mod_rules: Counter = Counter()
    selected: list[SelectedRule] = []

    def drop(reason: str, path: str) -> None:
        excluded[reason] += 1
        excluded_paths.setdefault(reason, []).append(path)

    for f in files:
        try:
            raw = yaml.safe_load(f.text)
            if not isinstance(raw, dict):
                raise ValueError("not a mapping")
            if "correlation" in raw:
                drop("correlation", f.rel_path)
                continue
            rule = SigmaRule.from_yaml(f.text)
        except Exception:  # noqa: BLE001 - any parse failure is counted, not fatal
            drop("parse_error", f.rel_path)
            continue
        ls = rule.logsource
        types = scope.types_for(ls.category, ls.service)
        if ls.product not in (None, "windows") or not types:
            drop("out_of_scope_logsource", f.rel_path)
            continue
        if ls.service and not ls.category:
            covered = {_type_event_id(t) for t in types}
            if not (_event_ids(rule) & covered):
                drop("out_of_scope_eventid", f.rel_path)
                continue
        mods = _modifiers(rule)
        for m in mods:
            mod_rules[m] += 1
        status = str(rule.status.name).lower() if rule.status else "none"
        if status not in statuses:
            drop("status", f.rel_path)
            continue
        det = raw.get("detection") or {}
        conds = det.get("condition", "")
        cond = " ".join(str(c) for c in (conds if isinstance(conds, list) else [conds]))
        if det.get("timeframe") or "|" in cond or re.search(r"\bnear\b", cond):
            drop("not_single_event", f.rel_path)
            continue
        selected.append(
            SelectedRule(
                rel_path=f.rel_path,
                rule_id=str(rule.id) if rule.id else f.rel_path,
                title=rule.title,
                status=status,
                level=str(rule.level.name).lower() if rule.level else None,
                category=ls.category,
                service=ls.service,
                text=f.text,
                tags=[str(t) for t in rule.tags],
                modifiers=sorted(mods),
            )
        )
    counts = Counter(r.rule_id for r in selected)
    dups: dict[str, list[str]] = {}
    for r in selected:
        if counts[r.rule_id] > 1:
            dups.setdefault(r.rule_id, []).append(r.rel_path)
            r.rule_id = f"{r.rule_id}@{r.rel_path}"
    return Selection(
        rules=selected,
        excluded=dict(sorted(excluded.items())),
        excluded_paths={k: sorted(v) for k, v in sorted(excluded_paths.items())},
        in_scope_modifier_rules=dict(sorted(mod_rules.items(), key=lambda kv: (-kv[1], kv[0]))),
        candidates=len(files),
        duplicate_ids={k: sorted(v) for k, v in sorted(dups.items())},
    )


# --- pinned SigmaHQ source -----------------------------------------------------


@dataclass
class SigmaSource:
    id: str
    repo: str
    release: str
    commit: str
    license: str
    archive_url: str
    subdirs: list[str]
    manifest: dict[str, str]  # rel_path -> sha256
    path: Path

    @property
    def local_dir_name(self) -> str:
        return f"sigma-{self.commit[:12]}"

    def local_dir(self, data_dir: Path) -> Path:
        return Path(data_dir) / "sigma" / self.local_dir_name


def load_source(path: str | Path) -> SigmaSource:
    path = Path(path).resolve()
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    manifest_path = (path.parent / raw["manifest"]).resolve()
    doc = jsonutil.load_json(manifest_path)
    if doc.get("commit") != raw["commit"]:
        raise ValueError(f"{manifest_path.name}: commit {doc.get('commit')} != {raw['commit']}")
    return SigmaSource(
        id=raw["id"],
        repo=raw["repo"],
        release=raw["release"],
        commit=raw["commit"],
        license=raw["license"],
        archive_url=raw["archive_url"].format(commit=raw["commit"]),
        subdirs=list(raw.get("subdirs") or ["rules/windows"]),
        manifest=dict(doc["files"]),
        path=path,
    )


def load_source_rules(src: SigmaSource, data_dir: Path) -> list[RuleFile]:
    """Read the fetched rules and verify each against the manifest (fails if any is missing or changed)."""
    base = src.local_dir(data_dir)
    out = []
    bad = []
    for rel, sha in sorted(src.manifest.items()):
        p = base / rel
        if not p.is_file():
            bad.append(f"missing {rel}")
            continue
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            bad.append(f"sha256 mismatch {rel}")
            continue
        out.append(RuleFile(rel_path=rel, text=data.decode("utf-8")))
    if bad:
        raise FileNotFoundError(
            f"{len(bad)} Sigma rule file(s) not verified under {base} (run `siem-bench fetch-sigma`): " + "; ".join(bad[:5])
        )
    return out

"""Evaluate a pySigma condition tree against one record (DESIGN.md §8.2).

pySigma parses a rule and applies processing pipelines; the result is a
tree of ``ConditionAND`` / ``ConditionOR`` / ``ConditionNOT`` nodes over
``ConditionFieldEqualsValueExpression`` (field = value) and
``ConditionValueExpression`` (keyword) leaves. This module compiles such a
tree into a Python predicate over an *accessor*, an object that returns
the list of values stored under a field name for one record. No SIEM
backend is involved, so backend conversion bugs stay out of the numbers.

Matching semantics (Sigma specification, generic modifiers):

* strings match case-insensitively and whole-value, ``*`` / ``?`` are
  wildcards; ``SigmaCasedString`` (``|cased``) matches case-sensitively,
* numbers compare numerically when the stored value parses as a number,
* ``|re`` uses Python ``re.search`` with the rule's flags,
* ``|cidr`` checks IP membership, ``|lt`` etc. compare numerically,
* ``null`` matches an absent, null or empty field; ``|exists`` checks
  presence,
* ``|fieldref`` compares with another field of the same record,
* keywords (no field) match as a substring of any value,
* a field holding a list (OCSF arrays) matches when any element matches;
  ``not`` negates that, as a SIEM would.

Values that need a backend (placeholders, query expressions, time-part
modifiers) raise ``Unsupported``; such rules are excluded and counted.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from typing import Any, Protocol

from sigma import conditions as C
from sigma import types as T


class Unsupported(Exception):
    """The rule uses a construct this evaluator does not implement."""


class Accessor(Protocol):
    def get(self, field: str) -> list[Any]: ...

    def all_values(self) -> Iterable[Any]: ...


Predicate = Callable[[Accessor], bool]


def as_text(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _as_number(v: Any) -> float | None:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        s = str(v).strip()
        return float(int(s, 16)) if s.lower().startswith("0x") else float(s)
    except ValueError:
        return None


def string_regex(s: T.SigmaString) -> re.Pattern[str]:
    parts = []
    for part in s.s:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part == T.SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == T.SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:  # Placeholder
            raise Unsupported(f"placeholder {getattr(part, 'name', part)!r}")
    flags = re.DOTALL if isinstance(s, T.SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile("".join(parts), flags)


ValueMatch = Callable[[Any, Accessor], bool]


def value_matcher(value: T.SigmaType) -> ValueMatch:
    """Return f(stored_value, accessor) -> bool for one Sigma value."""
    if isinstance(value, T.SigmaString):
        rx = string_regex(value)
        return lambda v, _acc: rx.fullmatch(as_text(v)) is not None
    if isinstance(value, T.SigmaBool):
        want = value.boolean
        return lambda v, _acc: (v is want) or as_text(v).lower() == ("true" if want else "false")
    if isinstance(value, T.SigmaTimestampPart):
        raise Unsupported("time-part modifier")
    if isinstance(value, T.SigmaNumber):
        num = float(value.number)
        text = as_text(value.number)

        def num_match(v: Any, _acc: Accessor) -> bool:
            n = _as_number(v)
            return n == num if n is not None else as_text(v) == text

        return num_match
    if isinstance(value, T.SigmaRegularExpression):
        flags = 0
        for f in value.flags:
            flags |= T.SigmaRegularExpression.sigma_to_python_flags[f]
        try:
            rx = re.compile(str(value.regexp), flags)
        except re.error as exc:
            raise Unsupported(f"regex not valid in Python re: {exc}") from exc
        return lambda v, _acc: rx.search(as_text(v)) is not None
    if isinstance(value, T.SigmaCIDRExpression):
        net = value.network

        def cidr_match(v: Any, _acc: Accessor) -> bool:
            try:
                return ipaddress.ip_address(as_text(v).strip()) in net
            except ValueError:
                return False

        return cidr_match
    if isinstance(value, T.SigmaCompareExpression):
        bound = float(value.number.number)
        op = value.op
        ops = {
            T.CompareOperators.LT: lambda a: a < bound,
            T.CompareOperators.LTE: lambda a: a <= bound,
            T.CompareOperators.GT: lambda a: a > bound,
            T.CompareOperators.GTE: lambda a: a >= bound,
            T.CompareOperators.NEQ: lambda a: a != bound,
        }
        cmp = ops[op]

        def compare(v: Any, _acc: Accessor) -> bool:
            n = _as_number(v)
            return n is not None and cmp(n)

        return compare
    if isinstance(value, T.SigmaFieldReference):
        other = value.field
        sw, ew = value.starts_with, value.ends_with

        def fieldref(v: Any, acc: Accessor) -> bool:
            a = as_text(v).lower()
            for o in acc.get(other):
                b = as_text(o).lower()
                if (sw and a.startswith(b)) or (ew and a.endswith(b)) or (not sw and not ew and a == b):
                    return True
            return False

        return fieldref
    if isinstance(value, T.SigmaExpansion):
        subs = [value_matcher(x) for x in value.values]
        return lambda v, acc: any(m(v, acc) for m in subs)
    raise Unsupported(f"value type {type(value).__name__}")


def _present(vals: list[Any]) -> bool:
    return any(v is not None and as_text(v) != "" for v in vals)


def compile_tree(node: Any) -> Predicate:
    if isinstance(node, C.ConditionAND):
        fs = [compile_tree(a) for a in node.args]
        return lambda acc: all(f(acc) for f in fs)
    if isinstance(node, C.ConditionOR):
        fs = [compile_tree(a) for a in node.args]
        return lambda acc: any(f(acc) for f in fs)
    if isinstance(node, C.ConditionNOT):
        f = compile_tree(node.args[0])
        return lambda acc: not f(acc)
    if isinstance(node, C.ConditionFieldEqualsValueExpression):
        field, value = node.field, node.value
        if isinstance(value, T.SigmaNull):
            return lambda acc: not _present(acc.get(field))
        if isinstance(value, T.SigmaExists):
            want = value.exists
            return lambda acc: _present(acc.get(field)) == want
        m = value_matcher(value)
        return lambda acc: any(v is not None and m(v, acc) for v in acc.get(field))
    if isinstance(node, C.ConditionValueExpression):
        # Keywords are full-text terms: a plain string matches anywhere in a value.
        if isinstance(node.value, T.SigmaString):
            rx = string_regex(node.value)
            return lambda acc: any(v is not None and rx.search(as_text(v)) is not None for v in acc.all_values())
        m = value_matcher(node.value)
        return lambda acc: any(v is not None and m(v, acc) for v in acc.all_values())
    raise Unsupported(f"condition node {type(node).__name__}")


def tree_fields(node: Any) -> list[str]:
    """Field names referenced by a condition tree, in first-seen order (fieldref targets included)."""
    seen: dict[str, None] = {}

    def walk(n: Any) -> None:
        if isinstance(n, C.ConditionFieldEqualsValueExpression):
            seen.setdefault(n.field, None)
            if isinstance(n.value, T.SigmaFieldReference):
                seen.setdefault(n.value.field, None)
        for a in getattr(n, "args", None) or []:
            walk(a)

    walk(node)
    return list(seen)


def has_keywords(node: Any) -> bool:
    if isinstance(node, C.ConditionValueExpression):
        return True
    return any(has_keywords(a) for a in getattr(node, "args", None) or [])


# --- accessors ---------------------------------------------------------------


def _walk_path(obj: Any, parts: list[str]) -> list[Any]:
    if not parts:
        if isinstance(obj, list):
            out: list[Any] = []
            for x in obj:
                out.extend(_walk_path(x, []))
            return out
        return [] if isinstance(obj, dict) or obj is None else [obj]
    if isinstance(obj, list):
        out = []
        for x in obj:
            out.extend(_walk_path(x, parts))
        return out
    if isinstance(obj, dict) and parts[0] in obj:
        return _walk_path(obj[parts[0]], parts[1:])
    return []


def leaf_values(obj: Any) -> Iterable[Any]:
    if isinstance(obj, dict):
        for v in obj.values():
            yield from leaf_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from leaf_values(v)
    elif obj is not None:
        yield obj


class OcsfAccessor:
    """Dotted OCSF paths over a nested record; arrays are flattened."""

    def __init__(self, record: dict[str, Any] | None) -> None:
        self.record = record or {}

    def get(self, field: str) -> list[Any]:
        return _walk_path(self.record, field.split("."))

    def all_values(self) -> Iterable[Any]:
        return leaf_values(self.record)


class NativeAccessor:
    """Sigma's Windows field names over a G0 event (System + EventData; collector fields excluded)."""

    ALIASES = {"Provider_Name": "ProviderName"}

    def __init__(self, event: dict[str, Any]) -> None:
        self.system = event.get("System", {})
        self.data = event.get("EventData", {})

    def get(self, field: str) -> list[Any]:
        if field in self.data:
            return [self.data[field]]
        key = self.ALIASES.get(field, field)
        if key in self.system:
            return [self.system[key]]
        return []

    def all_values(self) -> Iterable[Any]:
        yield from (v for v in self.system.values() if v is not None)
        yield from (v for v in self.data.values() if v is not None)


class MappedAccessor:
    """Native Sigma field names looked up in an OCSF record through a field -> path table."""

    def __init__(self, record: dict[str, Any] | None, table: dict[str, str | None]) -> None:
        self.inner = OcsfAccessor(record)
        self.table = table

    def get(self, field: str) -> list[Any]:
        path = self.table.get(field)
        return self.inner.get(path) if path else []

    def all_values(self) -> Iterable[Any]:
        return self.inner.all_values()

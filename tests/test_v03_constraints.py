"""v0.3 OCSF class/object constraints (at_least_one, just_one) in the own validator."""

from __future__ import annotations

from siem_bench.ocsf.schema import load_schema


def test_constraints_are_checked_only_when_passed():
    schema = load_schema("C1")
    from siem_bench.ocsf.validate import load_constraints, validate_event

    rec = {"class_uid": 3002, "activity_id": 1, "type_uid": 300201, "category_uid": 3, "severity_id": 1, "time": 1,
           "metadata": {"version": "1.10.0", "product": {"name": "x"}}, "user": {"name": "a"}, "logon_process": {"name": "x"}}
    assert validate_event(rec, schema) == []  # v0.1/v0.2 Schema Validity: unchanged
    codes = {(i.code, i.path) for i in validate_event(rec, schema, load_constraints())}
    assert codes == {("constraint_at_least_one", "(event)"), ("constraint_at_least_one", "logon_process")}


def test_just_one_and_nested_objects():
    from siem_bench.ocsf.validate import Issue, _check_constraints

    issues: list[Issue] = []
    _check_constraints({"cve": {}, "cwe": {}}, {"just_one": ["advisory", "cve", "cwe"]}, "vulnerabilities.", issues)
    assert issues == [Issue("constraint_just_one", "vulnerabilities", "needs exactly one of ['advisory', 'cve', 'cwe']")]

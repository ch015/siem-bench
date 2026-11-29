"""Regression test for IMPL-REVIEW m4: classes outside the scored types are known."""

from siem_bench.ocsf import validate_event


def test_m4_other_ocsf_classes_are_in_the_schema(schema):
    assert schema.resolve(1005, "module.file.path") is not None  # Module Activity
    ev = {"class_uid": 1005, "category_uid": 1, "activity_id": 1, "type_uid": 100501, "severity_id": 1, "time": 1,
          "metadata": {"product": {"name": "x"}, "version": "1.10.0"}}
    assert "class_unknown" not in {i.code for i in validate_event(ev, schema)}
    assert len(schema.class_uids) > 50

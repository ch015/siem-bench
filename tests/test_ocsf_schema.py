from siem_bench.ocsf import load_schema, validate_event


def test_configurations_differ(schema):
    c0 = load_schema("C0")
    assert 201002 in schema.class_uids and 201002 not in c0.class_uids
    # host profile adds actor to Network Activity only in C1
    assert schema.resolve(4001, "actor.process.file.path") is not None
    assert c0.resolve(4001, "actor.process.file.path") is None
    # Network Activity has no `process` attribute in OCSF 1.10
    assert schema.resolve(4001, "process.file.path") is None
    # system category has actor/device in core
    assert c0.resolve(1007, "actor.process.pid") is not None


def test_free_form_paths(schema):
    assert schema.resolve(1007, "unmapped.anything.below") is not None
    assert schema.resolve(1007, "process.file.hashes[].value") is not None


def _minimal_process_activity():
    return {
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "type_uid": 100701, "severity_id": 1, "time": 1,
        "metadata": {"product": {"name": "x"}, "version": "1.10.0"},
        "actor": {"process": {"pid": 1}}, "device": {"type_id": 0}, "process": {"pid": 2},
    }


def test_valid_minimal_event(schema):
    assert validate_event(_minimal_process_activity(), schema) == []


def test_validator_findings(schema):
    ev = _minimal_process_activity()
    ev["process"]["file"] = {"path": "C:\\x.exe", "type_id": 1}  # file.name is required
    ev["process"]["pid"] = "2"  # wrong type
    ev["severity_id"] = 42  # not in enum
    ev["process"]["bogus"] = 1  # hallucinated attribute
    codes = {(i.code, i.path) for i in validate_event(ev, schema)}
    assert ("required_missing", "process.file.name") in codes
    assert ("type_mismatch", "process.pid") in codes
    assert ("enum_invalid", "severity_id") in codes
    assert ("unknown_attribute", "process.bogus") in codes


def test_profile_must_be_declared(schema):
    ev = {
        "class_uid": 4001, "category_uid": 4, "activity_id": 1, "type_uid": 400101, "severity_id": 1, "time": 1,
        "metadata": {"product": {"name": "x"}, "version": "1.10.0"}, "actor": {"process": {"pid": 1}},
    }
    assert ("profile_not_declared", "actor") in {(i.code, i.path) for i in validate_event(ev, schema)}
    ev["metadata"]["profiles"] = ["host"]
    assert validate_event(ev, schema) == []
    ev["metadata"]["profiles"] = ["host", "nope"]
    assert "profile_unknown" in {i.code for i in validate_event(ev, schema)}


def test_unknown_class(schema):
    assert validate_event({"class_uid": 999999}, schema)[0].code == "class_unknown"
    assert validate_event({}, schema)[0].code == "class_uid_missing"

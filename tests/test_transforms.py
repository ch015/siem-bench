import pytest

from siem_bench.mapping import transforms as t


def test_empty_values():
    assert t.is_empty("-") and t.is_empty(" ") and t.is_empty(None)
    assert t.t_str("-") is None


@pytest.mark.parametrize("raw,expected", [("0x7d8", 2008), ("42", 42), ("x", None), ("-", None), (True, None)])
def test_int(raw, expected):
    assert t.t_int(raw) == expected


def test_epoch_ms_formats():
    assert t.t_epoch_ms("2026-01-02 03:04:05.123") == 1767323045123
    assert t.t_epoch_ms("2026-01-02T03:04:05.123Z") == 1767323045123
    # 100 ns EVTX precision is truncated to ms
    assert t.t_epoch_ms("2026-01-02T03:04:05.1234567Z") == 1767323045123
    assert t.t_epoch_ms("not a time") is None


def test_paths_and_users():
    assert t.t_win_basename(r"C:\Windows\System32\cmd.exe") == "cmd.exe"
    assert t.t_win_dirname(r"HKLM\SOFTWARE\Example\Value") == r"HKLM\SOFTWARE\Example"
    assert t.t_file_ext(r"C:\a\b.tar.gz") == "gz"
    assert t.t_user_name(r"LAB\alice") == "alice" and t.t_user_domain(r"LAB\alice") == "LAB"
    assert t.t_user_domain("alice") is None


def test_hashes():
    fps = t.t_sysmon_hashes("SHA1=AB,MD5=CD,IMPHASH=EF,BOGUS=1")
    assert fps == [
        {"algorithm_id": 2, "value": "AB"},
        {"algorithm_id": 1, "value": "CD"},
        {"algorithm_id": 99, "value": "EF", "algorithm": "IMPHASH"},
    ]


def test_windows_enums():
    assert t.t_logon_type_id("3") == 3 and t.t_logon_type_id("0") == 1 and t.t_logon_type_id("6") == 99
    assert t.t_integrity_id("High") == 4 and t.t_integrity_id("weird") == 99
    assert t.t_mandatory_label_integrity_id("S-1-16-12288") == 4
    assert t.t_token_elevation_type_id("%%1937") == 2
    # missing level -> None; the spec rule supplies `default: 1` (IMPL-REVIEW m10)
    assert t.t_win_level_severity_id(None) is None and t.t_win_level_severity_id("2") == 4
    assert t.t_direction_from_initiated("true") == 2 and t.t_ip_version_id("false") == 4
    assert t.t_protocol_num("TCP") == 6 and t.t_elevated_token("%%1843") is False

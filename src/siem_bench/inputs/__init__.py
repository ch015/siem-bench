"""Readers for Windows event logs in the formats users actually have (v0.3).

See ``siem_bench.inputs.windows`` for the formats and the G0 form they produce.
"""

from siem_bench.inputs.windows import FORMATS, InputError, ReadStats, iter_events, sniff

__all__ = ["FORMATS", "InputError", "ReadStats", "iter_events", "sniff"]

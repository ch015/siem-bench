# Security policy

## Reporting a vulnerability

Please report security problems **privately** through GitHub's private
vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability** (<https://github.com/ch015/siem-bench/security/advisories/new>).
Do not open a public issue for a vulnerability.

Include what you ran (command line, siem-bench version from
`siem-bench --version`, input format) and what happened. If the problem needs
a log file to reproduce, describe it or build a minimal synthetic one; do not
send real logs that hold personal or confidential data.

You should get a first answer within 7 days. A fix is released as a new
version and the advisory is published after the fix, with credit unless you
ask otherwise.

## Supported versions

Only the latest release gets fixes. siem-bench is pre-1.0 software.

## Scope

siem-bench reads files you give it (EVTX, XML, JSON logs and Sigma rules)
and writes reports. Things that are in scope, for example:

- a crafted log or rule file that makes siem-bench run code, read or write
  files outside the paths it was given, or hang/consume memory far beyond
  the input size;
- a log value that turns into active content in the HTML report (the
  report escapes every value and contains no scripts);
- a way to make the opt-in LLM provider send requests or spend money without
  `SIEM_BENCH_LLM_LIVE=1` and the configured caps.

Known limits that are not vulnerabilities: `sigma-impact` keeps all records in
memory, and a JSON array or single JSON document is loaded whole (use JSON
Lines for large inputs). XML with a DTD or entity declarations is refused.

siem-bench never sends your logs anywhere. The only network access is the
explicit download commands (`fetch`, `fetch-sigma`) and the opt-in LLM
provider.

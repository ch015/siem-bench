# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/);
before 1.0 a minor version may change behaviour. Dates are UTC.

## 0.3.0 - 2026-12-02

The first release meant for use on your own logs. See README "내 데이터로 5분 안에 써 보기".

### Added

- `siem-bench convert`: Windows logs to OCSF 1.10 NDJSON. Reads .evtx files (pinned `evtx` 0.15.0
  parser), event XML (one `<Event>` per line as Splunk `XmlWinEventLog`, or `wevtutil` output), and JSON
  (evtx_dump, Winlogbeat / Elastic `_source` and `hits`, Splunk exports of XML events, NXLog / flat
  records); `.gz` and directories. Streams the input; `--per-file --resume` continues an interrupted run.
- Mapping set for 35 event types (was 6): Sysmon 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18,
  22, 23, 26, 29; Security 4624, 4625, 4672, 4688, 4697, 4720, 4728, 4732, 4768, 4769, 4776, 5140, 5145;
  System 7045; PowerShell 4104. Other types become OCSF Base Events with every field kept in `unmapped`
  (or are left out with `--unsupported skip`). Fields a mapping does not know are kept in `unmapped`, never
  dropped silently. Records carry the OCSF caption attributes (`class_name`, `activity_name`, ...).
  Sysmon 1 and Security 4688 write the parent process to both `actor.process` (G1) and
  `process.parent_process` (read by pySigma-pipeline-ocsf).
- Convert report (Markdown, single-file HTML, JSON): per event type and field, what reached an OCSF
  attribute, the tier-1 mapping rate, fields that did not reach OCSF, schema check results, throughput.
- `siem-bench sigma-impact --rules DIR --logs PATH`: evaluates your Sigma rules on the original fields and
  on the OCSF conversion (pySigma-pipeline-ocsf) and explains every lost or gained alert as a schema,
  value or pipeline difference. Markdown, HTML, JSON and SARIF 2.1.0 output.
- `siem-bench tiers`: tier-1 fields (the fields Sigma rules read) per event type; the result for the pinned
  SigmaHQ release is packaged and used by the convert report.
- Official OCSF JSON Schemas (from the OCSF schema server, pinned by SHA-256) as an independent validator:
  `convert --validate official|both`, `validate --official`.
- OCSF class and object constraints (`at_least_one`, `just_one`) in the own validator, used by `convert`.
- Exit codes for CI: 0 success, 1 a `--fail-on` condition met, 2 usage or input error, 3 internal error.
- Real-use verification on public data (`scripts/real_use.sh`, `docs/real-use.md`): EVTX-ATTACK-SAMPLES
  (all 278 .evtx files) and Splunk attack_data (174 Windows event files), both pinned by commit and SHA-256.
- Container image definition with base images pinned by digest (`Dockerfile`).
- `SECURITY.md` (private vulnerability reporting), this changelog.

### Changed

- Detection impact skips rule/record pairs whose log source conditions cannot hold (event type, OCSF
  `type_uid`, `class_name`). The v0.2 real-data run gives byte-identical detection results and takes
  about 7 minutes instead of about 12.
- Mapping engine: `values` lookup rules, `activity_id` from a source field (`type_uid` follows),
  `override` of shared judgments, transforms `split_ws`, `ip_unmap_v4`; timestamps with a ` UTC` suffix.
- `fetch` URL-quotes registry paths (EVTX-ATTACK-SAMPLES paths contain spaces).
- LLM prompt version `v0.3-1` (the transform list in the spec-author prompt grew); synthetic replay
  fixtures regenerated.
- Roadmap: v0.3 is the real-use release; the LLM mapper experiments move to v0.4.

### Fixed (independent review before release)

- Elastic documents whose ingest pipeline replaced `winlog.event_data` with ECS fields are skipped and counted
  (`no_event_data`) instead of becoming near-empty "valid" records; types with no tier-1 field present show 0%.
- Rules sharing a Sigma id are reported separately (`<id>@<path>`) with a warning instead of being merged.
- `--per-file` output names can no longer collide (case, `/` vs `_`, non-ASCII); `--resume` checks the input's
  label, size and mtime.
- Non-log files found in a folder are skipped and counted; `.evtx.gz`, UTF-16 (BOM) text, truncated EVTX
  (`evtx_truncated`), oversized and unclosed `<Event>` elements are handled.
- `sigma-impact` exits 2 when it evaluated no rule or no record; reports name example records and, when no
  single field explains a change, the fields that changed together.
- Winlogbeat input: GUIDs lower-cased, Level from `log.level`, rendered token elevation text; file-system errors
  exit 2; NOTICE lists the constraints/captions files; Markdown reports escape HTML.

### Not changed

- The v0.1/v0.2 benchmark (G1 specs, Schema Validity without constraints, results). The G1 spec for
  Security 4624 breaks two OCSF constraints; the converter's copy deviates (declared and tested), G1 does
  not, so v0.2 numbers stay comparable.

## 0.2.0 - 2026-11-30

- Sigma detection impact on real OTRF data: A_native, A_gold*repr, A_gold*, A_gold, A_mapper with
  Δ_schema / Δ_g1_value / Δ_pipeline / Δ_mapper (Lost and Gained) and cause attribution; SigmaHQ
  r2026-07-01 pinned per file; cross-check with pySigma-backend-sqlite.
- LLM mapper interface with offline replay and an opt-in, capped live provider (no real model results).
- Gold review tooling (forms only; no human review done).

## 0.1.0 - 2026-11-29

- OCSF 1.10.0 schema pin and validator, OTRF adapter, G1 specs for six Windows event types, rule-based
  mappers, accuracy and loss scoring with bootstrap intervals, checksum-verified downloads.


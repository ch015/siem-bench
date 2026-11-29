# Synthetic Sigma rules (offline sample and tests)

Written for this project (MIT, see LICENSE and NOTICE). They follow the
Sigma format but are not SigmaHQ rules and detect nothing real: each one
exercises a case of the detection-impact decomposition on the synthetic
records in `examples/sample/`. The real experiment uses SigmaHQ rules
fetched by `siem-bench fetch-sigma` (not committed).

| File | Case it exercises |
|---|---|
| `proc_creation_powershell.yml` | fires in every set (path mapped the same everywhere) |
| `proc_creation_temp_dir.yml` | `contains` on a path |
| `proc_creation_original_name.yml` | field judged `unmapped` in G1 (Δ_schema) |
| `proc_creation_user_system.yml` | field transformed by G1 (user name split) |
| `proc_creation_md5.yml` | hash list: pipeline strips the algorithm prefix |
| `net_conn_smb.yml` | numeric value against a converted integer port |
| `net_conn_doc_range.yml` | `cidr` modifier |
| `file_event_dat.yml` | `endswith` on the target file |
| `registry_set_run_key.yml` | registry path; `re` modifier |
| `security_rdp_logon.yml` | service rule; the pipeline's log source condition |
| `excluded_experimental.yml` | excluded by status |
| `excluded_timeframe.yml` | excluded as not single-event |

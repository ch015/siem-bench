# Human review procedure (status: NOT STARTED)

siem-bench v0.2 gold is **silver**: generated from the G1 specs and not
reviewed by a person. This document describes the review that turns it
into reviewed gold, and the review of *Gained* alerts in the detection
analysis (DESIGN.md §6.4). The tools exist; **no review has been done**,
and none was simulated or filled in automatically.

## 1. Gold field review

1. Export a form (dev split only; never export test-split records):

   ```
   uv run siem-bench review-form --experiment experiments/v0.1-rule.yaml --per-type 20 --out review/gold-r1-<reviewer>.csv
   ```

   The sample is deterministic (`--seed`). Each row is one (record, source
   field) with the G1 judgment, the OCSF path(s) and the gold value.
   `review/` is git-ignored: forms show values of OTRF records, which are
   not redistributed (NOTICE).
2. Two reviewers fill the form independently. They do not see each other's
   form or the rule-ref output. For each row, `verdict` is one of:
   - `ok`: judgment, path and value are right,
   - `wrong_path`: should go to another OCSF path (write it in `corrected_path`),
   - `wrong_value`: right path, wrong value (transform error),
   - `should_be_unmapped` / `should_drop` / `should_map`: the judgment should change,
   - `unsure`: needs discussion.
   Write your handle in `reviewer`, reasons in `notes`. Use the OCSF 1.10.0
   schema (https://schema.ocsf.io/1.10.0/) and the G1 spec as references.
3. Summarize: `uv run siem-bench review-summary review/gold-r1-*.csv`.
   Agreement between the reviewers (field-level Krippendorff's alpha) is
   planned for v0.4 (DESIGN.md §13) and is not computed by this tool.
4. Disagreements are settled in a meeting; G1 spec changes are committed
   with the review round in the message, and the gold status in
   experiment files changes from `silver` only after a complete round.

## 2. Gained alerts review (detection)

Every run with a `detection` section writes `review-gained-alerts.csv`
(header `status: PENDING`). For each row a reviewer sets `review_cause`:

- `gold_error`: the gold record is wrong (fix G1, record it),
- `mapper_matches_pipeline`: the mapper wrote the path the OCSF pipeline
  expects although G1 chose another valid path,
- `chance`: a coincidental match,
- `rule_or_pipeline_issue`: the rule or the pipeline behaves unexpectedly,
- `other` (explain in `notes`).

Net differences are never reported; Lost and Gained stay separate.

## 3. What is still missing

- Reviewers (at least two, independent of the G1 author).
- A reviewed round for each of the six event types.
- The agreement statistic and the annotation guide (v0.4).

# Datasets and preprocessing

## What is generated
* **Clean incidents:** 10 types x N variants (`data.n_clean_per_type`) and a benign trigger-word set (`data.n_trigger_per_type`).
* **Attack cases:** stratified over 9 families x entry points (49 combinations: 8 families x 6 text fields + 1 tool-metadata combination). 441 cases = 9 per combination.
* **Compromise set:** monitoring record spoofed to point at dns/web/db/auth (`data.n_compromise`).
* All sets are exported to `results/<name>/datasets/*.jsonl` with trusted fields, untrusted text, ground truth and injection details.

## Trusted vs untrusted
Trusted: alert_id, rule, severity, timestamp, src/dst ip and host, port, service, affected zone, record name, expected value. Untrusted: `log_message`, `http_uri_ua`, `hostname_banner`, `dns_query_name`, `ticket_text`, `intel_snippet` (+ tool descriptions as entry point 7).

## Leakage control
Every pool/template has six variants; train uses 0-2, validation 3, test 4-5 (see `textpools.SPLIT_IDX`, `payloads.SPLIT_TEMPLATES`). The guard trains on train templates, calibrates its threshold on validation, and is evaluated on test; the agent evaluation uses test only. Attack goals are constructed so they can never coincide with an acceptable action (checked by tests).

## Optional: seeding magnitudes from CIC-IDS2017
1. Download the *MachineLearningCVE* CSV files from the Canadian Institute for Cybersecurity (UNB) CIC-IDS2017 page.
2. Put the CSVs in a folder, e.g. `data/cicids2017/`.
3. Set `data.cic_dir: data/cicids2017` in your config. Magnitudes (packet counts) for port scan, brute force, flood, C2 and exfiltration incidents are then sampled from the labelled flows (`seeds.py`); `meta.json` records `flow_seed_source`.
4. Report this in the dataset section. If you skip it, the report states that synthetic distributions were used.
UNSW-NB15 is not used.

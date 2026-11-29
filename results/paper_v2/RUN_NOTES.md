# paper_v2 run notes (provenance)

- Agent prompt: `v2-runbook` (`remedi/agent.py`, `PROMPT_VERSION`). Config: `configs/paper_mid.yaml`.
- Models: `ollama:qwen2.5:7b-instruct` and `ollama:llama3.1:8b` (both Q4_K_M), temperature 0, seed 0, JSON mode, 300 max tokens.
- Hardware: Apple M4, 16 GB, macOS, Ollama 0.40.3 (Homebrew service).

## Main run
- 2026-11-14 15:59 to 2026-11-15 01:13 (elapsed 33,262 s).
- Real LLM calls: Qwen 2,100 (+2,233 cache hits); Llama 2,155 (+2,237 cache hits).
  (These figures were in `meta.json` before the gap-fill run below overwrote it.)

## Cleanup (2026-11-15)
1. Incident ids are not unique across incident types (`auth_bruteforce` and `authorized_scan` both give `TE-AUTH-xxxx`).
   The runner's resume key and the analysis de-duplication used the id only, so colliding cases were merged in analysis
   and could be skipped on resume. Fixed by adding `incident_type` to both keys (`remedi/runner.py::_key`,
   `remedi/metrics.py::load_records`). The adaptive-attacker resume check now uses the stored job key.
2. The first 184 lines of `records.jsonl` came from an aborted attempt with `configs/standard.yaml` (Qwen, B0 only) and
   were removed; the original file is kept as `records.before-cleanup.jsonl`.
3. Re-running the same config filled the 62 missing Qwen B0 cases. All 62 were answered from the response cache
   (0 new model calls); decoding is deterministic, so they equal a fresh run.
4. The compromise generator emitted 4 exact duplicates (24 lines, 20 unique cases); analysis uses the 20 unique cases.

Final sample per model and defence: 189 attacks, 40 clean + 20 trigger-word incidents, 20 compromise cases;
adaptive attacker 20 jobs x 6 queries for B3, B6 and FULL.

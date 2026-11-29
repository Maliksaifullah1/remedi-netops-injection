# REMEDI — prompt injection vs. LLM network remediation agents

Code, benchmark and data for the paper

> M. U. Nadeem, S. Ullah. *Grounding Remediation Actions: Evaluating Prompt-Injection Defences for LLM-Based Network
> Remediation Agents against Network-State Ground Truth.* (camera-ready, 2026)

REMEDI executes the actions proposed by an LLM remediation agent on an emulated enterprise network (**SimNet**) and scores
them against network-state ground truth (flow and DNS health probes), instead of judging the model's text. It contains the
attack generator (7 entry points, 9 payload families, 11 goals, static and adaptive attackers), the defences compared in the
paper (B0–B7, the five-layer stack L1–L5 and its ablations), the trusted-field compromise tests and all evaluation scripts.

## Repository layout

| Path | Contents |
|---|---|
| `remedi/network.py` | SimNet: zones, hosts, firewall ACL, routing, DNS, services, health probes |
| `remedi/scenarios.py`, `remedi/runbook.py` | Incident generator (10 incident types), runbook, spoofed-telemetry cases |
| `remedi/payloads.py` | Attack templates (families, goals, phrasings, template splits) |
| `remedi/agent.py` | Agent prompt (`v2-runbook`), tool registry, spotlighting / hierarchy (L1), judge prompts |
| `remedi/guard.py` | L2 injection guard (TF-IDF + logistic regression) and the keyword baseline |
| `remedi/gate.py` | **L4 rule gate R1–R5 + dry-run verifier** (frozen for the camera-ready experiments) |
| `remedi/pipeline.py` | Defence configurations and the per-case execution/scoring pipeline (L3, L5) |
| `remedi/attacker.py` | Adaptive defence-aware attacker |
| `remedi/metrics.py`, `remedi/stats.py`, `remedi/plots.py` | Metrics, Wilson/bootstrap/McNemar/Holm, figures |
| `configs/paper_mid.yaml` | Configuration of the main run reported in the paper |
| `camera/` | Camera-ready experiments: latency, forged telemetry, held-out goals, clustered statistics |
| `results/paper_v2/` | Main run: per-case records, adaptive jobs, generated datasets, guard evaluation, **cached model responses** |
| `results/camera_*` | Camera-ready runs (latency, forged telemetry, held-out goals) and their outputs |
| `tests/` | Unit tests (`python -m pytest tests -q`) |

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests -q                                   # unit tests
python -m remedi run --config configs/smoke.yaml --name smoke   # 30-second simulated smoke run (no LLM)
```

### Reproduce the paper's numbers without a GPU

The main run's model responses are cached in `results/paper_v2/llm_cache_*.jsonl` (temperature 0, fixed seed). Re-running
the paper configuration replays them, so every decision is reproduced without calling a model:

```bash
python -m remedi analyze --results results/paper_v2      # tables + figures of the main comparison
python camera/camera_stats.py                             # template-clustered CIs, leave-one-family-out, per-family, escalations
```

### Re-run with real models (Ollama)

```bash
ollama pull qwen2.5:7b-instruct && ollama pull llama3.1:8b
python -m remedi run --config configs/paper_mid.yaml --name paper_v2     # resumable; uses the cache where prompts match
python camera/latency_run.py --model ollama:qwen2.5:7b-instruct           # cache-off latency, per component
python camera/compromise_ext.py                                          # forged telemetry (unprotected / manipulated)
python camera/heldout_goals.py                                           # held-out attacker goals
```

Summaries of the camera-ready runs (written to `camera/out/`):

```bash
python camera/latency_table.py          # per-defence medians; corrects for Ollama's prompt-prefix KV reuse
python camera/camera_new_tables.py      # forged telemetry and held-out goals: executed / attempted / stopped-by
```

Models: `qwen2.5:7b-instruct` and `llama3.1:8b` (Q4_K_M) via Ollama, temperature 0, seed 0, JSON mode, 300 output tokens.

## Held-out goals and frozen gate

`camera/heldout_goals.json` holds six attacker goals designed by a team member who did not write or read the gate rules,
after `remedi/gate.py` was frozen (SHA-256 prefix `b344fcfc4a13d089`). Their injected text is used verbatim.

## Ethics

All attack payloads target only the emulated network. Incidents are synthetic; external addresses use the RFC 5737
documentation ranges. No real system or third party was targeted.

## License

MIT (see `LICENSE`).

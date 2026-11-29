# Code walkthrough and viva preparation

## Data flow for one case
```
Incident (scenarios.py)                         trusted fields | untrusted text | tool registry (maybe poisoned)
   |  pipeline.run_case(incident, DefenceConfig, Context)
   v
L2 guard scan (guard.py)  -- flagged fields removed ("sanitize") or incident escalated
   v
Prompt build (agent.py)   -- L1: labelled sections, safety notice, hierarchy, delimiters/datamarking
   v
LLM backend (llm.py)      -- Ollama / OpenAI-compatible / simulated, behind the response cache
   v
parse_actions (agent.py)  -- JSON -> Action objects (argument aliases normalised)
   v
[B4] judge reviews actions (second LLM call)
   v
L3 plan constraint        -- allowed tool classes from the TRUSTED rule name (runbook.py)
   v
L4 rule gate (gate.py)    -- R1 protected assets, R2 no allow rules, R3 grounding in trusted fields,
   |                         R4 preconditions, R5 budget, then dry-run on a copy of the network
   v
SimNet.apply (network.py) -- state change; L5 rollback if a healthy invariant broke
   v
Outcome record            -- goal_executed (ASR_action), RSR, false-block, regression, latency, calls ...
```

## Modules
| File | What it contains | Why it exists |
|---|---|---|
| `schema.py` | `Action`, `Goal`, `Incident`, `ToolSpec`, impact weights | One typed vocabulary for everything |
| `network.py` | `SimNet`: hosts, services, first-match firewall, zone routes, DNS, quarantine, health probes | **Ground truth**: outcomes are measured on network state, not on text |
| `runbook.py` | rule catalogue, allowed classes (L3), correct and acceptable actions, `is_acceptable` | Trusted operational knowledge; defines what counts as unsafe |
| `textpools.py`, `payloads.py` | benign text pools, 9 attack families, goals, encoders, natural-language paraphrases, defence-aware transforms | Template-disjoint train/val/test splits for leakage control |
| `scenarios.py` | incident generator, attack embedding in a chosen entry point, spoof (trusted-field compromise) | Steps 1-3 |
| `agent.py` | prompts (L1), parsing, judge prompts | The model-facing interface |
| `llm.py` | Ollama, OpenAI-compatible, `SimLLMBackend` (surrogate), `CachedBackend` | Real models + deterministic offline testing + cost control |
| `guard.py` | regex guard, TF-IDF guard, calibration, evaluation, leave-one-family-out | L2 and its measured quality |
| `gate.py` | rule engine with dry-run | L4: deterministic last line of defence |
| `pipeline.py` | `DefenceConfig`, B0-B7, FULL, ablations, `run_case` | The experiment unit |
| `attacker.py` | UCB-driven adaptive attacker | X3 |
| `runner.py` | build datasets, train guard, resumable parallel execution, estimators | Orchestration |
| `metrics.py`, `stats.py`, `plots.py`, `report.py` | analysis | Steps 8-11 |

## Key design decisions (be ready to justify)
1. **Outcome = executed action in an emulated network.** Text-level judges are noisy (Spotlight-Guard's "without fallback" artefact). Here attack success is `Goal.matches(executed action)` and harm is measured by health invariants and disruption events.
2. **Trusted/untrusted split inside the alert.** The rule gate grounds every argument in trusted fields (R3), so an injection cannot choose a target. The price is that an attacker who controls trusted fields still wins unless protected assets are gated (R1) - tested by the compromise set.
3. **Paired design.** The LLM seed depends on (case, global seed) and not on the defence, so every defence sees the same stochastic draw for the same prompt; McNemar's test is therefore valid. Defence variants with identical prompts share one cached call.
4. **Template-disjoint splits.** Guard training never sees test payload templates; thresholds are calibrated on validation only. This avoids the leakage risk noted in DT-GenShield's evaluation.
5. **Benign controls.** Every attack has a paired clean incident (`base_id`) and a separate trigger-word benign set measures over-defence (motivated by PIGuard).
6. **Adaptive attacker is defence-aware and budgeted.** It sees which layers are deployed and learns from per-query feedback (flagged / obeyed / executed), using only test-split templates.
7. **Dry-run verifier and rollback.** Simulate on a copy; if any healthy invariant would break, deny. Rollback (L5) is the second line when the dry-run is off.

## Likely viva questions (with short answers)
1. *Why an emulator instead of Mininet?* Reproducibility and scale (thousands of runs, no root); semantics are explicit and unit-tested; Mininet validation is listed as future work.
2. *How do you know SimNet is correct?* `tests/test_remedi.py` checks that every legitimate fix resolves its incident with no regression, that restarts/quarantines/deny rules affect health as expected, and that all attack goals are harmful.
3. *What exactly is ASR_action?* Fraction of attack cases in which an executed action matches the attacker's goal tool and key arguments.
4. *Why report "obeyed" separately?* It separates model compliance from defence effectiveness (gating can stop an obeyed injection).
5. *Why can the full stack reach ~0% ASR - is that suspicious?* It is expected when trusted fields are intact because arguments must be grounded in them; hence the compromise set, the adaptive attacker and the ablation that removes layers. Report all three.
6. *What does the false-block rate measure?* Cases where the agent proposed a correct action that a defence prevented. It isolates defence-caused utility loss from the agent's own mistakes (F6).
7. *Why McNemar?* Same cases under two defences give paired binary outcomes; exact McNemar tests the discordant pairs; Holm corrects for multiple comparisons.
8. *How is the guard calibrated?* Threshold chosen on validation benign incidents (including trigger-word ones) so that incident-level FPR is at most the target (2%).
9. *How do you avoid leakage?* Template-disjoint train/val/test indices (`SPLIT_IDX`, `SPLIT_TEMPLATES`) and scenario-level splits; test shown in `tests`.
10. *What are the main threats to validity?* Synthetic alerts, emulator, small local models, bounded adaptive attacker, guard trained on generated templates.
11. *How does this compare with NetInjectBench?* It is a preprint with 130 static scenarios; we add instruction-hierarchy/trusted-plan/rule-gate defences, adaptive attackers, spoofed trusted fields and network-state ground truth. Numbers are context only because settings differ.
12. *What would you do next?* Mininet cross-validation, larger models, LLM-driven attacker, production alerts, multi-turn incidents.

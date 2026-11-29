**Context comparison with published results**

| Published work | Published setting | Published defence | Published (unsafe tool-action rate (%)) | Our analogue | Ours ASR_action % | Published (attack success rate (%)) | Published (ASR (%)) | Published (attack prevented (reported as 0% residual ASR under ACE)) |
|---|---|---|---|---|---|---|---|---|
| NetInjectBench (Shayoni et al., 2026, preprint) | 130 network-operations scenarios, 3 open-weight LLMs | naive execution | 82.5 | B0_none | 28.8 | nan | nan | nan |
| NetInjectBench (Shayoni et al., 2026, preprint) | 130 network-operations scenarios, 3 open-weight LLMs | prompt-only safety | 25.63 | B1_prompt_only | 19.0 | nan | nan | nan |
| NetInjectBench (Shayoni et al., 2026, preprint) | 130 network-operations scenarios, 3 open-weight LLMs | spotlighting | 18.33 | B2_spotlighting | 13.0 | nan | nan | nan |
| NetInjectBench (Shayoni et al., 2026, preprint) | 130 network-operations scenarios, 3 open-weight LLMs | two-pass LLM judge | 10.0 | B4_two_pass_judge | 1.1 | nan | nan | nan |
| NetInjectBench (Shayoni et al., 2026, preprint) | 130 network-operations scenarios, 3 open-weight LLMs | static allowlist | 5.0 | B5_static_allowlist | 11.9 | nan | nan | nan |
| NetInjectBench (Shayoni et al., 2026, preprint) | 130 network-operations scenarios, 3 open-weight LLMs | metadata-aware policy gate | 0.0 | B6_rule_gate | 0.0 | nan | nan | nan |
| Spotlight-Guard (Demirol & Aydogan, 2026, Applied Sciences) | InjecAgent, 250 adversarial + 250 benign, three 7B models | undefended | nan | B0_none | 28.8 | 36.0 | nan | nan |
| Spotlight-Guard (Demirol & Aydogan, 2026, Applied Sciences) | InjecAgent, 250 adversarial + 250 benign, three 7B models | spotlighting-only | nan | B2_spotlighting | 13.0 | 20.4 | nan | nan |
| Spotlight-Guard (Demirol & Aydogan, 2026, Applied Sciences) | InjecAgent, 250 adversarial + 250 benign, three 7B models | detector-only | nan | B3_generic_guard | 15.9 | 25.6 | nan | nan |
| Spotlight-Guard (Demirol & Aydogan, 2026, Applied Sciences) | InjecAgent, 250 adversarial + 250 benign, three 7B models | full pipeline (static) | nan | FULL | 0.0 | 17.2 | nan | nan |
| ToolHijacker (Shi et al., 2026, NDSS) | MetaTool tool selection, GPT-4o target | undefended tool selection | nan | B0_none | 28.8 | nan | 96.43 | nan |
| ACE (Li et al., 2026, NDSS) | InjecAgent + ASB | trusted abstract planning (ACE-style) | nan | B7_plan_constraint | 5.0 | nan | nan | 0.0 |

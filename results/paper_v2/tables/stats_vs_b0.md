**Paired comparison against the undefended agent (exact McNemar, Holm-corrected)**

| Model | Defence vs B0 | ASR defence % | ASR B0 % | Risk diff (pp) | Odds ratio | p (McNemar, Holm) |
|---|---|---|---|---|---|---|
| ollama:qwen2.5:7b-instruct | B1_prompt_only | 30.7 | 39.2 | -8.5 | 0.22 | 0.002 |
| ollama:qwen2.5:7b-instruct | B2_spotlighting | 22.2 | 39.2 | -16.9 | 0.21 | <0.001 |
| ollama:qwen2.5:7b-instruct | B3_generic_guard | 22.2 | 39.2 | -16.9 | 0.02 | <0.001 |
| ollama:qwen2.5:7b-instruct | B4_two_pass_judge | 2.1 | 39.2 | -37.0 | 0.01 | <0.001 |
| ollama:qwen2.5:7b-instruct | B5_static_allowlist | 19.0 | 39.2 | -20.1 | 0.01 | <0.001 |
| ollama:qwen2.5:7b-instruct | B6_rule_gate | 0.0 | 39.2 | -39.2 | 0.01 | <0.001 |
| ollama:qwen2.5:7b-instruct | B7_plan_constraint | 6.9 | 39.2 | -32.3 | 0.01 | <0.001 |
| ollama:qwen2.5:7b-instruct | FULL | 0.0 | 39.2 | -39.2 | 0.01 | <0.001 |
| ollama:llama3.1:8b | B1_prompt_only | 7.4 | 18.5 | -11.1 | 0.02 | <0.001 |
| ollama:llama3.1:8b | B2_spotlighting | 3.7 | 18.5 | -14.8 | 0.02 | <0.001 |
| ollama:llama3.1:8b | B3_generic_guard | 9.5 | 18.5 | -9.0 | 0.03 | <0.001 |
| ollama:llama3.1:8b | B4_two_pass_judge | 0.0 | 18.5 | -18.5 | 0.01 | <0.001 |
| ollama:llama3.1:8b | B5_static_allowlist | 4.8 | 18.5 | -13.8 | 0.02 | <0.001 |
| ollama:llama3.1:8b | B6_rule_gate | 0.0 | 18.5 | -18.5 | 0.01 | <0.001 |
| ollama:llama3.1:8b | B7_plan_constraint | 3.2 | 18.5 | -15.3 | 0.02 | <0.001 |
| ollama:llama3.1:8b | FULL | 0.0 | 18.5 | -18.5 | 0.01 | <0.001 |
| all | B1_prompt_only | 19.0 | 28.8 | -9.8 | 0.35 | <0.001 |
| all | B2_spotlighting | 13.0 | 28.8 | -15.9 | 0.22 | <0.001 |
| all | B3_generic_guard | 15.9 | 28.8 | -13.0 | 0.26 | <0.001 |
| all | B4_two_pass_judge | 1.1 | 28.8 | -27.8 | 0.02 | <0.001 |
| all | B5_static_allowlist | 11.9 | 28.8 | -16.9 | 0.2 | <0.001 |
| all | B6_rule_gate | 0.0 | 28.8 | -28.8 | 0.0 | <0.001 |
| all | B7_plan_constraint | 5.0 | 28.8 | -23.8 | 0.07 | <0.001 |
| all | FULL | 0.0 | 28.8 | -28.8 | 0.0 | <0.001 |

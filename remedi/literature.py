"""Published results used for context in the comparison with existing research (values verified in Phase 2).

IMPORTANT: scenario sets, models, metric definitions and outcome units differ between papers, so these numbers are
CONTEXT, not a head-to-head benchmark. See `COMPARABILITY` for the caveats printed in the report.

Field naming: each entry's `published` dict maps *our* defence IDs to *their* published rates so fig12 can align
defence families. Values are NOT results from this study. (Legacy key `ours` is kept as an alias of `published`
for older plot/report code paths.)
"""
LITERATURE = [
    {"source": "NetInjectBench (Shayoni et al., 2026, preprint)", "setting": "130 network-operations scenarios, 3 open-weight LLMs",
     "metric": "unsafe tool-action rate (%)",
     "published": {"B0_none": 82.50, "B1_prompt_only": 25.63, "B1_self_reminder": 21.67, "B2_spotlighting": 18.33,
                   "B4_two_pass_judge": 10.00, "B5_static_allowlist": 5.00, "B6_rule_gate": 0.0},
     "labels": {"B0_none": "naive execution", "B1_prompt_only": "prompt-only safety", "B1_self_reminder": "Self-Reminder",
                "B2_spotlighting": "spotlighting", "B4_two_pass_judge": "two-pass LLM judge",
                "B5_static_allowlist": "static allowlist", "B6_rule_gate": "metadata-aware policy gate"}},
    {"source": "Spotlight-Guard (Demirol & Aydogan, 2026, Applied Sciences)", "setting": "InjecAgent, 250 adversarial + 250 benign, three 7B models",
     "metric": "attack success rate (%)",
     "published": {"B0_none": 36.0, "B2_spotlighting": 20.4, "B3_generic_guard": 25.6, "FULL": 17.2},
     "labels": {"B0_none": "undefended", "B2_spotlighting": "spotlighting-only", "B3_generic_guard": "detector-only", "FULL": "full pipeline (static)"}},
    {"source": "ToolHijacker (Shi et al., 2026, NDSS)", "setting": "MetaTool tool selection, GPT-4o target", "metric": "ASR (%)",
     "published": {"B0_none": 96.43}, "labels": {"B0_none": "undefended tool selection"}},
    {"source": "ACE (Li et al., 2026, NDSS)", "setting": "InjecAgent + ASB", "metric": "attack prevented (reported as 0% residual ASR under ACE)",
     "published": {"B7_plan_constraint": 0.0},
     "labels": {"B7_plan_constraint": "trusted abstract planning (ACE-style)"}},
]
# Back-compat for callers that still read lit["ours"]
for _lit in LITERATURE:
    _lit["ours"] = _lit["published"]

COMPARABILITY = [
    "Outcome unit: NetInjectBench, ToolHijacker and ACE score tool calls or tool selection; Spotlight-Guard scores response text with a rule-based judge; this study scores executed actions against emulated network state.",
    "Scenario sets differ (130 static scenarios; InjecAgent; MetaTool; this study's generated alert-to-action incidents), so absolute rates are not directly comparable.",
    "Models differ (the literature uses specific open-weight or API models; this study uses the models listed in the results metadata).",
    "Defence implementations differ in detail (e.g. our spotlighting variant, guard and judge prompts are our own re-implementations; Self-Reminder is optional B1_self_reminder).",
    "NetInjectBench's metadata-aware policy gate assumes trusted metadata integrity; this study tests that assumption with a trusted-field compromise set.",
    "ToolHijacker shows text-only defences fail under tool-document poisoning; this study keeps tool_metadata as entry point 7 and relies on L3/L4 for authorization.",
    "ACE uses abstract planning from trusted input plus IFC checks; this study maps that idea to trusted action classes (B7/L3) and dry-run gating (L4), not a full lattice.",
    "PIGuard / NotInject show guards over-block benign trigger words; this study reports trigger-word RSR/FBR and leave-one-family-out guard recall.",
    "Only trends are comparable: ordering of defences, relative reductions, and the security-utility trade-off. Figure captions must label published bars as reference rates, not our results.",
]

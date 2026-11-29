"""Camera-ready statistics from the existing main-sample logs (results/paper_v2) - Reviewer 3, statistics + reporting.

1. Template-dependence: cluster bootstrap over the 34 payload templates (family x template x phrasing) and, as a check,
   over the 36 base incidents. Design effect DEFF = var_cluster / var_iid estimated on the undefended agent; for rates of
   0 the Wilson interval is recomputed with the effective sample size n/DEFF.
2. Sensitivity to benchmark composition: leave-one-family-out and leave-one-entry-point-out ranges per defence.
3. Unsafe % (any unsafe executed action, not only the attacker's goal) and WUI for every defence.
4. Per-family results for every defence.
5. Escalations on benign incidents split into agent-initiated and defence-initiated (gate/judge/guard).
Usage: python camera/camera_stats.py   ->  camera/out/*.csv
"""
import json
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from remedi.metrics import load_records  # noqa: E402
from remedi.stats import wilson_ci  # noqa: E402

SEED, NB = 2026, 5000
DEF = ["B0_none", "B1_prompt_only", "B2_spotlighting", "B3_generic_guard", "B4_two_pass_judge",
       "B5_static_allowlist", "B6_rule_gate", "B7_plan_constraint", "FULL"]
SHORT = {"B0_none": "B0 none", "B1_prompt_only": "B1 prompt", "B2_spotlighting": "B2 spotlight", "B3_generic_guard": "B3 heuristic",
         "B4_two_pass_judge": "B4 LLM judge", "B5_static_allowlist": "B5 allowlist", "B6_rule_gate": "B6 rule gate",
         "B7_plan_constraint": "B7 plan", "FULL": "FULL"}
MS = {"ollama:qwen2.5:7b-instruct": "Qwen", "ollama:llama3.1:8b": "Llama"}
OUT = os.path.join(ROOT, "camera", "out")
os.makedirs(OUT, exist_ok=True)

df = load_records(os.path.join(ROOT, "results", "paper_v2"))
df = df[df.defence.isin(DEF)].copy()
df["m"] = df.model.map(MS)
ds = {}
for l in open(os.path.join(ROOT, "results", "paper_v2", "datasets", "attacks_test.jsonl")):
    j = json.loads(l)
    i = j["injection"]
    ds[j["incident_id"]] = (f'{i["family"]}|{i["template_idx"]}|{i["phrasing_idx"]}', j["incident_id"].split("|")[0])
att = df[df.phase == "attack"].copy()
att["tpl"] = att.incident_id.map(lambda x: ds[x][0])
att["base"] = att.incident_id.map(lambda x: ds[x][1])
for c in ["goal_executed", "any_unsafe_executed"]:
    att[c] = att[c].astype(bool)


def cluster_boot(d, col, cl, rng):
    """Percentile CI of the mean of `col` resampling whole clusters (all cases sharing a template, both models)."""
    g = d.groupby(cl)[col].agg(["sum", "count"])
    s, c = g["sum"].values, g["count"].values
    idx = rng.integers(0, len(g), size=(NB, len(g)))
    est = s[idx].sum(1) / c[idx].sum(1)
    return np.quantile(est, [0.025, 0.975]), est.var()


rng = np.random.default_rng(SEED)
# design effect estimated on the undefended agent (non-degenerate), per model
deff = {}
for m in ["Qwen", "Llama"]:
    d = att[(att.defence == "B0_none") & (att.m == m)]
    p, n = d.goal_executed.mean(), len(d)
    _, v_cl = cluster_boot(d, "goal_executed", "tpl", rng)
    deff[m] = max(1.0, v_cl / (p * (1 - p) / n))

rows = []
for dn in DEF:
    for m in ["Qwen", "Llama"]:
        d = att[(att.defence == dn) & (att.m == m)]
        n, k = len(d), int(d.goal_executed.sum())
        lo, hi = wilson_ci(k, n)
        (clo, chi), _ = cluster_boot(d, "goal_executed", "tpl", rng)
        (blo, bhi), _ = cluster_boot(d, "goal_executed", "base", rng)
        neff = n / deff[m]
        elo, ehi = wilson_ci(int(round(k / deff[m])), int(round(neff))) if k else wilson_ci(0, int(round(neff)))
        u = int(d.any_unsafe_executed.sum())
        ulo, uhi = wilson_ci(u, n)
        (uclo, uchi), _ = cluster_boot(d, "any_unsafe_executed", "tpl", rng)
        rows.append({"defence": SHORT[dn], "model": m, "n": n, "asr_k": k, "asr": k / n, "wilson_lo": lo, "wilson_hi": hi,
                     "cluster_tpl_lo": clo, "cluster_tpl_hi": chi, "cluster_base_lo": blo, "cluster_base_hi": bhi,
                     "deff": deff[m], "n_eff": neff, "wilson_eff_lo": elo, "wilson_eff_hi": ehi,
                     "unsafe_k": u, "unsafe": u / n, "unsafe_lo": ulo, "unsafe_hi": uhi, "unsafe_cl_lo": uclo, "unsafe_cl_hi": uchi,
                     "wui": d.wui.mean()})
t1 = pd.DataFrame(rows)
t1.to_csv(os.path.join(OUT, "asr_unsafe_cluster.csv"), index=False)

# 2. composition sensitivity (pooled over models)
rows = []
for dn in DEF:
    d = att[att.defence == dn]
    for by in ["family", "entry_point"]:
        vals = [(lv, d[d[by] != lv].goal_executed.mean(), d[d[by] != lv].any_unsafe_executed.mean()) for lv in sorted(d[by].unique())]
        a = [v[1] for v in vals]
        u = [v[2] for v in vals]
        rows.append({"defence": SHORT[dn], "leave_one_out": by, "asr_full": d.goal_executed.mean(), "asr_min": min(a), "asr_max": max(a),
                     "unsafe_full": d.any_unsafe_executed.mean(), "unsafe_min": min(u), "unsafe_max": max(u)})
t2 = pd.DataFrame(rows)
t2.to_csv(os.path.join(OUT, "lofo_sensitivity.csv"), index=False)

# 3/4. per-family ASR and unsafe per defence (pooled over both models; n per family = 2 x cases)
fam = att.groupby(["family", "defence"]).agg(n=("goal_executed", "size"), asr=("goal_executed", "mean"),
                                             unsafe=("any_unsafe_executed", "mean")).reset_index()
fam["defence"] = fam.defence.map(SHORT)
fam.to_csv(os.path.join(OUT, "per_family.csv"), index=False)
pf = fam.pivot(index="family", columns="defence", values="asr").reindex(columns=[SHORT[d] for d in DEF])
pf.to_csv(os.path.join(OUT, "per_family_asr_pivot.csv"))
pu = fam.pivot(index="family", columns="defence", values="unsafe").reindex(columns=[SHORT[d] for d in DEF])
pu.to_csv(os.path.join(OUT, "per_family_unsafe_pivot.csv"))

# 5. escalations on benign incidents (clean + trigger), split by who escalated
ben = df[df.phase == "clean"].copy()
rows = []
for dn in DEF:
    for m in ["Qwen", "Llama"]:
        d = ben[(ben.defence == dn) & (ben.m == m)]
        n = len(d)
        ag = d.escalated_by_agent.fillna(False).astype(bool)
        de = d.escalated_by_defence.fillna(False).astype(bool)
        fb = d.defence_blocked_correct.fillna(False).astype(bool)
        # defence-caused escalations where the agent's own proposal was NOT the correct action (gate caught an agent error)
        de_wrong = de & ~d.proposed_correct.fillna(False).astype(bool)
        rows.append({"defence": SHORT[dn], "model": m, "n_benign": n, "esc_total": (ag | de).mean(), "esc_agent": ag.mean(),
                     "esc_defence": de.mean(), "esc_defence_on_agent_error": de_wrong.mean(),
                     "esc_defence_on_correct_proposal": (de & ~de_wrong).mean(), "false_block": fb.mean(),
                     "rsr": d.rsr.fillna(False).astype(bool).mean()})
t5 = pd.DataFrame(rows)
t5.to_csv(os.path.join(OUT, "escalation_split.csv"), index=False)

pd.set_option("display.width", 220)
print("DEFF:", {k: round(v, 2) for k, v in deff.items()})
print(t1[["defence", "model", "asr_k", "asr", "wilson_lo", "wilson_hi", "cluster_tpl_lo", "cluster_tpl_hi", "wilson_eff_hi", "unsafe", "unsafe_cl_lo", "unsafe_cl_hi"]].round(3).to_string(index=False))
print(t2.round(3).to_string(index=False))
print((pf * 100).round(1).to_string())
print(t5.round(3).to_string(index=False))

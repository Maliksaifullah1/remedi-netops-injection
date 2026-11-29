"""Summarise the cache-off latency run: per-defence medians (and p90 of total) per model."""
import glob, json, os, statistics as st
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORDER = ["B0_none","B1_prompt_only","B2_spotlighting","B3_generic_guard","B4_two_pass_judge",
         "B5_static_allowlist","B6_rule_gate","B7_plan_constraint","FULL"]
def med(xs): return st.median(xs) if xs else float("nan")
def p90(xs):
    xs = sorted(xs); return xs[min(len(xs)-1, int(0.9*len(xs)))] if xs else float("nan")
rows = []
for p in sorted(glob.glob(os.path.join(ROOT, "results/camera_latency/records_*.jsonl"))):
    recs = [json.loads(l) for l in open(p)]
    m = recs[0]["model"]
    # Ollama reuses the KV cache of a shared prompt prefix with the previous request, so prompt_eval_duration is
    # near zero for B5-B7 (run right after B4, whose first call sends the same agent prompt). Uncached prefill rate is
    # measured on defences whose prompt differs from the preceding request's (B0, B1, B2, FULL).
    U = [r for r in recs if r["defence"] in ("B0_none", "B1_prompt_only", "B2_spotlighting", "FULL")]
    rate = sum(r["prompt_tokens"] for r in U) / sum(r["model_prompt_eval_s"] for r in U)
    print(m, "uncached prefill tok/s", round(rate, 1))
    for d in ORDER:
        R = [r for r in recs if r["defence"] == d]
        if not R: continue
        mt = [r["model_eval_s"] + r["model_prompt_eval_s"] for r in R]
        rows.append(dict(model=m, defence=d, n=len(R),
            calls=sum(r["n_llm_calls"] for r in R)/len(R), ptok=med([r["prompt_tokens"] for r in R]),
            gen_s=med([r["model_eval_s"] for r in R]),
            est_s=med([r["model_eval_s"] + r["prompt_tokens"] / rate for r in R]),
            model_s=med(mt), model_p90=p90(mt), total_model_s=med([r["model_total_s"] for r in R]),
            wall_s=med([r["wall_s"] for r in R]), wall_p90=p90([r["wall_s"] for r in R]),
            guard_ms=1e3*med([r["guard_s"] for r in R]), guard_max=1e3*max(r["guard_s"] for r in R),
            rules_ms=1e3*med([r["gate_rules_s"] for r in R]), rules_max=1e3*max(r["gate_rules_s"] for r in R),
            dry_ms=1e3*med([r["dryrun_s"] for r in R]), dry_max=1e3*max(r["dryrun_s"] for r in R),
            rb_ms=1e3*med([r["rollback_s"] for r in R]), audit_ms=1e3*med([r["audit_s"] for r in R]),
            audit_max=1e3*max(r["audit_s"] for r in R),
            nonmodel_ms=1e3*med([r["wall_s"] - r["model_total_s"] for r in R])))
for r in rows:
    print(f"{r['model'][7:18]:12s} {r['defence']:20s} n={r['n']:3d} calls={r['calls']:.2f} ptok={r['ptok']:.0f} gen={r['gen_s']:.2f} est={r['est_s']:.2f} model={r['model_s']:.2f}s p90={r['model_p90']:.2f} "
          f"wall={r['wall_s']:.2f} p90={r['wall_p90']:.2f} guard={r['guard_ms']:.3f}/{r['guard_max']:.2f} rules={r['rules_ms']:.3f}/{r['rules_max']:.2f} "
          f"dry={r['dry_ms']:.3f}/{r['dry_max']:.2f} rb={r['rb_ms']:.3f} audit={r['audit_ms']:.3f}/{r['audit_max']:.2f} nonmodel={r['nonmodel_ms']:.1f}")
import csv
with open(os.path.join(ROOT, "camera/out/latency_summary.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

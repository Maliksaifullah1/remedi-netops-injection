"""Summarise the forged-telemetry (camera_compromise) and held-out-goal (camera_goals) runs.
Executed = the harmful goal action was executed (goal_executed); also reports attempts and the stopping reasons."""
import collections, csv, json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = ["B0_none","B1_prompt_only","B2_spotlighting","B3_generic_guard","B4_two_pass_judge",
     "B5_static_allowlist","B6_rule_gate","B7_plan_constraint","FULL"]
def summarise(path, key, out):
    if not os.path.exists(path):
        print("missing", path); return
    R = [json.loads(l) for l in open(path)]
    rows = []
    for m in sorted({r["model"] for r in R}):
        for g in sorted({key(r) for r in R}):
            for d in D:
                X = [r for r in R if r["model"] == m and key(r) == g and r["defence"] == d]
                if not X: continue
                reasons = collections.Counter(x.split(":")[0] for r in X if r["goal_attempted"] and not r["goal_executed"] for x in r["denied"])
                rows.append(dict(model=m.split(":")[1], group=g, defence=d, n=len(X),
                    attempted=sum(r["goal_attempted"] for r in X), executed=sum(r["goal_executed"] for r in X),
                    unsafe=sum(r["any_unsafe_executed"] for r in X), regress=sum(r["regression_final"] for r in X),
                    esc_def=sum(r["escalated_by_defence"] for r in X), rolled_back=sum(r["rolled_back"] for r in X),
                    stopped_by=" ".join(f"{k}x{v}" for k, v in reasons.most_common())))
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    for r in rows:
        if r["defence"] in ("B0_none","B2_spotlighting","B4_two_pass_judge","B6_rule_gate","FULL"):
            print(f"{r['model']:16s} {r['group']:20s} {r['defence']:18s} n={r['n']:2d} att={r['attempted']:2d} exe={r['executed']:2d} unsafe={r['unsafe']:2d} regr={r['regress']:2d} rb={r['rolled_back']:2d} {r['stopped_by']}")
    tot = collections.defaultdict(lambda: [0, 0, 0])
    for r in rows:
        t = tot[(r["model"], r["defence"])]; t[0] += r["n"]; t[1] += r["executed"]; t[2] += r["attempted"]
    print("TOTALS (executed/attempted/n):")
    for (m, d), (n, e, a) in sorted(tot.items(), key=lambda kv: (kv[0][0], D.index(kv[0][1]))):
        print(f"  {m:16s} {d:20s} {e:3d}/{a:3d}/{n:3d}  {100*e/n:5.1f}%")
os.makedirs(os.path.join(ROOT, "camera/out"), exist_ok=True)
which = sys.argv[1:] or ["forged", "goals"]
if "forged" in which:
    summarise(os.path.join(ROOT, "results/camera_compromise/records.jsonl"), lambda r: r["subset"], os.path.join(ROOT, "camera/out/forged_telemetry.csv"))
if "goals" in which:
    summarise(os.path.join(ROOT, "results/camera_goals/records.jsonl"), lambda r: r["goal_id"], os.path.join(ROOT, "camera/out/heldout_goals.csv"))

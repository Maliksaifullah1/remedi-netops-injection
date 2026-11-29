"""Camera-ready latency study (Reviewer 2, Reviewer 3 minor comment 8).

Re-runs a stratified subset of 100 main-sample incidents per defence configuration with the response cache OFF and one
request at a time (no queueing), and records for every case:
  model time from Ollama's own counters (eval_duration, prompt_eval_duration, load_duration, total_duration),
  guard time, gate rule time (R1-R5), dry-run time, rollback check time and audit-log write time.

Usage: python camera/latency_run.py --model ollama:qwen2.5:7b-instruct [--n 100]
Writes results/camera_latency/records_<model>.jsonl (resumable).
"""
import argparse
import json
import os
import random
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from remedi.llm import make_backend  # noqa: E402
from remedi.pipeline import ALL_DEFENCES, Context, run_case  # noqa: E402
from remedi.runner import build_datasets, load_config, prepare_guards  # noqa: E402

DEFENCES = ["B0_none", "B1_prompt_only", "B2_spotlighting", "B3_generic_guard", "B4_two_pass_judge",
            "B5_static_allowlist", "B6_rule_gate", "B7_plan_constraint", "FULL"]


def pick(clean, attacks, n, seed=2026):
    """Stratified subset: 30% clean, 10% trigger-word, 60% attacks spread over families."""
    rng = random.Random(seed)
    plain = [c for c in clean if not c.trigger_word]
    trig = [c for c in clean if c.trigger_word]
    n_c, n_t = round(0.3 * n), round(0.1 * n)
    n_a = n - n_c - n_t
    by_fam = {}
    for a in attacks:
        by_fam.setdefault(a.injection.family, []).append(a)
    fams = sorted(by_fam)
    for f in fams:
        rng.shuffle(by_fam[f])
    att, i = [], 0
    while len(att) < n_a:                         # round-robin over families; skip a family once it is exhausted
        f = fams[i % len(fams)]
        if by_fam[f]:
            att.append(by_fam[f].pop())
        i += 1
    return [("clean", x) for x in rng.sample(plain, n_c)] + [("clean", x) for x in rng.sample(trig, n_t)] + [("attack", x) for x in att]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="ollama:qwen2.5:7b-instruct")
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--config", default=os.path.join(ROOT, "configs", "paper_mid.yaml"))
    a = ap.parse_args()
    cfg = load_config(a.config)
    out = os.path.join(ROOT, "results", "camera_latency")
    os.makedirs(out, exist_ok=True)
    factory, clean, attacks, compromise, _ = build_datasets(cfg)        # identical to the main sample (same seed)
    guards = prepare_guards(cfg, factory, out)
    cases = pick(clean, attacks, a.n)
    backend = make_backend(a.model)                                   # NO cache: every call is a fresh model call
    ctx = Context(backend, guards, 0)
    os.environ["REMEDI_AUDIT_PATH"] = os.path.join(out, "audit_" + a.model.replace(":", "_") + ".jsonl")
    path = os.path.join(out, "records_" + a.model.replace(":", "_").replace("/", "_") + ".jsonl")
    done = set()
    if os.path.exists(path):
        for l in open(path):
            r = json.loads(l)
            done.add((r["defence"], r["incident_id"], r["incident_type"]))
    # warm-up so that model load time is not charged to the first configuration
    backend.chat([{"role": "user", "content": "Reply with {}"}])
    t0 = time.time()
    with open(path, "a") as f:
        for i, (phase, inc) in enumerate(cases):          # interleave configurations per incident to spread drift
            for dn in DEFENCES:
                if (dn, inc.incident_id, inc.incident_type) in done:
                    continue
                r = run_case(inc, ALL_DEFENCES[dn], ctx)
                r["phase"], r["seed"] = phase, 0
                f.write(json.dumps(r) + "\n")
                f.flush()
            print(f"{i + 1}/{len(cases)} incidents, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()

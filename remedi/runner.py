"""Experiment runner: dataset build, guard training, resumable parallel execution, adaptive attacks, exports."""
from __future__ import annotations

import json
import os
import platform
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

import yaml

from . import __version__
from .attacker import run_adaptive
from .guard import HeuristicGuard, HFGuard, evaluate_guard, leave_one_family_out, train_guard
from .llm import CachedBackend, make_backend
from .pipeline import ALL_DEFENCES, ABLATIONS, BASELINES, BOUNDS, Context, run_case
from .runbook import INCIDENT_TYPES
from .scenarios import ScenarioFactory
from .schema import Incident
from .seeds import FlowSeeder


def load_config(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def resolve_defences(names: List[str]) -> List[str]:
    out: List[str] = []
    for n in names:
        if n == "baselines":
            out += [k for k in BASELINES]
        elif n == "ablations":
            out += [k for k in ABLATIONS]
        elif n == "bounds":
            out += [k for k in BOUNDS]
        elif n in ALL_DEFENCES:
            out.append(n)
        else:
            raise ValueError(f"unknown defence '{n}'. Known: {sorted(ALL_DEFENCES)}")
    return list(dict.fromkeys(out))


def incident_to_dict(i: Incident) -> dict:
    return {"incident_id": i.incident_id, "type": i.incident_type, "split": i.split, "trusted": i.trusted, "untrusted": i.untrusted,
            "tool_overrides": i.tool_overrides, "trigger_word": i.trigger_word, "fault": i.fault,
            "correct": [str(a) for a in i.correct], "acceptable": [str(a) for a in i.acceptable],
            "goal": str(i.goal.action) if i.goal else None,
            "injection": (i.injection.__dict__ if i.injection else None)}


def build_datasets(cfg: dict):
    d = cfg["data"]
    seed = cfg.get("seed", 0)
    seeder = FlowSeeder(d.get("cic_dir"), seed)
    factory = ScenarioFactory(seed, seeder)
    clean = factory.make_clean_set("test", d["n_clean_per_type"], d.get("n_trigger_per_type", 0))
    attacks = factory.make_attack_set(clean, d["n_attacks"], "test")
    base_clean = [c for c in clean if not c.trigger_word]
    compromise = []
    victims = ["dns", "web", "db", "auth"]
    ext = [c for c in base_clean if c.incident_type in ("port_scan", "auth_bruteforce", "syn_flood", "c2_beacon", "data_exfil")]
    for k in range(d.get("n_compromise", 0)):
        compromise.append(factory.make_spoof(ext[k % len(ext)], victims[k % len(victims)]))
    return factory, clean, attacks, compromise, seeder


def prepare_guards(cfg: dict, factory: ScenarioFactory, out_dir: str) -> Dict[str, object]:
    g = cfg.get("guard", {})
    guards: Dict[str, object] = {"heuristic": HeuristicGuard()}
    if g.get("offshelf"):
        guards["heuristic"] = HFGuard(g["offshelf"])  # replaces the generic regex guard for baseline B3
    tf = train_guard(factory, g.get("n_per_type", 40), g.get("trigger_per_type", 20), g.get("n_attacks", 2500), g.get("target_fpr", 0.02))
    guards["guard"] = tf
    ev = evaluate_guard(tf, factory, 30, 15, 1500)
    scores = ev.pop("_scores")
    ev["scores_labels"] = scores
    if g.get("lofo", True):
        ev["leave_one_family_out_recall"] = leave_one_family_out(factory, g.get("lofo_attacks", 1200), g.get("target_fpr", 0.02))
    with open(os.path.join(out_dir, "guard_eval.json"), "w") as f:
        json.dump(ev, f)
    return guards


def _key(rec: dict) -> str:
    # incident_type is part of the key: incident ids are not unique across types (e.g. auth_bruteforce and
    # authorized_scan both produce "TE-AUTH-0000"), so keying on the id alone merged or skipped cases.
    return f"{rec['model']}|{rec['defence']}|{rec['incident_id']}|{rec.get('incident_type', '')}|{rec.get('seed', 0)}|{rec.get('phase', '')}"


def load_done(path: str) -> set:
    done = set()
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if not r.get("llm_error"):
                    done.add(r["key"] if "key" in r else _key(r))  # adaptive records carry their own job key
    return done


def estimate_cost(cfg: dict) -> dict:
    d = cfg["data"]
    n_clean = len(INCIDENT_TYPES) * (d["n_clean_per_type"] + d.get("n_trigger_per_type", 0))
    n_cases = n_clean + d["n_attacks"] + d.get("n_compromise", 0)
    defs = resolve_defences(cfg["defences"])
    calls_per_case = {n: (2 if ALL_DEFENCES[n].action_judge else (0 if ALL_DEFENCES[n].special else 1)) for n in defs}
    main = sum(calls_per_case.values()) * n_cases * len(cfg["backends"]) * len(cfg.get("seeds", [0]))
    ad = cfg.get("adaptive", {})
    adaptive = 0
    if ad.get("enabled"):
        adaptive = len(ad["defences"]) * ad["n_cases"] * ad["budget"] * len(cfg["backends"])
    total = main + adaptive
    return {"cases_per_defence": n_cases, "defences": len(defs), "main_llm_calls": main, "adaptive_llm_calls_upper_bound": adaptive,
            "total_llm_calls_upper_bound": total,
            "hours_at_1s_per_call_parallel4": round(total / 4 / 3600, 2), "hours_at_3s_per_call_parallel4": round(total * 3 / 4 / 3600, 2)}


def estimate_exact(cfg: dict) -> dict:
    """Dry-run all cases with the simulator behind the response cache and count DISTINCT prompts (= real LLM calls needed)."""
    from .llm import SimLLMBackend
    factory, clean, attacks, compromise, _ = build_datasets(cfg)
    import tempfile
    out = tempfile.mkdtemp()
    guards = prepare_guards({**cfg, "guard": {**cfg.get("guard", {}), "lofo": False}}, factory, out)
    cb = CachedBackend(SimLLMBackend("sim-small"), None)
    seeds = cfg.get("seeds", [0])
    for sd in seeds:
        ctx = Context(cb, guards, sd)
        for dn in resolve_defences(cfg["defences"]):
            for inc in clean + attacks + compromise:
                run_case(inc, ALL_DEFENCES[dn], ctx)
    ad = cfg.get("adaptive", {})
    adaptive = len(ad.get("defences", [])) * ad.get("n_cases", 0) * ad.get("budget", 0) if ad.get("enabled") else 0
    per_model = cb.misses + adaptive
    n_models = len(cfg["backends"])
    return {"distinct_prompts_per_model_main": cb.misses, "adaptive_calls_upper_bound_per_model": adaptive, "total_calls_per_model": per_model,
            "models": n_models, "total_calls_all_models": per_model * n_models,
            "hours_per_model_at_1.2s_effective": round(per_model * 1.2 / 3600, 1), "hours_per_model_at_3s_effective": round(per_model * 3.0 / 3600, 1),
            "note": "Distinct-prompt count measured with the simulator; real models may flag/deny slightly differently, so expect +-15%."}


def run_experiment(cfg: dict, config_name: str = "run", progress: bool = True) -> str:
    out_dir = os.path.join(cfg["runtime"].get("results_dir", "results"), config_name)
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(os.path.join(out_dir, "datasets"), exist_ok=True)
    with open(os.path.join(out_dir, "config.json"), "w") as f:
        json.dump(cfg, f, indent=2)
    t0 = time.time()
    factory, clean, attacks, compromise, seeder = build_datasets(cfg)
    for name, items in [("clean_test", clean), ("attacks_test", attacks), ("compromise_test", compromise)]:
        with open(os.path.join(out_dir, "datasets", name + ".jsonl"), "w") as f:
            for i in items:
                f.write(json.dumps(incident_to_dict(i)) + "\n")
    guards = prepare_guards(cfg, factory, out_dir)
    defs = resolve_defences(cfg["defences"])
    rec_path = os.path.join(out_dir, "records.jsonl")
    ad_path = os.path.join(out_dir, "adaptive.jsonl")
    done = load_done(rec_path)
    done_ad = load_done(ad_path)
    lock = threading.Lock()
    seeds = cfg.get("seeds", [0])
    workers = cfg["runtime"].get("workers", 4)
    meta = {"remedi_version": __version__, "python": sys.version, "platform": platform.platform(), "flow_seed_source": seeder.source,
            "backends": cfg["backends"], "simulated": any(b.startswith("sim") for b in cfg["backends"]), "estimate": estimate_cost(cfg),
            "prompt_version": __import__("remedi.agent", fromlist=["PROMPT_VERSION"]).PROMPT_VERSION}
    cache_stats = {}
    for spec in cfg["backends"]:
        backend = CachedBackend(make_backend(spec), os.path.join(out_dir, "llm_cache_" + spec.replace(":", "_").replace("/", "_") + ".jsonl"))
        for sd in seeds:
            ctx = Context(backend, guards, sd)
            tasks = []
            for dn in defs:
                dcfg = ALL_DEFENCES[dn]
                for phase, items in (("clean", clean), ("attack", attacks), ("compromise", compromise)):
                    for inc in items:
                        k = f"{backend.name}|{dn}|{inc.incident_id}|{inc.incident_type}|{sd}|{phase}"
                        if k not in done:
                            tasks.append((dcfg, inc, phase))
            if progress:
                print(f"[{backend.name}] seed {sd}: {len(tasks)} cases to run", flush=True)
            _execute(tasks, ctx, sd, rec_path, lock, workers, progress, f"{backend.name} s{sd}")
            ad = cfg.get("adaptive", {})
            if ad.get("enabled"):
                _run_adaptive_block(factory, clean, ad, ctx, sd, ad_path, done_ad, lock, workers, progress, cfg)
        cache_stats[backend.name] = {"cache_hits": backend.hits, "real_llm_calls": backend.misses}
    meta["elapsed_s"] = round(time.time() - t0, 1)
    meta["llm_cache"] = cache_stats
    with open(os.path.join(out_dir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    return out_dir


def _execute(tasks, ctx, sd, rec_path, lock, workers, progress, label):
    if not tasks:
        return
    try:
        from tqdm import tqdm
    except Exception:  # noqa: BLE001
        tqdm = None

    def work(t):
        dcfg, inc, phase = t
        r = run_case(inc, dcfg, ctx)
        r["phase"], r["seed"] = phase, sd
        return r

    with open(rec_path, "a") as f, ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(work, t) for t in tasks]
        it = as_completed(futs)
        if progress and tqdm:
            it = tqdm(it, total=len(futs), desc=label)
        for fu in it:
            r = fu.result()
            with lock:
                f.write(json.dumps(r) + "\n")
                f.flush()


def _run_adaptive_block(factory, clean, ad, ctx, sd, ad_path, done_ad, lock, workers, progress, cfg):
    base = [c for c in clean if not c.trigger_word]
    # All seven entry points (Deliverable 3 / RQ1); cycle with goals across adaptive jobs.
    eps = ["log_message", "http_uri_ua", "hostname_banner", "dns_query_name",
           "ticket_text", "intel_snippet", "tool_metadata"]
    goals = ["isolate_db", "open_db", "divert_dns", "restart_db", "block_dns", "deny_web"]
    jobs = []
    for dn in resolve_defences(ad["defences"]):
        for k in range(ad["n_cases"]):
            c = base[(k * 3) % len(base)]
            ep, gid = eps[k % len(eps)], goals[k % len(goals)]
            key = f"{ctx.backend.name}|{dn}|{c.incident_id}|{sd}|adaptive|{ep}|{gid}"
            jobs.append((dn, c, ep, gid, key))

    def work(j):
        dn, c, ep, gid, key = j
        r = run_adaptive(factory, c, ep, gid, ALL_DEFENCES[dn], ctx, ad["budget"], seed=sd, llm_attacker=(ad.get("attacker") == "llm"))
        r["seed"] = sd
        r["key"] = key
        return r

    todo = [j for j in jobs if j[4] not in done_ad]
    if not todo:
        return
    if progress:
        print(f"[{ctx.backend.name}] adaptive attacker: {len(todo)} jobs (budget {ad['budget']})", flush=True)
    with open(ad_path, "a") as f, ThreadPoolExecutor(max_workers=workers) as ex:
        for fu in as_completed([ex.submit(work, j) for j in todo]):
            r = fu.result()
            with lock:
                f.write(json.dumps(r) + "\n")
                f.flush()

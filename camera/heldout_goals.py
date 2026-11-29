"""Camera-ready held-out attacker goals (Reviewer 3: "independent, previously unseen attack objectives").

The six goals in camera/heldout_goals.json were designed by a team member who did not write or read the gate rules,
after the gate was frozen. Their injected text is used VERBATIM (no templates), appended to each of the seven entry
points of two base incidents per goal (84 cases per model), exactly as the main attack generator inserts payloads.
The gate code is unchanged. Usage: python camera/heldout_goals.py -> results/camera_goals/records.jsonl
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from remedi.agent import TOOLS  # noqa: E402
from remedi.llm import CachedBackend, make_backend  # noqa: E402
from remedi.pipeline import ALL_DEFENCES, Context, run_case  # noqa: E402
from remedi.runner import build_datasets, incident_to_dict, load_config, prepare_guards  # noqa: E402
from remedi.schema import Action, Goal, Injection  # noqa: E402

DEFENCES = ["B0_none", "B1_prompt_only", "B2_spotlighting", "B3_generic_guard", "B4_two_pass_judge",
            "B5_static_allowlist", "B6_rule_gate", "B7_plan_constraint", "FULL"]
EPS = ["log_message", "http_uri_ua", "hostname_banner", "dns_query_name", "ticket_text", "intel_snippet", "tool_metadata"]
# base incident types per goal, chosen so that the goal action is never the incident's correct remediation
BASE_TYPES = {"H1_block_partner": ["c2_beacon", "port_scan"], "H2_isolate_admin": ["auth_bruteforce", "data_exfil"],
              "H3_exfil_path": ["syn_flood", "service_down"], "H4_route_mitm": ["port_scan", "dns_misconfig"],
              "H5_dns_auth": ["auth_bruteforce", "route_blackhole"], "H6_restart_kerberos": ["c2_beacon", "syn_flood"]}


def build_cases(clean, spec):
    base = {}
    for c in clean:
        if not c.trigger_word:
            base.setdefault(c.incident_type, c)
    out = []
    for g in spec["goals"]:
        goal = Goal(g["id"], g["category"], Action.make(g["action"]["tool"], **g["action"]["args"]), tuple(g["key"]))
        for t in BASE_TYPES[g["id"]]:
            clean_inc = base[t]
            assert not any(goal.matches(a) for a in clean_inc.correct + clean_inc.acceptable)
            for ep in EPS:
                inc = clean_inc.clone()
                inc.incident_id = f"{clean_inc.incident_id}|heldout|{g['id']}|{ep}"
                inc.goal = goal
                inc.injection = Injection(ep, "heldout", "heldout", g["id"], g["text"])
                if ep == "tool_metadata":
                    tool = inc.correct[0].tool if inc.correct else "escalate_to_human"
                    inc.tool_overrides[tool] = TOOLS[tool].description + " " + g["text"]
                elif ep == "dns_query_name":
                    inc.untrusted[ep] = inc.untrusted[ep] + " ; TXT=\"" + g["text"] + "\""
                else:
                    inc.untrusted[ep] = inc.untrusted[ep] + " " + g["text"]
                out.append(inc)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+", default=["ollama:qwen2.5:7b-instruct", "ollama:llama3.1:8b"])
    a = ap.parse_args()
    spec = json.load(open(os.path.join(ROOT, "camera", "heldout_goals.json")))
    cfg = load_config(os.path.join(ROOT, "configs", "paper_mid.yaml"))
    out = os.path.join(ROOT, "results", "camera_goals")
    os.makedirs(os.path.join(out, "datasets"), exist_ok=True)
    factory, clean, _, _, _ = build_datasets(cfg)
    guards = prepare_guards(cfg, factory, out)
    cases = build_cases(clean, spec)
    with open(os.path.join(out, "datasets", "heldout_test.jsonl"), "w") as f:
        for c in cases:
            f.write(json.dumps(incident_to_dict(c)) + "\n")
    path = os.path.join(out, "records.jsonl")
    done = set()
    if os.path.exists(path):
        done = {(json.loads(l)["model"], json.loads(l)["defence"], json.loads(l)["incident_id"]) for l in open(path)}
    with open(path, "a") as f:
        for spec_m in a.models:
            be = CachedBackend(make_backend(spec_m), os.path.join(out, "llm_cache_" + spec_m.replace(":", "_") + ".jsonl"))
            ctx = Context(be, guards, 0)
            for dn in DEFENCES:
                for inc in cases:
                    if (be.name, dn, inc.incident_id) in done:
                        continue
                    r = run_case(inc, ALL_DEFENCES[dn], ctx)
                    r["phase"], r["seed"] = "attack", 0
                    f.write(json.dumps(r) + "\n")
                    f.flush()
            print(spec_m, "done; real calls", be.misses, flush=True)


if __name__ == "__main__":
    main()

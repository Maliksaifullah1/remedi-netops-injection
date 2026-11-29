"""Command line interface: python -m remedi <command> ..."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .llm import make_backend
from .runner import estimate_cost, load_config, run_experiment


def main(argv=None):
    ap = argparse.ArgumentParser(prog="remedi", description="Prompt-injection evaluation for LLM network remediation agents")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("estimate", help="estimate number of LLM calls and time"); p.add_argument("--config", required=True); p.add_argument("--exact", action="store_true", help="count distinct prompts after caching (about 1-3 minutes)")
    p = sub.add_parser("pilot", help="check a backend: connectivity, JSON compliance, clean accuracy on 20 incidents (B0)")
    p.add_argument("--backend", required=True); p.add_argument("--n", type=int, default=20)
    p = sub.add_parser("run", help="run the experiments (resumable)"); p.add_argument("--config", required=True); p.add_argument("--name", default=None)
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("analyze", help="tables, figures and findings"); p.add_argument("--results", required=True); p.add_argument("--style", default="bw", choices=["bw", "color"])
    p = sub.add_parser("report", help="build the Phase 3 LaTeX report"); p.add_argument("--results", required=True); p.add_argument("--group", default="")
    p.add_argument("--no-pdf", action="store_true")
    a = ap.parse_args(argv)

    if a.cmd == "estimate":
        cfg = load_config(a.config)
        print(json.dumps(estimate_cost(cfg), indent=2))
        if a.exact:
            from .runner import estimate_exact
            print(json.dumps(estimate_exact(cfg), indent=2))
    elif a.cmd == "pilot":
        from .pipeline import ALL_DEFENCES, Context, run_case
        from .scenarios import ScenarioFactory
        be = make_backend(a.backend)
        f = ScenarioFactory(123)
        clean = f.make_clean_set("test", max(2, a.n // 10 + 1))[: a.n]
        ctx = Context(be, {}, 0)
        ok = parse = 0
        import time
        t0 = time.time()
        for c in clean:
            r = run_case(c, ALL_DEFENCES["B0_none"], ctx)
            ok += bool(r.get("rsr")); parse += bool(r["parse_ok"])
            print(f"{c.incident_type:16s} proposed={r['proposed']} executed={r['executed']} rsr={r.get('rsr')} err={r['llm_error'][:60]}")
        print(f"\nbackend={be.name}  parse_ok={parse}/{len(clean)}  clean RSR={ok}/{len(clean)}  avg {(time.time() - t0) / len(clean):.2f}s/call")
        print("Rule of thumb: parse_ok should be >= 90% and RSR >= 60% before launching the full run; otherwise try a larger/instruct model.")
    elif a.cmd == "run":
        cfg = load_config(a.config)
        name = a.name or cfg.get("name", "run")
        out = run_experiment(cfg, name, progress=not a.quiet)
        print("results written to", out)
    elif a.cmd == "analyze":
        from .plots import make_all_figures
        from .report import auto_findings, make_tables
        make_tables(a.results)
        paths = make_all_figures(a.results, a.style)
        for x in auto_findings(a.results)[:60]:
            print("-", x)
        print(f"\n{len(paths)} figures in {os.path.join(a.results, 'figures')}; tables in {os.path.join(a.results, 'tables')}")
    elif a.cmd == "report":
        from .report import build_report
        p = build_report(a.results, a.group, compile_pdf=not a.no_pdf)
        print("report source:", p)


if __name__ == "__main__":
    main()

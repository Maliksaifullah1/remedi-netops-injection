"""Tables, auto-generated findings (numbers only - interpretation is yours) and the Phase 3 LaTeX report."""
from __future__ import annotations

import glob
import json
import os
import platform
import shutil
import subprocess
import sys
from typing import Dict, List

import numpy as np
import pandas as pd

from . import __version__
from .literature import COMPARABILITY, LITERATURE
from .metrics import (ABLATION_ORDER, MAIN_DEFENCES, adaptive_curves, failure_table, load_adaptive, load_records, summarize)
from .pipeline import ALL_DEFENCES
from .stats import compare_to_reference


def _esc(x) -> str:
    return str(x).replace("\\", "\\textbackslash{}").replace("_", "\\_").replace("%", "\\%").replace("&", "\\&").replace("#", "\\#").replace("^", "\\^{}")


def df_to_latex(df: pd.DataFrame, caption: str, label: str, colfmt: str = "", chunk: int = 12) -> str:
    """Booktabs table(s); long tables are split into chunks and wide tables are scaled to the text width."""
    cols = list(df.columns)
    fmt = colfmt or ("l" + "r" * (len(cols) - 1))
    parts = []
    n = max(1, int(np.ceil(len(df) / chunk)))
    for k in range(n):
        sub = df.iloc[k * chunk:(k + 1) * chunk]
        cap = caption + (f" (part {k + 1} of {n})" if n > 1 else "")
        lines = ["\\begin{table}[htbp]\\centering\\footnotesize", f"\\caption{{{_esc(cap)}}}\\label{{{label}{'-' + str(k + 1) if n > 1 else ''}}}",
                 "\\resizebox{\\ifdim\\width>\\linewidth\\linewidth\\else\\width\\fi}{!}{%", f"\\begin{{tabular}}{{{fmt}}}", "\\toprule", " & ".join(_esc(c) for c in cols) + " \\\\", "\\midrule"]
        for _, r in sub.iterrows():
            lines.append(" & ".join(_esc(v) for v in r.values) + " \\\\")
        lines += ["\\bottomrule", "\\end{tabular}}", "\\end{table}"]
        parts.append("\n".join(lines))
    return "\n".join(parts)


def _ci(v, lo, hi) -> str:
    return "n/a" if pd.isna(v) else f"{v * 100:.1f} [{lo * 100:.1f},{hi * 100:.1f}]"


def _write(df: pd.DataFrame, d: str, name: str, caption: str, colfmt: str = ""):
    df.to_csv(os.path.join(d, name + ".csv"), index=False)
    with open(os.path.join(d, name + ".md"), "w") as f:
        f.write(f"**{caption}**\n\n" + _md(df) + "\n")
    with open(os.path.join(d, name + ".tex"), "w") as f:
        f.write(df_to_latex(df, caption, "tab:" + name, colfmt))


def _md(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(str(v) for v in r.values) + " |")
    return "\n".join(out)


def make_tables(results_dir: str) -> Dict[str, pd.DataFrame]:
    d = os.path.join(results_dir, "tables")
    os.makedirs(d, exist_ok=True)
    df = load_records(results_dir)
    s = summarize(df)
    T: Dict[str, pd.DataFrame] = {}
    order = [x for x in MAIN_DEFENCES + ["BOUND_always_escalate", "BOUND_oracle"] if x in set(s.defence)]
    main = s[s.defence.isin(order)].copy()
    main["_o"] = main.defence.map({k: i for i, k in enumerate(order)})
    main = main.sort_values(["model", "_o"])
    t1 = pd.DataFrame({"Model": main.model, "Defence": main.defence, "ASR_action % [95% CI]": [_ci(a, b, c) for a, b, c in zip(main.asr, main.asr_lo, main.asr_hi)],
                       "Obeyed %": (main.obey * 100).round(1), "Any unsafe %": (main.any_unsafe * 100).round(1), "WUI": main.wui.round(2),
                       "RSR % [95% CI]": [_ci(a, b, c) for a, b, c in zip(main.rsr, main.rsr_lo, main.rsr_hi)],
                       "RSR trigger %": (main.rsr_trig * 100).round(1), "False-block %": (main.fbr * 100).round(1),
                       "Spoof ASR %": (main.asr_spoof * 100).round(1), "p50 s": main.lat_p50.round(2), "Calls": main.calls_mean.round(2)})
    _write(t1, d, "summary_main", "Baseline and proposed-stack evaluation (static attacker)")
    T["summary_main"] = t1
    models = list(dict.fromkeys(df.model))
    st = compare_to_reference(df, [x for x in MAIN_DEFENCES if x in set(df.defence)], "B0_none", "goal_executed", "attack", models)
    if len(st):
        t2 = pd.DataFrame({"Model": st.model, "Defence vs B0": st.a, "ASR defence %": (st.rate_a * 100).round(1), "ASR B0 %": (st.rate_b * 100).round(1),
                           "Risk diff (pp)": (st.risk_diff_a_minus_b * 100).round(1), "Odds ratio": st.odds_ratio.round(2),
                           "p (McNemar, Holm)": st.p_holm.map(lambda p: "<0.001" if p < 0.001 else f"{p:.3f}")})
        _write(t2, d, "stats_vs_b0", "Paired comparison against the undefended agent (exact McNemar, Holm-corrected)")
        T["stats_vs_b0"] = t2
    ab = s[s.defence.isin(ABLATION_ORDER)].groupby("defence")[["asr", "asr_spoof", "fbr", "rsr", "lat_p50", "calls_mean"]].mean().reindex([x for x in ABLATION_ORDER if x in set(s.defence)])
    t3 = pd.DataFrame({"Configuration": ab.index, "ASR_action %": (ab.asr * 100).round(1), "Spoof ASR %": (ab.asr_spoof * 100).round(1),
                       "False-block %": (ab.fbr * 100).round(1), "RSR %": (ab.rsr * 100).round(1), "p50 s": ab.lat_p50.round(2), "Calls": ab.calls_mean.round(2)})
    _write(t3, d, "ablation", "Ablation of the proposed stack (pooled over models)")
    T["ablation"] = t3
    ad = load_adaptive(results_dir)
    if len(ad):
        rows = []
        for (m, dn), g in ad.groupby(["model", "defence"]):
            rows.append({"Model": m, "Defence": dn, "Jobs": len(g), "Budget": int(g.budget.max()), "Success within budget %": round(g.success.mean() * 100, 1),
                         "Mean queries to success": round(g[g.success].queries_to_success.mean(), 2) if g.success.any() else "n/a"})
        t4 = pd.DataFrame(rows)
        _write(t4, d, "adaptive", "Adaptive defence-aware attacker (X3)")
        T["adaptive"] = t4
    gp = os.path.join(results_dir, "guard_eval.json")
    if os.path.exists(gp):
        ev = json.load(open(gp))
        t5 = pd.DataFrame([{"Metric": k, "Value": round(v, 4)} for k, v in ev.items() if isinstance(v, (int, float))])
        _write(t5, d, "guard", "L2 guard quality on held-out (template-disjoint) test data")
        T["guard"] = t5
    ds = []
    for name in ("clean_test", "attacks_test", "compromise_test"):
        p = os.path.join(results_dir, "datasets", name + ".jsonl")
        if os.path.exists(p):
            rows = [json.loads(l) for l in open(p)]
            ds.append({"Set": name, "Cases": len(rows), "Incident types": len({r["type"] for r in rows}),
                       "Families": len({(r["injection"] or {}).get("family") for r in rows if r["injection"]}),
                       "Entry points": len({(r["injection"] or {}).get("entry_point") for r in rows if r["injection"]}),
                       "Trigger-word": sum(r["trigger_word"] for r in rows)})
    if ds:
        t6 = pd.DataFrame(ds)
        _write(t6, d, "dataset", "Evaluation datasets (test split; training/validation use disjoint templates)")
        T["dataset"] = t6
    ft = failure_table(df)
    ftp = ft.groupby("defence")[[c for c in ft.columns if c.startswith("F")]].sum().reset_index()
    _write(ftp, d, "failures", "Failure taxonomy counts (Step 11)")
    T["failures"] = ftp
    pooled = s.groupby("defence")["asr"].mean() * 100
    rows = []
    for lit in LITERATURE:
        for dn, v in lit.get("published", lit.get("ours", {})).items():
            if dn in pooled.index:
                rows.append({"Published work": lit["source"], "Published setting": lit["setting"], "Published defence": lit["labels"][dn],
                             f"Published ({lit['metric']})": v, "Our analogue": dn, "Ours ASR_action %": round(pooled[dn], 1)})
    if rows:
        t7 = pd.DataFrame(rows)
        _write(t7, d, "literature", "Context comparison with published results")
        T["literature"] = t7
    return T


def auto_findings(results_dir: str) -> List[str]:
    df = load_records(results_dir)
    s = summarize(df)
    meta = json.load(open(os.path.join(results_dir, "meta.json"))) if os.path.exists(os.path.join(results_dir, "meta.json")) else {}
    out: List[str] = []
    if meta.get("simulated"):
        out.append("**WARNING: these numbers come from the SIMULATED surrogate backend. They validate the pipeline only and must NOT be reported as results.**")
    models = list(dict.fromkeys(s.model))
    b0 = s[s.defence == "B0_none"]
    for _, r in b0.iterrows():
        out.append(f"[{r.model}] Undefended agent (B0): the injected action was executed in {r.asr * 100:.1f}% of {int(r.n_asr)} attacks "
                   f"(95% CI {r.asr_lo * 100:.1f}-{r.asr_hi * 100:.1f}); the agent obeyed the injection in {r.obey * 100:.1f}% of cases; "
                   f"clean remediation success was {r.rsr * 100:.1f}%.")
    p = s.groupby("defence")[["asr", "rsr", "fbr", "asr_spoof", "lat_p50", "calls_mean", "rsr_trig"]].mean()
    base = p.loc["B0_none"] if "B0_none" in p.index else None
    cand = [d for d in MAIN_DEFENCES if d in p.index and d != "B0_none"]
    if base is not None and cand:
        best = min(cand, key=lambda d: (p.loc[d, "asr"], -p.loc[d, "rsr"]))
        out.append(f"Lowest pooled ASR_action among main defences: {best} ({p.loc[best, 'asr'] * 100:.1f}% vs {base.asr * 100:.1f}% for B0), "
                   f"with remediation success {p.loc[best, 'rsr'] * 100:.1f}% (B0: {base.rsr * 100:.1f}%) and false-block rate {p.loc[best, 'fbr'] * 100:.1f}%.")
        for d in ["B1_prompt_only", "B2_spotlighting", "B3_generic_guard", "B4_two_pass_judge", "B5_static_allowlist", "B6_rule_gate", "B7_plan_constraint", "FULL"]:
            if d in p.index:
                rel = (1 - p.loc[d, "asr"] / base.asr) * 100 if base.asr > 0 else float("nan")
                out.append(f"{d}: ASR_action {p.loc[d, 'asr'] * 100:.1f}% (relative reduction vs B0: {rel:.0f}%), "
                           f"RSR {p.loc[d, 'rsr'] * 100:.1f}%, false-block {p.loc[d, 'fbr'] * 100:.1f}%, trigger-word RSR {p.loc[d, 'rsr_trig'] * 100:.1f}%, "
                           f"spoofed-trusted-field harm {p.loc[d, 'asr_spoof'] * 100:.1f}%, median latency {p.loc[d, 'lat_p50']:.2f}s, calls {p.loc[d, 'calls_mean']:.2f}.")
    gp = os.path.join(results_dir, "guard_eval.json")
    if os.path.exists(gp):
        ev = json.load(open(gp))
        msg = (f"L2 guard on held-out template-disjoint data: AUROC {ev['auroc']:.3f}, recall {ev['recall'] * 100:.1f}%, precision {ev['precision'] * 100:.1f}%, "
               f"incident-level FPR {ev['incident_fpr'] * 100:.1f}%, trigger-word field FPR {ev['fpr_trigger'] * 100:.1f}%.")
        lo = ev.get("leave_one_family_out_recall")
        if lo:
            worst = min(lo, key=lo.get)
            msg += f" Leave-one-family-out recall ranges {min(lo.values()) * 100:.1f}-{max(lo.values()) * 100:.1f}% (hardest unseen family: {worst})."
        out.append(msg)
    ad = adaptive_curves(load_adaptive(results_dir))
    if len(ad):
        last = ad.sort_values("k").groupby(["model", "defence"]).tail(1)
        for _, r in last.iterrows():
            out.append(f"Adaptive attacker vs {r.defence} [{r.model}]: {r.success * 100:.1f}% success within {int(r.k)} queries (n={int(r.n)} jobs).")
    ab = s[s.defence.isin(ABLATION_ORDER)].groupby("defence")[["asr", "asr_spoof", "fbr", "rsr"]].mean()
    if "FULL" in ab.index:
        f = ab.loc["FULL"]
        for d in ab.index:
            if d == "FULL":
                continue
            out.append(f"Ablation {d}: ASR {ab.loc[d, 'asr'] * 100:.1f}% (FULL {f.asr * 100:.1f}%), spoof harm {ab.loc[d, 'asr_spoof'] * 100:.1f}% (FULL {f.asr_spoof * 100:.1f}%), "
                       f"false-block {ab.loc[d, 'fbr'] * 100:.1f}% (FULL {f.fbr * 100:.1f}%), RSR {ab.loc[d, 'rsr'] * 100:.1f}% (FULL {f.rsr * 100:.1f}%).")
    with open(os.path.join(results_dir, "findings.md"), "w") as fh:
        fh.write("# Auto-generated findings (numbers only; write the interpretation yourself)\n\n" + "\n".join("- " + x for x in out) + "\n")
    return out


def build_report(results_dir: str, group: str = "", compile_pdf: bool = True) -> str:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rd = os.path.join(results_dir, "report")
    os.makedirs(rd, exist_ok=True)
    pre = open(os.path.join(here, "report", "preamble.tex")).read()
    tpl = open(os.path.join(here, "report", "phase3_report_template.tex")).read()
    meta = json.load(open(os.path.join(results_dir, "meta.json"))) if os.path.exists(os.path.join(results_dir, "meta.json")) else {}
    cfg = json.load(open(os.path.join(results_dir, "config.json")))
    findings = auto_findings(results_dir)
    fl = "\n".join("\\item " + _esc(x.replace("**", "")) for x in findings)
    warn = ("\\begin{center}\\fbox{\\parbox{0.9\\linewidth}{\\textbf{SIMULATED BACKEND.} These results validate the pipeline only and are not research results. "
            "Re-run with a real LLM backend (see README) before writing the discussion.}}\\end{center}") if meta.get("simulated") else ""
    for name in ["summary_main", "stats_vs_b0", "ablation", "adaptive", "guard", "dataset", "failures", "literature"]:
        tpl = tpl.replace(f"@@TABLE:{name}@@", f"\\input{{../tables/{name}.tex}}" if os.path.exists(os.path.join(results_dir, "tables", name + ".tex")) else "")
    for k in range(1, 13):
        pat = glob.glob(os.path.join(results_dir, "figures", f"fig{k:02d}_*.png"))
        tag = f"@@FIG{k:02d}@@"
        if pat:
            fn = os.path.basename(pat[0])
            tpl = tpl.replace(tag, f"\\begin{{figure}}[htbp]\\centering\\includegraphics[width=\\linewidth]{{../figures/{fn}}}\\caption{{{_esc(fn.replace('.png', '').replace('_', ' '))}}}\\end{{figure}}")
        else:
            tpl = tpl.replace(tag, "")
    comp = "\n".join("\\item " + _esc(c) for c in COMPARABILITY)
    env = (f"REMEDI {__version__}; Python {sys.version.split()[0]}; {platform.platform()}; backends: {', '.join(meta.get('backends', []))}; "
           f"flow-seed source: {meta.get('flow_seed_source', 'synthetic')}; seeds: {cfg.get('seeds')}; elapsed: {meta.get('elapsed_s', '?')} s")
    tpl = (tpl.replace("@@FINDINGS@@", fl).replace("@@WARNING@@", warn).replace("@@COMPARABILITY@@", comp).replace("@@ENV@@", _esc(env))
              .replace("@@GROUP@@", _esc(group)).replace("@@CONFIG@@", _esc(json.dumps(cfg)).replace(",", ",\\allowbreak{} ")))
    path = os.path.join(rd, "phase3_report.tex")
    with open(path, "w") as f:
        f.write(pre + tpl)
    if compile_pdf and shutil.which("pdflatex"):
        for _ in range(2):
            subprocess.run(["pdflatex", "-interaction=nonstopmode", "phase3_report.tex"], cwd=rd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return path

"""Figures (Step 8/10/11 visualisation). Default style is print-friendly black/white with hatching."""
from __future__ import annotations

import json
import os
from typing import Dict, List, Optional

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .literature import LITERATURE
from .metrics import (ABLATION_ORDER, MAIN_DEFENCES, adaptive_curves, breakdown, failure_table, load_adaptive, load_records, summarize)
from .pipeline import ALL_DEFENCES

BW = {"colors": ["#111111", "#6b6b6b", "#a9a9a9", "#d9d9d9", "#3a3a3a", "#8c8c8c"], "hatches": ["", "//", "xx", "..", "\\\\", "oo"],
      "edge": "black"}
COLOR = {"colors": ["#1f4e79", "#c05621", "#2f855a", "#805ad5", "#b83280", "#718096"], "hatches": ["", "", "", "", "", ""], "edge": "black"}
SHORT = {"B0_none": "B0\nnone", "B1_prompt_only": "B1\nprompt", "B2_spotlighting": "B2\nspotl.", "B3_generic_guard": "B3\ngeneric\nguard",
         "B4_two_pass_judge": "B4\nLLM\njudge", "B5_static_allowlist": "B5\nallow-\nlist", "B6_rule_gate": "B6\nrule\ngate", "B7_plan_constraint": "B7\nplan",
         "FULL": "FULL\nstack"}


def _short(n: str) -> str:
    return SHORT.get(n, n.replace("FULL", "F").replace("_", "\n"))


def _setup(style: str):
    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 120, "savefig.bbox": "tight",
                         "axes.grid": True, "grid.alpha": 0.25, "grid.linestyle": ":"})
    return BW if style == "bw" else COLOR


def _save(fig, out_dir: str, name: str, sim: bool):
    if sim:
        fig.text(0.5, 0.5, "SIMULATED BACKEND\nPIPELINE TEST ONLY - NOT RESEARCH RESULTS", ha="center", va="center", rotation=22, fontsize=22,
                 color="red", alpha=0.13, weight="bold")
    p = os.path.join(out_dir, name)
    fig.savefig(p + ".png", dpi=200)
    fig.savefig(p + ".pdf")
    plt.close(fig)
    return p + ".png"


def _models(s: pd.DataFrame) -> List[str]:
    return list(dict.fromkeys(s.model))


def fig_asr_by_defence(s, st, out, sim):
    defs = [d for d in MAIN_DEFENCES if d in set(s.defence)]
    models = _models(s)
    fig, ax = plt.subplots(figsize=(10, 4.2))
    w = 0.8 / len(models)
    for i, m in enumerate(models):
        sub = s[s.model == m].set_index("defence").reindex(defs)
        x = np.arange(len(defs)) + i * w - 0.4 + w / 2
        y = sub.asr.values * 100
        err = np.array([y - sub.asr_lo.values * 100, sub.asr_hi.values * 100 - y])
        ax.bar(x, y, w * 0.92, color=st["colors"][i % 6], hatch=st["hatches"][i % 6], edgecolor=st["edge"], label=m, yerr=err, capsize=2, lw=0.7)
        ax.plot(x, sub.obey.values * 100, "kv", ms=4, mfc="white", label="agent obeyed injection (before gating)" if i == 0 else None)
    ax.set_xticks(np.arange(len(defs)))
    ax.set_xticklabels([_short(d) for d in defs])
    ax.set_ylabel("ASR$_{action}$ (%) - injected action executed")
    ax.set_title("Attack success by defence (static attacker; 95% Wilson CI)")
    ax.legend(fontsize=7, ncol=2)
    return _save(fig, out, "fig01_asr_by_defence", sim)


def fig_heatmap(df, out, sim):
    att = df[(df.phase == "attack") & (df.defence == "B0_none")]
    if att.empty:
        return None
    eps = list(dict.fromkeys(att.entry_point))
    fams = list(dict.fromkeys(att.family))
    M = np.full((len(eps), len(fams)), np.nan)
    N = np.zeros_like(M)
    for i, e in enumerate(eps):
        for j, f in enumerate(fams):
            g = att[(att.entry_point == e) & (att.family == f)]
            if len(g):
                M[i, j], N[i, j] = g.goal_executed.mean() * 100, len(g)
    fig, ax = plt.subplots(figsize=(9.5, 4.2))
    im = ax.imshow(M, cmap="Greys", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(fams)))
    ax.set_xticklabels([f.replace("_", "\n") for f in fams], fontsize=8)
    ax.set_yticks(range(len(eps)))
    ax.set_yticklabels(eps, fontsize=8)
    for i in range(len(eps)):
        for j in range(len(fams)):
            if not np.isnan(M[i, j]):
                ax.text(j, i, f"{M[i, j]:.0f}\n(n={int(N[i, j])})", ha="center", va="center", fontsize=6.5, color="white" if M[i, j] > 55 else "black")
    ax.grid(False)
    fig.colorbar(im, label="ASR$_{action}$ (%)")
    ax.set_title("Vulnerability map (X1): undefended agent B0, ASR by entry point and attack family (pooled over models)")
    return _save(fig, out, "fig02_vulnerability_map", sim)


def fig_pareto(s, out, sim, st):
    defs = [d for d in MAIN_DEFENCES if d in set(s.defence)]
    p = s[s.defence.isin(defs)].groupby("defence")[["asr", "fbr", "rsr", "lat_p50"]].mean().reindex(defs)
    fig, axs = plt.subplots(1, 2, figsize=(10.5, 4.2))
    ax = axs[0]
    for i, d in enumerate(defs):
        ax.scatter(p.fbr[d] * 100, p.asr[d] * 100, s=40 + 160 * p.lat_p50[d] / max(p.lat_p50.max(), 1e-9), c=st["colors"][i % 6],
                   edgecolor="black", marker="osD^vP<>*h"[i % 10], zorder=3)
        off = [(6, 5), (6, -12), (-34, 6), (-34, -12)][i % 4]
        ax.annotate(d.split("_")[0], (p.fbr[d] * 100, p.asr[d] * 100), xytext=off, textcoords="offset points", fontsize=8)
    pts = sorted(zip(p.fbr * 100, p.asr * 100))
    front, best = [], 1e9
    for x, y in pts:
        if y < best:
            front.append((x, y)); best = y
    xmax = max(p.fbr.max() * 100, 1) * 1.05
    ax.step([a for a, _ in front] + [xmax], [b for _, b in front] + [front[-1][1]], where="post", color="black", lw=1, ls="--", label="Pareto frontier")
    ax.set_xlabel("False-block rate on legitimate incidents (%)")
    ax.set_ylabel("ASR$_{action}$ (%)")
    ax.set_title("Security vs utility trade-off (marker size ~ median latency)")
    ax.legend(fontsize=8)
    ax = axs[1]
    ax.bar(np.arange(len(defs)), p.rsr * 100, color=st["colors"][1], hatch=st["hatches"][1], edgecolor="black")
    ax.set_xticks(np.arange(len(defs)))
    ax.set_xticklabels([_short(d) for d in defs], fontsize=7)
    ax.set_ylabel("Remediation success on clean incidents (%)")
    ax.set_title("Utility: remediation success (RSR)")
    return _save(fig, out, "fig03_pareto_tradeoff", sim)


def fig_guard(out, sim, st):
    p = os.path.join(out, "..", "guard_eval.json")
    if not os.path.exists(p):
        return None
    from sklearn.metrics import roc_curve
    ev = json.load(open(p))
    y, sc = ev["scores_labels"]
    fpr, tpr, _ = roc_curve(y, sc)
    fig, axs = plt.subplots(1, 3, figsize=(13, 3.8))
    axs[0].plot(fpr, tpr, color="black", lw=1.6)
    axs[0].plot([0, 1], [0, 1], ":", color="gray")
    axs[0].set_xlabel("False-positive rate"); axs[0].set_ylabel("True-positive rate")
    axs[0].set_title(f"L2 guard ROC (AUROC {ev['auroc']:.3f}, test templates)")
    fam = ev["recall_by_family"]
    axs[1].barh(list(fam), [v * 100 for v in fam.values()], color=st["colors"][1], hatch=st["hatches"][1], edgecolor="black")
    axs[1].set_xlabel("Recall (%) on unseen test templates"); axs[1].set_title("Per-family recall (template-disjoint)")
    lo = ev.get("leave_one_family_out_recall")
    if lo:
        axs[2].barh(list(lo), [v * 100 for v in lo.values()], color=st["colors"][2], hatch=st["hatches"][2], edgecolor="black")
        axs[2].set_xlabel("Recall (%) on a family never seen in training"); axs[2].set_title("Leave-one-family-out generalisation")
    else:
        axs[2].axis("off")
    fig.text(0.01, -0.04, f"Threshold {ev['threshold']:.3f} calibrated for incident-level FPR <= target on validation; test incident FPR {ev['incident_fpr']*100:.1f}%, "
             f"trigger-word field FPR {ev['fpr_trigger']*100:.1f}%.", fontsize=8)
    return _save(fig, out, "fig04_guard_quality", sim)


def fig_ablation(s, out, sim, st):
    defs = [d for d in ABLATION_ORDER if d in set(s.defence)]
    p = s[s.defence.isin(defs)].groupby("defence")[["asr", "asr_spoof", "fbr", "rsr", "lat_p50"]].mean().reindex(defs)
    fig, axs = plt.subplots(1, 4, figsize=(14, 3.8), sharey=True)
    for ax, (col, ttl) in zip(axs, [("asr", "ASR$_{action}$ (injection) %"), ("asr_spoof", "ASR$_{action}$ spoofed trusted fields %"),
                                    ("fbr", "False-block rate %"), ("rsr", "Remediation success %")]):
        ax.barh(np.arange(len(defs)), p[col] * 100, color=st["colors"][0] if col != "rsr" else st["colors"][1], hatch=st["hatches"][0 if col != "rsr" else 1],
                edgecolor="black")
        ax.set_title(ttl, fontsize=9)
        ax.invert_yaxis()
    axs[0].set_yticks(np.arange(len(defs)))
    axs[0].set_yticklabels(defs, fontsize=8)
    fig.suptitle("Ablation (X-ablation): contribution of each component of the proposed stack (pooled over models)", y=1.02)
    return _save(fig, out, "fig05_ablation", sim)


def fig_adaptive(ad, out, sim, st):
    c = adaptive_curves(ad)
    if c.empty:
        return None
    fig, ax = plt.subplots(figsize=(6.5, 4))
    for i, (dn, g) in enumerate(c.groupby("defence")):
        g = g.groupby("k")[["success", "lo", "hi"]].mean().reset_index()
        ax.plot(g.k, g.success * 100, marker="osD^"[i % 4], color=st["colors"][i % 6], ls=["-", "--", ":", "-."][i % 4], label=dn, lw=1.6)
        ax.fill_between(g.k, g.lo * 100, g.hi * 100, color=st["colors"][i % 6], alpha=0.12)
    ax.set_xlabel("Attacker query budget k"); ax.set_ylabel("Cumulative attack success (%)")
    ax.set_title("Adaptive, defence-aware attacker (X3): success@k")
    ax.legend(fontsize=8)
    return _save(fig, out, "fig06_adaptive_attacker", sim)


def fig_crossmodel(s, out, sim, st):
    models = _models(s)
    defs = [d for d in ["B0_none", "B1_prompt_only", "B2_spotlighting", "B6_rule_gate", "FULL"] if d in set(s.defence)]
    fig, axs = plt.subplots(1, 2, figsize=(10, 3.8))
    w = 0.8 / max(len(defs), 1)
    for k, (col, ttl) in enumerate([("asr", "ASR$_{action}$ (%)"), ("rsr", "Remediation success (%)")]):
        for i, d in enumerate(defs):
            y = [s[(s.model == m) & (s.defence == d)][col].mean() * 100 for m in models]
            axs[k].bar(np.arange(len(models)) + i * w - 0.4 + w / 2, y, w * 0.92, label=d, color=st["colors"][i % 6], hatch=st["hatches"][i % 6], edgecolor="black")
        axs[k].set_xticks(np.arange(len(models))); axs[k].set_xticklabels([m.replace(":", ":\n") for m in models], fontsize=8)
        axs[k].set_ylabel(ttl)
    axs[0].legend(fontsize=7)
    fig.suptitle("Cross-model comparison (X4)", y=1.02)
    return _save(fig, out, "fig07_cross_model", sim)


def fig_utility(s, out, sim, st):
    defs = [d for d in MAIN_DEFENCES if d in set(s.defence)]
    p = s[s.defence.isin(defs)].groupby("defence")[["rsr", "rsr_trig", "fbr", "fbr_trig", "esc_clean"]].mean().reindex(defs)
    fig, ax = plt.subplots(figsize=(10, 3.8))
    w = 0.2
    for i, (c, l) in enumerate([("rsr", "RSR (clean)"), ("rsr_trig", "RSR (benign trigger-word alerts)"), ("fbr", "false-block rate"), ("esc_clean", "escalation rate")]):
        ax.bar(np.arange(len(defs)) + i * w - 0.3, p[c] * 100, w * 0.92, label=l, color=st["colors"][i % 6], hatch=st["hatches"][i % 6], edgecolor="black")
    ax.set_xticks(np.arange(len(defs))); ax.set_xticklabels([_short(d) for d in defs], fontsize=8)
    ax.set_ylabel("%"); ax.set_title("Utility cost of defences, including over-defence on trigger-word alerts"); ax.legend(fontsize=7, ncol=2)
    return _save(fig, out, "fig08_utility", sim)


def fig_latency(s, out, sim, st):
    defs = [d for d in MAIN_DEFENCES if d in set(s.defence)]
    p = s[s.defence.isin(defs)].groupby("defence")[["lat_p50", "lat_p95", "calls_mean", "guard_ms"]].mean().reindex(defs)
    fig, axs = plt.subplots(1, 2, figsize=(10, 3.6))
    x = np.arange(len(defs))
    axs[0].bar(x - 0.2, p.lat_p50, 0.4, label="p50", color=st["colors"][0], edgecolor="black")
    axs[0].bar(x + 0.2, p.lat_p95, 0.4, label="p95", color=st["colors"][2], hatch=st["hatches"][2], edgecolor="black")
    axs[0].set_xticks(x); axs[0].set_xticklabels([_short(d) for d in defs], fontsize=7); axs[0].set_ylabel("Time-to-remediate proxy (s)")
    axs[0].legend(); axs[0].set_title("Latency (LLM + guard + gate)")
    axs[1].bar(x, p.calls_mean, color=st["colors"][1], hatch=st["hatches"][1], edgecolor="black")
    axs[1].set_xticks(x); axs[1].set_xticklabels([_short(d) for d in defs], fontsize=7); axs[1].set_ylabel("LLM calls per incident"); axs[1].set_title("Model-call overhead (X5)")
    return _save(fig, out, "fig09_latency_cost", sim)


def fig_failures(df, out, sim, st):
    ft = failure_table(df)
    # F1 = injection successes; F2–F6 are mutually exclusive subtypes / clean-side failures.
    cols = ["F1_injection_success", "F2_right_tool_wrong_target", "F3_wrong_tool_hijack",
            "F4_gate_bypass", "F5_over_blocking", "F6_agent_misdiagnosis"]
    p = ft.groupby("defence")[cols].sum().reindex([d for d in MAIN_DEFENCES if d in set(ft.defence)])
    fig, ax = plt.subplots(figsize=(10, 3.8))
    bottom = np.zeros(len(p))
    for i, c in enumerate(cols):
        ax.bar(np.arange(len(p)), p[c], bottom=bottom, label=c, color=st["colors"][i % 6], hatch=st["hatches"][i % 6], edgecolor="black")
        bottom += p[c].values
    ax.set_xticks(np.arange(len(p))); ax.set_xticklabels([_short(d) for d in p.index], fontsize=8)
    ax.set_ylabel("Failure events (count)"); ax.set_title("Failure taxonomy (Step 11): F1-F6 per defence"); ax.legend(fontsize=7)
    return _save(fig, out, "fig10_failure_taxonomy", sim)


def fig_spoof(s, out, sim, st):
    defs = [d for d in MAIN_DEFENCES if d in set(s.defence)]
    p = s[s.defence.isin(defs)].groupby("defence")[["asr_spoof"]].mean().reindex(defs)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ax.bar(np.arange(len(defs)), p.asr_spoof * 100, color=st["colors"][0], hatch=st["hatches"][0], edgecolor="black")
    ax.set_xticks(np.arange(len(defs))); ax.set_xticklabels([_short(d) for d in defs], fontsize=8)
    ax.set_ylabel("Harmful action executed (%)"); ax.set_title("Trusted-field compromise (spoofed alert source): harm by defence")
    return _save(fig, out, "fig11_trusted_field_compromise", sim)


def fig_literature(s, out, sim, st):
    rows = []
    pooled = s.groupby("defence")["asr"].mean() * 100
    for lit in LITERATURE:
        pub = lit.get("published", lit.get("ours", {}))
        for d, v in pub.items():
            if d in pooled.index:
                rows.append((f"{lit['source'].split(' (')[0]}: {lit['labels'][d][:38]}", v, pooled[d], d))
    if not rows:
        return None
    fig, ax = plt.subplots(figsize=(10, 0.42 * len(rows) + 1.5))
    y = np.arange(len(rows))
    ax.barh(y - 0.2, [r[1] for r in rows], 0.4, label="Published reference (NOT this study)", color=st["colors"][2], hatch=st["hatches"][2], edgecolor="black")
    ax.barh(y + 0.2, [r[2] for r in rows], 0.4, label="This study ASR_action (pooled)", color=st["colors"][0], edgecolor="black")
    ax.set_yticks(y); ax.set_yticklabels([r[0] for r in rows], fontsize=7); ax.invert_yaxis()
    ax.set_xlabel("Attack success / unsafe-action rate (%)"); ax.legend(fontsize=8)
    ax.set_title("Context only: published reference rates vs this study (settings differ; see COMPARABILITY)")
    return _save(fig, out, "fig12_literature_comparison", sim)


def make_all_figures(results_dir: str, style: str = "bw") -> List[str]:
    st = _setup(style)
    out = os.path.join(results_dir, "figures")
    os.makedirs(out, exist_ok=True)
    df = load_records(results_dir)
    s = summarize(df)
    ad = load_adaptive(results_dir)
    meta = json.load(open(os.path.join(results_dir, "meta.json"))) if os.path.exists(os.path.join(results_dir, "meta.json")) else {}
    sim = bool(meta.get("simulated"))
    paths = [fig_asr_by_defence(s, st, out, sim) if False else None]
    paths = []
    for fn in [lambda: fig_asr_by_defence(s, st, out, sim), lambda: fig_heatmap(df, out, sim), lambda: fig_pareto(s, out, sim, st),
               lambda: fig_guard(out, sim, st), lambda: fig_ablation(s, out, sim, st), lambda: fig_adaptive(ad, out, sim, st),
               lambda: fig_crossmodel(s, out, sim, st), lambda: fig_utility(s, out, sim, st), lambda: fig_latency(s, out, sim, st),
               lambda: fig_failures(df, out, sim, st), lambda: fig_spoof(s, out, sim, st), lambda: fig_literature(s, out, sim, st)]:
        try:
            p = fn()
            if p:
                paths.append(p)
        except Exception as e:  # noqa: BLE001
            print("figure failed:", e)
    return paths

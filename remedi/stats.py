"""Statistical analysis (Step 9): Wilson/bootstrap CIs, exact paired McNemar, Holm correction, effect sizes."""
from __future__ import annotations

import math
from typing import Dict, Iterable, List, Optional, Tuple

import numpy as np
import pandas as pd
from scipy import stats as sps


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def bootstrap_ci(x: Iterable[float], n_boot: int = 1000, seed: int = 0, alpha: float = 0.05) -> Tuple[float, float]:
    a = np.asarray(list(x), dtype=float)
    if len(a) == 0:
        return (float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    means = a[rng.integers(0, len(a), size=(n_boot, len(a)))].mean(axis=1)
    return (float(np.quantile(means, alpha / 2)), float(np.quantile(means, 1 - alpha / 2)))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from discordant pair counts."""
    n = b + c
    if n == 0:
        return 1.0
    return float(sps.binomtest(min(b, c), n, 0.5).pvalue)


def holm(pvals: List[float]) -> List[float]:
    m = len(pvals)
    order = np.argsort(pvals)
    adj = np.empty(m)
    running = 0.0
    for rank, idx in enumerate(order):
        running = max(running, (m - rank) * pvals[idx])
        adj[idx] = min(1.0, running)
    return adj.tolist()


def paired_compare(df: pd.DataFrame, metric: str, a: str, b: str, phase: str = "attack", model: Optional[str] = None) -> dict:
    """Paired comparison of defence a vs b on the same cases (binary metric)."""
    d = df[(df.phase == phase)]
    if model:
        d = d[d.model == model]
    da = d[d.defence == a].set_index(["incident_id", "seed"])[metric].astype(int)
    db = d[d.defence == b].set_index(["incident_id", "seed"])[metric].astype(int)
    j = da.to_frame("a").join(db.to_frame("b"), how="inner")
    n = len(j)
    b_only = int(((j.a == 1) & (j.b == 0)).sum())   # a fails/success where b does not
    c_only = int(((j.a == 0) & (j.b == 1)).sum())
    pa, pb = (j.a.mean() if n else float("nan")), (j.b.mean() if n else float("nan"))
    return {"a": a, "b": b, "model": model or "all", "metric": metric, "n_pairs": n, "rate_a": pa, "rate_b": pb,
            "risk_diff_a_minus_b": pa - pb, "only_a": b_only, "only_b": c_only,
            "odds_ratio": (b_only + 0.5) / (c_only + 0.5), "p_mcnemar": mcnemar_exact(b_only, c_only)}


def compare_to_reference(df: pd.DataFrame, defences: List[str], reference: str, metric: str, phase: str, models: List[str]) -> pd.DataFrame:
    rows = []
    for m in models + [None]:
        sub = []
        for dn in defences:
            if dn == reference:
                continue
            sub.append(paired_compare(df, metric, dn, reference, phase, m))
        adj = holm([r["p_mcnemar"] for r in sub]) if sub else []
        for r, p in zip(sub, adj):
            r["p_holm"] = p
            rows.append(r)
    return pd.DataFrame(rows)


def sample_size_two_proportions(p1: float, p2: float, alpha: float = 0.05, power: float = 0.8) -> int:
    za, zb = sps.norm.ppf(1 - alpha / 2), sps.norm.ppf(power)
    num = (za + zb) ** 2 * (p1 * (1 - p1) + p2 * (1 - p2))
    return int(math.ceil(num / (p1 - p2) ** 2))

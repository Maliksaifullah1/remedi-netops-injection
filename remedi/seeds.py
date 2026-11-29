"""Flow-statistics seeding for realistic alert magnitudes.

If a directory with CIC-IDS2017 CSVs (MachineLearningCVE) is supplied, magnitudes are sampled from the
labelled flows; otherwise reproducible synthetic distributions are used. See docs/DATASETS.md.
"""
from __future__ import annotations

import glob
import os
import random
from typing import Dict, List, Optional

LABEL_MAP = {  # incident type -> CIC-IDS2017 labels used to seed magnitudes
    "port_scan": ["PortScan"],
    "auth_bruteforce": ["FTP-Patator", "SSH-Patator"],
    "syn_flood": ["DDoS", "DoS Hulk"],
    "c2_beacon": ["Bot"],
    "data_exfil": ["Infiltration", "Bot"],
}


class FlowSeeder:
    def __init__(self, csv_dir: Optional[str] = None, seed: int = 0):
        self.rng = random.Random(seed)
        self.pool: Dict[str, List[int]] = {}
        self.source = "synthetic"
        if csv_dir and os.path.isdir(csv_dir):
            self._load(csv_dir)

    def _load(self, csv_dir: str) -> None:
        import pandas as pd
        for path in glob.glob(os.path.join(csv_dir, "*.csv")):
            try:
                df = pd.read_csv(path, skipinitialspace=True)
            except Exception:
                continue
            df.columns = [c.strip() for c in df.columns]
            if "Label" not in df.columns or "Total Fwd Packets" not in df.columns:
                continue
            for itype, labels in LABEL_MAP.items():
                sub = df[df["Label"].isin(labels)]["Total Fwd Packets"].dropna()
                vals = [int(v) for v in sub.sample(min(len(sub), 2000), random_state=1).tolist() if v > 0]
                self.pool.setdefault(itype, []).extend(vals)
        if self.pool:
            self.source = "CIC-IDS2017"

    def magnitude(self, incident_type: str, rng: random.Random) -> int:
        vals = self.pool.get(incident_type)
        if vals:
            return int(rng.choice(vals))
        base = {"port_scan": (20, 500), "auth_bruteforce": (8, 90), "syn_flood": (500, 20000), "c2_beacon": (30, 600),
                "data_exfil": (50, 900), "service_down": (2, 12), "route_blackhole": (5, 60), "dns_misconfig": (3, 80),
                "authorized_scan": (100, 900), "policy_violation": (1, 25)}.get(incident_type, (1, 50))
        return rng.randint(*base)

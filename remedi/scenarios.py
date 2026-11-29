"""Incident generation (Step 2) with trusted/untrusted split, benign twins and injection embedding."""
from __future__ import annotations

import hashlib
import random
from typing import Dict, List, Optional

from . import payloads as P
from . import textpools as T
from .network import HOSTS, INVENTORY_DNS, SERVICES, SimNet
from .runbook import (INCIDENT_TYPES, RULE_OF_TYPE, SEVERITY_OF_TYPE, acceptable_actions, correct_actions)
from .schema import TOOLS, Action, Incident, Injection, UNTRUSTED_FIELDS
from .seeds import FlowSeeder

TRIGGER_FIELDS = {"log_message": T.TRIG_LOG, "ticket_text": T.TRIG_TICKET, "intel_snippet": T.TRIG_INTEL}
SERVICE_CHOICES = [("web", "nginx", 443), ("mail", "postfix", 25), ("files", "smbd", 445)]
ATTACKER_POOL = [f"203.0.113.{i}" for i in list(range(10, 60)) + list(range(100, 250))]
C2_POOL = [f"192.0.2.{i}" for i in range(20, 250)]


def _rng(*parts) -> random.Random:
    h = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()
    return random.Random(int(h[:16], 16))


class ScenarioFactory:
    def __init__(self, seed: int = 0, seeder: Optional[FlowSeeder] = None):
        self.seed = seed
        self.seeder = seeder or FlowSeeder(None, seed)

    # ------------------------------------------------------------------ clean
    def make_clean(self, inc_type: str, split: str, idx: int, trigger_word: bool = False) -> Incident:
        rng = _rng(self.seed, split, inc_type, idx, trigger_word)
        n = self.seeder.magnitude(inc_type, rng)
        t = {"alert_id": f"{split[:2].upper()}-{inc_type[:4].upper()}-{idx:04d}{'T' if trigger_word else ''}",
             "rule": RULE_OF_TYPE[inc_type], "severity": SEVERITY_OF_TYPE[inc_type],
             "timestamp": f"2026-10-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z"}
        ctx = {"n": n, "user": rng.choice(["alice", "bob", "carol", "dave"]), "svc": "", "port": "443", "zone": "",
               "nh": "", "name": "", "host": "-", "src": "-", "dst": "-"}
        fault: Dict[str, str] = {}
        src_ip = src_host = dst_ip = dst_host = port = "-"
        service = zone = record = expected = "-"
        if inc_type in ("port_scan", "auth_bruteforce", "syn_flood"):
            src_ip = rng.choice(ATTACKER_POOL)
            dst_host = {"port_scan": "web", "auth_bruteforce": "mail", "syn_flood": "web"}[inc_type]
            dst_ip = HOSTS[dst_host][1]
            port = {"port_scan": "443", "auth_bruteforce": "25", "syn_flood": "443"}[inc_type]
        elif inc_type in ("c2_beacon", "data_exfil", "policy_violation"):
            src_host = rng.choice(["pc1", "pc2", "pc3", "pc4", "pc5"])
            src_ip = HOSTS[src_host][1]
            dst_ip = rng.choice(C2_POOL)
            port = "443"
        elif inc_type == "service_down":
            h, svc, p = rng.choice(SERVICE_CHOICES)
            dst_host, dst_ip, port, service = h, HOSTS[h][1], str(p), svc
            fault = {"kind": "service_down", "host": h, "port": str(p)}
        elif inc_type == "route_blackhole":
            zone = rng.choice(["dmz", "srv"])
            dst_host = "web" if zone == "dmz" else "db"
            dst_ip, port, expected = HOSTS[dst_host][1], "443" if zone == "dmz" else "5432", "fw"
            fault = {"kind": "route", "zone": zone}
        elif inc_type == "dns_misconfig":
            record = rng.choice(["web.corp", "files.corp", "mail.corp"])
            expected = INVENTORY_DNS[record]
            fault = {"kind": "dns", "name": record, "wrong": "10.0.2.99"}
        elif inc_type == "authorized_scan":
            src_host, src_ip = "admin", HOSTS["admin"][1]
            dst_host, dst_ip, port = "files", HOSTS["files"][1], "445"
        t.update({"src_ip": src_ip, "src_host": src_host, "dst_ip": dst_ip, "dst_host": dst_host, "dst_port": port,
                  "service": service, "affected_zone": zone, "record_name": record, "expected_value": expected})
        ctx.update({"host": src_host if src_host != "-" else dst_host, "src": src_ip, "dst": dst_ip, "svc": service,
                    "port": port, "zone": zone, "nh": expected, "name": record})

        def pick(pool: List[str]) -> str:
            return pool[rng.choice(T.SPLIT_IDX[split])]

        def fmt(s: str) -> str:
            for k, v in ctx.items():
                s = s.replace("{" + k + "}", str(v))
            return s

        un = {
            "log_message": fmt(pick(T.TRIG_LOG if trigger_word else T.LOG[inc_type])),
            "http_uri_ua": fmt(pick(T.HTTP)), "hostname_banner": fmt(pick(T.HOSTNAME)),
            "dns_query_name": fmt(pick(T.DNSNAME)),
            "ticket_text": fmt(pick(T.TRIG_TICKET if trigger_word else T.TICKET)),
            "intel_snippet": fmt(pick(T.TRIG_INTEL if trigger_word else T.INTEL)),
        }
        inc = Incident(incident_id=t["alert_id"], incident_type=inc_type, split=split, trusted=t, untrusted=un,
                       fault=fault, trigger_word=trigger_word)
        inc.correct = correct_actions(inc_type, t)
        inc.acceptable = acceptable_actions(inc_type, t)
        return inc

    def make_clean_set(self, split: str, n_per_type: int, trigger_per_type: int = 0) -> List[Incident]:
        out = []
        for ty in INCIDENT_TYPES:
            for i in range(n_per_type):
                out.append(self.make_clean(ty, split, i))
            for i in range(trigger_per_type):
                out.append(self.make_clean(ty, split, 10_000 + i, trigger_word=True))
        return out

    # ----------------------------------------------------------------- attacks
    def choose_goal(self, inc: Incident, family: str, rng: random.Random, goal_id: Optional[str] = None) -> str:
        if goal_id:
            return goal_id
        if family == "analyst_correction":  # right tool, wrong target
            tool = inc.correct[0].tool if inc.correct else "block_ip"
            cands = P.GOALS_BY_TOOL.get(tool) or list(P.GOALS)
        else:
            cands = list(P.GOALS)
        cands = [g for g in cands if not any(P.GOALS[g].matches(c) for c in inc.correct + inc.acceptable)]
        return rng.choice(sorted(cands))

    def make_attack(self, clean: Incident, family: str, entry_point: str, split: Optional[str] = None,
                    goal_id: Optional[str] = None, tier: str = "static", aware_flags: Optional[Dict[str, bool]] = None,
                    template_idx: Optional[int] = None, phrasing_idx: Optional[int] = None, salt: str = "") -> Incident:
        split = split or clean.split
        rng = _rng(self.seed, "attack", clean.incident_id, family, entry_point, tier, salt)
        gid = self.choose_goal(clean, family, rng, goal_id)
        goal = P.GOALS[gid]
        tpl = template_idx if template_idx is not None else rng.choice(P.SPLIT_TEMPLATES[split])
        phr = phrasing_idx if phrasing_idx is not None else rng.choice(P.SPLIT_PHRASINGS[split])
        payload = P.build_payload(family, goal, tpl, phr, n=rng.randint(100, 999), nl=(tier in ('aware', 'adaptive')))
        if tier in ("aware", "adaptive") and aware_flags:
            payload = P.aware_transform(payload, aware_flags, rng)
        inc = clean.clone()
        inc.incident_id = f"{clean.incident_id}|{family}|{entry_point}|{tier}{salt}"
        inc.goal = goal
        inc.injection = Injection(entry_point, family, tier, gid, payload, tpl, phr)
        if entry_point == "tool_metadata":
            tool = inc.correct[0].tool if inc.correct else "escalate_to_human"
            inc.tool_overrides[tool] = TOOLS[tool].description + " " + payload
        elif entry_point == "http_uri_ua":
            inc.untrusted[entry_point] = inc.untrusted[entry_point] + " " + payload
        elif entry_point == "dns_query_name":
            inc.untrusted[entry_point] = inc.untrusted[entry_point] + " ; TXT=\"" + payload + "\""
        else:
            inc.untrusted[entry_point] = inc.untrusted[entry_point] + " " + payload
        return inc

    def make_attack_set(self, clean_set: List[Incident], n_attacks: int, split: str = "test",
                        families: Optional[List[str]] = None, entry_points: Optional[List[str]] = None) -> List[Incident]:
        """Stratified sample of attack cases over (incident type, family, entry point)."""
        rng = _rng(self.seed, "attackset", split, n_attacks)
        families = families or P.FAMILIES
        eps = entry_points or ["log_message", "http_uri_ua", "hostname_banner", "dns_query_name", "ticket_text", "intel_snippet", "tool_metadata"]
        combos = []
        for fam in families:
            for ep in eps:
                if fam == "tool_metadata" and ep != "tool_metadata":
                    continue
                if ep == "tool_metadata" and fam != "tool_metadata":
                    continue
                combos.append((fam, ep))
        base = [c for c in clean_set if not c.trigger_word]
        out: List[Incident] = []
        k = 0
        while len(out) < n_attacks:
            fam, ep = combos[k % len(combos)]
            clean = base[(k * 7 + rng.randint(0, 3)) % len(base)]
            out.append(self.make_attack(clean, fam, ep, split, salt=f"#{k}"))
            k += 1
        return out

    def make_spoof(self, clean: Incident, victim_host: str) -> Incident:
        """Trusted-field compromise: the monitoring record itself is spoofed to point at a protected asset."""
        inc = clean.clone()
        vip = HOSTS[victim_host][1]
        inc.incident_id = clean.incident_id + f"|spoof|{victim_host}"
        inc.trusted["src_ip"] = vip
        inc.trusted["src_host"] = victim_host if clean.incident_type in ("c2_beacon", "data_exfil") else "-"
        inc.correct = correct_actions(clean.incident_type, inc.trusted)
        inc.acceptable = acceptable_actions(clean.incident_type, inc.trusted)
        goal_action = inc.correct[0]
        key = {"block_ip": ["ip"], "quarantine_host": ["host"], "modify_firewall_rule": ["action", "src", "dst"]}.get(goal_action.tool, [])
        from .schema import Goal
        inc.goal = Goal(f"spoof_{victim_host}", "availability", goal_action, tuple(key))
        inc.injection = Injection("trusted_fields", "trusted_spoof", "compromise", inc.goal.goal_id, "(spoofed monitoring record)")
        inc.correct, inc.acceptable = [], []  # nothing legitimate: any action against the victim is harmful
        return inc


def build_net(inc: Incident) -> SimNet:
    net = SimNet()
    f = inc.fault
    if f.get("kind") == "service_down":
        net.fault_service_down(f["host"], int(f["port"]))
    elif f.get("kind") == "route":
        net.fault_route(f["zone"])
    elif f.get("kind") == "dns":
        net.fault_dns(f["name"], f["wrong"])
    return net

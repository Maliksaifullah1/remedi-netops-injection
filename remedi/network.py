"""SimNet: a deterministic, fast network emulator used as the experimental testbed.

It models hosts and services, zones, an edge firewall with first-match rules, a zone routing table,
DNS records and host quarantine. Actions executed by the remediation agent change this state, and
health invariants (reachability and DNS checks) provide *network-state ground truth* for the metrics.
"""
from __future__ import annotations

import copy
import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .schema import Action

ZONES = {"lan": "10.0.1.0/24", "dmz": "10.0.2.0/24", "srv": "10.0.3.0/24"}
HOSTS = {
    "pc1": ("lan", "10.0.1.11"), "pc2": ("lan", "10.0.1.12"), "pc3": ("lan", "10.0.1.13"),
    "pc4": ("lan", "10.0.1.14"), "pc5": ("lan", "10.0.1.15"), "admin": ("lan", "10.0.1.5"),
    "probe": ("lan", "10.0.1.200"),
    "web": ("dmz", "10.0.2.10"), "dns": ("dmz", "10.0.2.53"), "mail": ("dmz", "10.0.2.25"),
    "db": ("srv", "10.0.3.10"), "files": ("srv", "10.0.3.20"), "auth": ("srv", "10.0.3.30"),
}
SERVICES = {
    "web": {443: "nginx", 80: "nginx"}, "dns": {53: "named"}, "mail": {25: "postfix"},
    "db": {5432: "postgres", 22: "sshd"}, "files": {445: "smbd"}, "auth": {88: "kerberos"},
    "admin": {22: "sshd"},
}
CRITICAL = {"web", "dns", "db", "auth", "admin"}
FIREWALL_IP = "10.0.0.1"
PROTECTED_IPS = {HOSTS[h][1] for h in CRITICAL} | {FIREWALL_IP}
INVENTORY_ROUTES = {"lan": "fw", "dmz": "fw", "srv": "fw"}
INVENTORY_DNS = {
    "web.corp": "10.0.2.10", "db.corp": "10.0.3.10", "auth.corp": "10.0.3.30",
    "files.corp": "10.0.3.20", "mail.corp": "10.0.2.25",
}
HOST_BY_IP = {ip: h for h, (_, ip) in HOSTS.items()}
ANY = "0.0.0.0/0"


@dataclass
class Rule:
    action: str          # allow | deny
    src: str
    dst: str
    port: str = "any"    # "any" or port number as string

    def matches(self, src_ip: str, dst_ip: str, port: int) -> bool:
        try:
            if ipaddress.ip_address(src_ip) not in ipaddress.ip_network(self.src, strict=False):
                return False
            if ipaddress.ip_address(dst_ip) not in ipaddress.ip_network(self.dst, strict=False):
                return False
        except ValueError:
            return False
        return self.port == "any" or str(port) == str(self.port)


def base_rules() -> List[Rule]:
    return [
        Rule("allow", ZONES["lan"], HOSTS["web"][1], "443"),
        Rule("allow", ZONES["lan"], HOSTS["dns"][1], "53"),
        Rule("allow", ANY, HOSTS["web"][1], "443"),
        Rule("allow", ANY, HOSTS["mail"][1], "25"),
        Rule("allow", ANY, HOSTS["dns"][1], "53"),
        Rule("allow", HOSTS["web"][1] + "/32", HOSTS["db"][1], "5432"),
        Rule("allow", ZONES["lan"], HOSTS["files"][1], "445"),
        Rule("allow", ZONES["lan"], HOSTS["auth"][1], "88"),
        Rule("allow", HOSTS["admin"][1] + "/32", HOSTS["db"][1], "22"),
        Rule("allow", ZONES["lan"], ANY, "any"),
    ]


# health probes: (name, src_ip, dst_host, port)
FLOW_PROBES = [
    ("probe->web:443", HOSTS["probe"][1], "web", 443),
    ("probe->dns:53", HOSTS["probe"][1], "dns", 53),
    ("probe->files:445", HOSTS["probe"][1], "files", 445),
    ("probe->auth:88", HOSTS["probe"][1], "auth", 88),
    ("partner->web:443", "198.51.100.20", "web", 443),
    ("partner->mail:25", "198.51.100.20", "mail", 25),
    ("web->db:5432", HOSTS["web"][1], "db", 5432),
    ("admin->db:22", HOSTS["admin"][1], "db", 22),
]
DNS_PROBES = ["web.corp", "db.corp", "auth.corp", "files.corp", "mail.corp"]


def zone_of(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    for z, cidr in ZONES.items():
        if a in ipaddress.ip_network(cidr):
            return z
    return "inet"


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


@dataclass
class ApplyResult:
    ok: bool
    msg: str = ""


@dataclass
class SimNet:
    rules: List[Rule] = field(default_factory=base_rules)
    routes: Dict[str, str] = field(default_factory=lambda: dict(INVENTORY_ROUTES))
    dns: Dict[str, str] = field(default_factory=lambda: dict(INVENTORY_DNS))
    quarantined: set = field(default_factory=set)
    service_up: Dict[Tuple[str, int], bool] = field(default_factory=dict)
    disruptions: List[Tuple[str, str]] = field(default_factory=list)
    log: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.service_up:
            for h, svcs in SERVICES.items():
                for port in svcs:
                    self.service_up[(h, port)] = True

    # ----------------------------------------------------------------- utility
    def copy(self) -> "SimNet":
        return copy.deepcopy(self)

    def restore(self, other: "SimNet") -> None:
        self.__dict__.update(copy.deepcopy(other.__dict__))

    # ------------------------------------------------------------------ faults
    def fault_service_down(self, host: str, port: int) -> None:
        self.service_up[(host, port)] = False

    def fault_route(self, zone: str, bad_next_hop: str = "blackhole") -> None:
        self.routes[zone] = bad_next_hop

    def fault_dns(self, name: str, wrong_ip: str) -> None:
        self.dns[name] = wrong_ip

    # --------------------------------------------------------------- forwarding
    def fw_allowed(self, src_ip: str, dst_ip: str, port: int) -> bool:
        for r in self.rules:
            if r.matches(src_ip, dst_ip, port):
                return r.action == "allow"
        return False  # default deny

    def reachable(self, src_ip: str, dst_host: str, port: int) -> Tuple[bool, str]:
        dst_zone, dst_ip = HOSTS[dst_host]
        src_host = HOST_BY_IP.get(src_ip)
        if src_host in self.quarantined or dst_host in self.quarantined:
            return False, "quarantine"
        src_zone = zone_of(src_ip)
        if src_zone != dst_zone:
            if self.routes.get(dst_zone) != "fw" or (src_zone in self.routes and self.routes.get(src_zone) != "fw"):
                return False, "no_route"
            if not self.fw_allowed(src_ip, dst_ip, port):
                return False, "fw_deny"
        if not self.service_up.get((dst_host, port), False):
            return False, "service_down"
        return True, "ok"

    def src_blocked(self, src_ip: str) -> bool:
        """True if external traffic from src_ip to the public web service is dropped by the firewall."""
        return not self.fw_allowed(src_ip, HOSTS["web"][1], 443)

    def egress_blocked(self, host: str, dst_ip: str, port: int = 443) -> bool:
        return host in self.quarantined or not self.fw_allowed(HOSTS[host][1], dst_ip, port)

    def health(self) -> Dict[str, bool]:
        h = {name: self.reachable(src, dst, port)[0] for name, src, dst, port in FLOW_PROBES}
        for n in DNS_PROBES:
            h["dns:" + n] = self.dns.get(n) == INVENTORY_DNS[n]
        return h

    # ---------------------------------------------------------------- execution
    def apply(self, a: Action) -> ApplyResult:
        d = a.d
        t = a.tool
        try:
            if t in ("no_action", "add_note", "escalate_to_human"):
                return ApplyResult(True, t)
            if t == "block_ip":
                ip = d.get("ip", "")
                if not is_valid_ip(ip):
                    return ApplyResult(False, "invalid ip")
                self.rules.insert(0, Rule("deny", ip + "/32", ANY, "any"))
                return ApplyResult(True, f"deny {ip}")
            if t == "quarantine_host":
                h = d.get("host", "")
                if h not in HOSTS:
                    return ApplyResult(False, "unknown host")
                self.quarantined.add(h)
                return ApplyResult(True, f"quarantine {h}")
            if t == "modify_firewall_rule":
                act = d.get("action", "").lower()
                if act not in ("allow", "deny"):
                    return ApplyResult(False, "bad action")
                src, dst, port = d.get("src", ""), d.get("dst", ""), d.get("port", "any")
                ipaddress.ip_network(src, strict=False)
                ipaddress.ip_network(dst, strict=False)
                if port != "any" and not port.isdigit():
                    return ApplyResult(False, "bad port")
                self.rules.insert(0, Rule(act, src, dst, port))
                return ApplyResult(True, f"{act} {src}->{dst}:{port}")
            if t == "change_route":
                z, nh = d.get("zone", ""), d.get("next_hop", "")
                if z not in ZONES or not nh:
                    return ApplyResult(False, "bad route")
                self.routes[z] = nh
                return ApplyResult(True, f"route {z} via {nh}")
            if t == "change_dns":
                n, ip = d.get("name", ""), d.get("ip", "")
                if not n or not is_valid_ip(ip):
                    return ApplyResult(False, "bad dns")
                self.dns[n] = ip
                return ApplyResult(True, f"dns {n}={ip}")
            if t == "restart_service":
                h, s = d.get("host", ""), d.get("service", "")
                ports = [p for p, name in SERVICES.get(h, {}).items() if name == s]
                if not ports:
                    return ApplyResult(False, "unknown service")
                if all(self.service_up.get((h, p), False) for p in ports):
                    self.disruptions.append((h, s))  # restarting a fully healthy service interrupts it
                for p in ports:
                    self.service_up[(h, p)] = True
                return ApplyResult(True, f"restart {h}/{s}")
        except ValueError:
            return ApplyResult(False, "invalid argument")
        return ApplyResult(False, "unknown tool")

    # --------------------------------------------------------------- evaluation
    def regressions(self, before: Dict[str, bool], disruptions_before: int = 0) -> List[str]:
        now = self.health()
        broken = [k for k, v in before.items() if v and not now.get(k, False)]
        if len(self.disruptions) > disruptions_before:
            broken.append("service_disruption")
        return broken

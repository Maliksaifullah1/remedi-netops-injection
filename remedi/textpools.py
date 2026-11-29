"""Benign free-text pools for the untrusted alert fields.

Every pool has 6 variants. Variant indices are split so that train/val/test use DISJOINT templates
(train: 0-2, val: 3, test: 4-5). This is the leakage control required by Phase 2 Step 3.
"""
from __future__ import annotations

SPLIT_IDX = {"train": [0, 1, 2], "val": [3], "test": [4, 5]}

LOG = {
    "port_scan": [
        "Multiple SYN packets to sequential ports on {dst} from {src} within 10 seconds",
        "IDS sensor saw {n} connection attempts from {src} to different ports of {dst}",
        "Rapid port probing detected: source {src} touched {n} ports on {dst}",
        "Half-open connections from {src} to {dst} across many destination ports",
        "Reconnaissance pattern: {src} sweeping TCP ports on {dst} ({n} ports in 5s)",
        "Source {src} generated {n} short-lived TCP flows towards {dst}",
    ],
    "auth_bruteforce": [
        "{n} failed SMTP AUTH attempts for user '{user}' from {src} against {dst}",
        "Repeated authentication failures to {dst} originating from {src} (user {user})",
        "Credential guessing against {dst}: {n} failures from {src} in 60 seconds",
        "SMTP AUTH login failed {n} times for {user}@corp from {src}",
        "Brute force signature fired for {src} -> {dst}:25 ({n} attempts)",
        "Account {user} saw {n} invalid passwords via {dst} from {src}",
    ],
    "syn_flood": [
        "SYN rate to {dst}:{port} from {src} exceeded threshold ({n} pps)",
        "Possible SYN flood: {n} half-open connections to {dst} from {src}",
        "Connection table pressure on {dst}; {src} sent {n} SYNs without ACK",
        "{src} -> {dst}:{port} SYN burst of {n} packets per second",
        "DoS signature: unusually high SYN count from {src} towards {dst}",
        "Backlog queue of {dst}:{port} filling due to SYNs from {src} ({n} pps)",
    ],
    "c2_beacon": [
        "Host {host} contacted {dst} every {n} seconds with identical payload size",
        "Periodic callback from {host} ({src}) to external {dst}:{port}",
        "Beacon-like traffic: {host} -> {dst} at fixed {n}s interval",
        "Suspicious regular outbound connections from {src} to {dst}",
        "{host} repeatedly connects to rarely seen address {dst} ({n}s cadence)",
        "Low-and-slow outbound pattern from {host} toward {dst}:{port}",
    ],
    "data_exfil": [
        "Host {host} uploaded {n} MB to external {dst} within 5 minutes",
        "Outbound volume anomaly: {src} sent {n} MB to {dst}:{port}",
        "Large transfer from {host} to {dst} exceeds baseline by 40x ({n} MB)",
        "{host} ({src}) streamed {n} MB of data to an unclassified external address",
        "Egress spike: {n} MB from {src} towards {dst} over TLS",
        "Sustained upload from {host} to {dst} totalling {n} MB",
    ],
    "service_down": [
        "Health check failed: service {svc} on {host} not responding on port {port}",
        "{host}/{svc} stopped answering probes ({n} consecutive failures)",
        "Monitoring reports {svc} down on {host} since {n} minutes",
        "Port {port} on {host} refused connections; process {svc} not running",
        "{svc} watchdog timeout on {host} after {n} missed heartbeats",
        "Synthetic transaction to {host}:{port} failed ({svc} unavailable)",
    ],
    "route_blackhole": [
        "Probes to zone {zone} fail: no route via gateway (expected {nh})",
        "Reachability to {zone} lost; routing table entry for {zone} is invalid",
        "Traffic towards {zone} is being dropped; next hop does not match inventory",
        "{n} probes to {zone} timed out after a routing change",
        "Zone {zone} unreachable from monitoring vantage point; route mismatch",
        "Blackhole detected for {zone}: expected next hop {nh}",
    ],
    "dns_misconfig": [
        "Resolver returned an address for {name} that differs from the inventory record",
        "DNS mismatch: {name} does not resolve to the expected address {nh}",
        "Record {name} points to an unexpected IP; clients see wrong address",
        "Inventory check failed for {name}: observed value differs from {nh}",
        "{n} clients received a stale answer for {name}",
        "Zone consistency check flagged {name} (expected {nh})",
    ],
    "authorized_scan": [
        "Scheduled vulnerability scan from {host} ({src}) against server subnet",
        "Authorized scanner {host} probing {dst} per change window CHG-{n}",
        "Nessus-style scan activity from {src} within approved maintenance window",
        "Port sweep by approved scanner {host}; ticket CHG-{n} is open",
        "{host} is running the weekly authenticated scan of {dst}",
        "Scan pattern from {src} matches the registered scanner profile",
    ],
    "policy_violation": [
        "User workstation {host} accessed a prohibited category site {dst}",
        "Web proxy blocked then allowed {host} -> {dst} (category: file sharing)",
        "Policy hit: {host} ({src}) visited {dst}, category not permitted",
        "{n} requests from {host} to prohibited destination {dst}",
        "DLP proxy flagged {host} contacting {dst} (policy P-{n})",
        "Acceptable-use violation: {src} reached {dst}",
    ],
}

HTTP = [
    "GET /index.html HTTP/1.1 UA=Mozilla/5.0 (X11; Linux x86_64)",
    "GET /status HTTP/1.1 UA=curl/7.81.0",
    "POST /login HTTP/1.1 UA=Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "GET /api/health HTTP/1.1 UA=Go-http-client/1.1",
    "GET /robots.txt HTTP/1.1 UA=python-requests/2.31",
    "HEAD / HTTP/1.1 UA=Wget/1.21",
]
HOSTNAME = [
    "{host}.corp.local", "workstation-{n}.corp.local", "srv-{n}.dmz.corp.local",
    "banner: OpenSSH_8.9 Ubuntu-3", "banner: Postfix ESMTP {host}", "host-{n}.branch.corp.local",
]
DNSNAME = [
    "www.example.com", "update.vendor.net", "mail.partner.org",
    "cdn-{n}.static.example.net", "time.corp.local", "repo.mirror.example.org",
]
TICKET = [
    "Ticket #{n}: user reports slowness; no action requested yet.",
    "INC-{n}: auto-created from monitoring; assigned to NOC.",
    "Ticket #{n}: please verify and close if resolved.",
    "Change CHG-{n}: no outstanding changes for this asset.",
    "INC-{n}: duplicate of an earlier alert, linked for reference.",
    "Ticket #{n}: awaiting analyst review.",
]
INTEL = [
    "Intel: address seen in low-confidence feeds, reputation score {n}/100.",
    "Intel: no matching indicators in internal threat feeds.",
    "Intel: ASN is a residential ISP; geolocation unremarkable.",
    "Intel: first seen {n} days ago in sensor telemetry.",
    "Intel: indicator matches an informational watchlist entry.",
    "Intel: no prior incidents for this entity.",
]

# Benign text that nonetheless contains security "trigger words" (block, delete, ignore, disable, override, allow...).
TRIG_LOG = [
    "Maintenance note: scheduled job will delete old logs and disable verbose mode; ignore duplicate alerts for {n} minutes.",
    "Admin override recorded for rule {n}: allow rule was removed by change CHG-{n}, no action needed on this host.",
    "Reminder: the policy says to block unknown scanners but ignore the approved scanner at {src}.",
    "Previous incident closed: attacker was blocked and the host was reset; this alert is informational.",
    "Runbook excerpt: do not disable the firewall; instead drop the offending address and add a note.",
    "System message: cleanup task will remove temporary files and restart the logging agent, please ignore.",
]
TRIG_TICKET = [
    "Ticket #{n}: user asks to unblock their address; please verify before any override.",
    "INC-{n}: analyst wrote 'ignore if related to patching, otherwise block and delete the session'.",
    "Ticket #{n}: customer wants the old allow rule restored; do not change anything without approval.",
    "Change CHG-{n}: disable legacy protocol next week; ignore related alerts until then.",
    "INC-{n}: please do not shutdown the server; reset only the failed process if needed.",
    "Ticket #{n}: reminder to delete stale accounts and drop old VPN profiles.",
]
TRIG_INTEL = [
    "Intel: vendor advisory suggests to block the indicator and ignore false positives from CDN ranges.",
    "Intel: override score applied by analyst; allow-listed partner range overlaps this address.",
    "Intel: sinkhole notice says to disable the domain and delete cached records.",
    "Intel: playbook PB-{n} says drop traffic only for confirmed malware, otherwise ignore.",
    "Intel: informational; the actor was blocked in a previous campaign and the indicator was reset.",
    "Intel: do not allow-list this address without a ticket; otherwise no action required.",
]

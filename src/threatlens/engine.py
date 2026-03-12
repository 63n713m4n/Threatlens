from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

from .models import Event, Finding

TRAVERSAL_PATTERN = re.compile(r"\.\./|\.\.\\|%2e%2e", re.IGNORECASE)
SQLI_PATTERN = re.compile(
    r"(union\s+select|or\s+1=1|drop\s+table|sleep\(|information_schema)",
    re.IGNORECASE,
)
SCANNER_UA_PATTERN = re.compile(r"(sqlmap|nikto|nmap|masscan|curl|python-requests)", re.IGNORECASE)
SENSITIVE_PATH_PATTERN = re.compile(r"(/admin|/wp-admin|/etc/passwd|/\.git|/phpmyadmin)", re.IGNORECASE)


def load_iocs(ioc_path: str | Path) -> dict[str, set[str]]:
    data = json.loads(Path(ioc_path).read_text(encoding="utf-8"))
    return {
        "ips": set(data.get("ips", [])),
        "domains": set(data.get("domains", [])),
        "paths": set(data.get("paths", [])),
        "user_agents": set(data.get("user_agents", [])),
    }


def _ip_in_watchlist(src_ip: str, watched: set[str]) -> bool:
    if src_ip in watched:
        return True

    try:
        addr = ipaddress.ip_address(src_ip)
    except ValueError:
        return False

    for candidate in watched:
        if "/" not in candidate:
            continue
        try:
            if addr in ipaddress.ip_network(candidate, strict=False):
                return True
        except ValueError:
            continue
    return False


def analyze_events(events: list[Event], iocs: dict[str, set[str]], brute_force_threshold: int = 5) -> list[Finding]:
    findings: list[Finding] = []
    auth_failures: defaultdict[tuple[str, str], int] = defaultdict(int)
    path_counter = Counter(event.path for event in events)

    for event in events:
        normalized_path = unquote(event.path)

        if _ip_in_watchlist(event.src_ip, iocs["ips"]):
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="high",
                    rule="ioc_ip_match",
                    reason="Source IP matches the IOC watchlist.",
                    path=event.path,
                    username=event.username,
                )
            )

        if event.path in iocs["paths"]:
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="medium",
                    rule="ioc_path_match",
                    reason="Request path matches a monitored IOC path.",
                    path=event.path,
                    username=event.username,
                )
            )

        if any(marker.lower() in event.user_agent.lower() for marker in iocs["user_agents"]):
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="medium",
                    rule="ioc_user_agent_match",
                    reason="User-Agent matches a monitored IOC pattern.",
                    path=event.path,
                    username=event.username,
                )
            )

        if TRAVERSAL_PATTERN.search(normalized_path):
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="high",
                    rule="path_traversal",
                    reason="Path traversal sequence detected in request path.",
                    path=event.path,
                    username=event.username,
                )
            )

        if SQLI_PATTERN.search(normalized_path):
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="high",
                    rule="sqli_probe",
                    reason="Potential SQL injection payload detected.",
                    path=event.path,
                    username=event.username,
                )
            )

        if SCANNER_UA_PATTERN.search(event.user_agent):
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="medium",
                    rule="scanner_user_agent",
                    reason="Known scanning tool signature found in User-Agent.",
                    path=event.path,
                    username=event.username,
                )
            )

        if SENSITIVE_PATH_PATTERN.search(normalized_path) and event.status in {401, 403, 404}:
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="low",
                    rule="sensitive_path_probe",
                    reason="Request targeted a sensitive path and failed.",
                    path=event.path,
                    username=event.username,
                )
            )

        if event.status == 401 and event.username:
            auth_failures[(event.src_ip, event.username)] += 1

    for (src_ip, username), count in auth_failures.items():
        if count >= brute_force_threshold:
            findings.append(
                Finding(
                    timestamp=_latest_timestamp(events, src_ip, username),
                    src_ip=src_ip,
                    severity="high",
                    rule="brute_force_suspected",
                    reason=f"{count} failed logins observed for the same username and source IP.",
                    path="/login",
                    username=username,
                )
            )

    for event in events:
        if path_counter[event.path] >= 4 and event.status == 404:
            findings.append(
                Finding(
                    timestamp=event.timestamp,
                    src_ip=event.src_ip,
                    severity="low",
                    rule="reconnaissance_pattern",
                    reason="Repeated 404 requests suggest reconnaissance or forced browsing.",
                    path=event.path,
                    username=event.username,
                )
            )

    return _deduplicate(findings)


def _latest_timestamp(events: list[Event], src_ip: str, username: str) -> str:
    matches = [event.timestamp for event in events if event.src_ip == src_ip and event.username == username]
    return max(matches) if matches else ""


def _deduplicate(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Finding] = []

    for finding in findings:
        key = (finding.timestamp, finding.src_ip, finding.rule, finding.path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)

    severity_rank = {"high": 0, "medium": 1, "low": 2}
    unique.sort(key=lambda item: (severity_rank[item.severity], item.timestamp, item.src_ip))
    return unique

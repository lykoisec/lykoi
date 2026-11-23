# SPDX-License-Identifier: AGPL-3.0-or-later
"""Demo records shaped like the Wazuh server API and indexer return them.

Everything here is invented for the demo and says so in the deployment's
names (``wazuh-demo``). The CVEs and rule IDs are real; hosts, people and
events are not. Values are chosen to stress the portal: a 63-character
hostname, a full IPv6 address, non-Latin user names, attacker-written HTML
and a long translated rule name (portal spec, section 7).
"""

import random
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from lykoi.connectors.sdk import RawRecord

INSTANCE = "wazuh-demo"
EC2_INSTANCE = "i-0a1b2c3d4e5f60003"  # web-prod-03, as the demo's AWS account knows it
ATTACKER = "203.0.113.45"  # TEST-NET-3: documentation range, never routed
LONG_HOST = "srv-batch-reporting-nightly-reconciliation-worker-007-eu-west-1"
IPV6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
HTML = "<img src=x onerror=alert(1)>"
ANY_ADDRESS = "0.0.0.0"  # noqa: S104 - data: how Wazuh reports a socket listening everywhere

POLICY = {"policy_id": "cis_ubuntu24-04", "name": "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0"}
UBUNTU = {"name": "Ubuntu", "version": "24.04.1 LTS", "platform": "ubuntu", "arch": "x86_64"}


@dataclass(frozen=True)
class Host:
    agent_id: str
    name: str
    ip: str
    status: str = "active"
    role: str = "app"


HOSTS = [
    Host("001", "web-prod-01", "10.20.1.11", role="web"),
    Host("002", "web-prod-02", "10.20.1.12", role="web"),
    Host("003", "web-prod-03", "10.20.1.13", role="web"),
    Host("004", "db-prod-01", "10.20.2.21", role="db"),
    Host("005", "jump-01", "10.20.0.5", role="jump"),
    Host("006", LONG_HOST, IPV6, role="batch"),
    # The same machine before its agent was reinstalled: it shares a hostname with 003,
    # which is weak evidence, so Lykoi suggests a merge instead of making one.
    Host("007", "web-prod-03", "10.20.1.13", status="disconnected", role="web"),
    *(Host(f"{100 + n:03d}", f"app-{n:02d}", f"10.20.3.{10 + n}") for n in range(40)),
]
BY_NAME = {h.name: h for h in HOSTS if h.status == "active"}

# Real CVEs; descriptions summarised from their public advisories.
CVES: list[dict[str, Any]] = [
    {
        "id": "CVE-2024-6387",
        "package": ("openssh-server", "1:9.6p1-3ubuntu13"),
        "severity": "High",
        "score": 8.1,
        "description": "A signal handler race condition in OpenSSH's server (sshd) can let an "
        "unauthenticated remote attacker run code as root on glibc-based Linux systems.",
        "hosts": ["web-prod-01", "web-prod-02", "web-prod-03", "jump-01", "db-prod-01"],
    },
    {
        "id": "CVE-2023-38408",
        "package": ("openssh-client", "1:9.6p1-3ubuntu13"),
        "severity": "Critical",
        "score": 9.8,
        "description": "The PKCS#11 support in ssh-agent has an insufficiently trustworthy "
        "search path, which can lead to remote code execution through a forwarded agent.",
        "hosts": ["jump-01"],
    },
    {
        "id": "CVE-2023-4911",
        "package": ("libc6", "2.39-0ubuntu8"),
        "severity": "High",
        "score": 7.8,
        "description": "A buffer overflow in the GNU C Library dynamic loader's handling of "
        "GLIBC_TUNABLES lets a local attacker gain root.",
        "hosts": ["db-prod-01", LONG_HOST, *(f"app-{n:02d}" for n in range(0, 40, 3))],
    },
    {
        "id": "CVE-2024-2961",
        "package": ("libc6", "2.39-0ubuntu8"),
        "severity": "High",
        "score": 7.3,
        "description": "The iconv() function in the GNU C Library may overflow its output "
        "buffer when converting to the ISO-2022-CN-EXT character set.",
        "hosts": ["web-prod-01", "web-prod-02", "web-prod-03"],
    },
    {
        "id": "CVE-2023-44487",
        "package": ("nginx", "1.24.0-2ubuntu7"),
        "severity": "High",
        "score": 7.5,
        "description": "The HTTP/2 protocol allows a denial of service because request "
        "cancellation can reset many streams quickly (HTTP/2 Rapid Reset).",
        "hosts": ["web-prod-01", "web-prod-02", "web-prod-03"],
    },
    {
        "id": "CVE-2024-5535",
        "package": ("libssl3t64", "3.0.13-0ubuntu3"),
        "severity": "Medium",
        "score": 5.9,
        "description": "Calling SSL_select_next_proto in OpenSSL with an empty supported "
        "client protocols buffer may read memory past the buffer or crash.",
        "hosts": [f"app-{n:02d}" for n in range(40)],
    },
    {
        "id": "CVE-2024-28085",
        "package": ("bsdutils", "1:2.39.3-9ubuntu6"),
        "severity": "Low",
        "score": 3.3,
        "description": "The wall command in util-linux does not filter escape sequences from "
        "command line arguments, which can let a local user mislead other users.",
        "hosts": [f"app-{n:02d}" for n in range(0, 40, 2)],
    },
]

SCA_CHECKS = [
    (28500, "Ensure SSH root login is disabled.", "Set PermitRootLogin no in sshd_config."),
    (28501, "Ensure SSH PermitEmptyPasswords is disabled.", "Set PermitEmptyPasswords no."),
    (28502, "Ensure SSH MaxAuthTries is set to 4 or less.", "Set MaxAuthTries 4 or less."),
    (28503, "Ensure SSH warning banner is configured.", "Set Banner /etc/issue.net."),
    (28510, "Ensure password expiration is 365 days or less.", "Set PASS_MAX_DAYS 365."),
    (28511, "Ensure minimum days between password changes is configured.", "PASS_MIN_DAYS 1."),
    (28520, "Ensure auditd service is enabled and active.", "systemctl --now enable auditd"),
    (28521, "Ensure audit logs are not automatically deleted.", "Set max_log_file_action."),
    (28530, "Ensure /tmp is a separate partition.", "Mount /tmp as its own partition."),
    (28531, "Ensure nodev option set on /tmp partition.", "Add nodev to the /tmp options."),
    (28540, "Ensure a firewall is configured (ufw).", "Enable ufw with a default deny."),
    (28541, "Ensure IP forwarding is disabled.", "Set net.ipv4.ip_forward = 0."),
    (28550, "Ensure core dumps are restricted.", "Set hard core 0 in limits.conf."),
    (28551, "Ensure address space layout randomization is enabled.", "kernel.randomize_va_space"),
    (28560, "Ensure permissions on /etc/ssh/sshd_config are configured.", "chmod 600 it."),
    (28561, "Ensure AIDE is installed.", "apt install aide aide-common"),
]

# (rule id, level, description, groups, MITRE technique IDs)
NOISE_RULES = [
    ("510", 7, "Host-based anomaly detection event (rootcheck).", ["ossec", "rootcheck"], []),
    ("31151", 10, "Multiple web server 400 error codes from same source ip.", ["web"], ["T1595"]),
    ("2502", 10, "syslog: User missed the password more than one time", ["syslog"], ["T1110"]),
    ("5104", 8, "Interface entered in promiscuous(sniffing) mode.", ["syslog"], ["T1040"]),
    ("554", 7, "File added to the system.", ["ossec", "syscheck"], []),
]

LONG_RULE = (
    "100310",
    10,
    # A customer rule written in German, as teams do: long, and it must not break layouts.
    "Mehrere fehlgeschlagene Anmeldeversuche am Fernwartungszugang innerhalb kurzer Zeit "
    "festgestellt; möglicher Versuch, Zugangsdaten durch automatisiertes Ausprobieren zu erraten",
    ["local", "authentication_failures"],
    ["T1110"],
)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}+0000"


class Builder:
    def __init__(self, now: datetime, scale: float) -> None:
        self.now = now
        self.scale = scale
        # Fixed seed: the same demo every time. Not used for anything secret.
        self.random = random.Random(2026)  # noqa: S311
        self.alert_number = 0

    def record(self, kind: str, observed: datetime, data: dict[str, Any]) -> RawRecord:
        return RawRecord.model_validate(
            {"source": "wazuh", "kind": kind, "observed_at": observed, "data": data}
        )

    def agents(self) -> Iterator[RawRecord]:
        for host in HOSTS:
            seen = self.now - (timedelta(days=12) if host.status != "active" else timedelta(0))
            yield self.record(
                "agent",
                seen,
                {
                    "id": host.agent_id,
                    "name": host.name,
                    "ip": host.ip,
                    "os": UBUNTU,
                    "version": "Wazuh v4.14.9",
                    "status": host.status,
                    "group": [host.role],
                    "dateAdd": "2026-03-02T09:00:00+00:00",
                    "lastKeepAlive": seen.isoformat(),
                },
            )

    def hardware(self) -> Iterator[RawRecord]:
        """web-prod-03 runs on EC2: its agent reports the instance ID (ADR 0015), so
        Prowler's instance and Wazuh's agent are one host."""
        host = BY_NAME["web-prod-03"]
        yield self.record(
            "hardware",
            self.now,
            {"agent_id": host.agent_id, "agent_name": host.name, "aws_instance_id": EC2_INSTANCE},
        )

    def ports(self) -> Iterator[RawRecord]:
        services = {
            "web": [(22, "sshd"), (443, "nginx"), (80, "nginx")],
            "db": [(22, "sshd"), (5432, "postgres")],
            "jump": [(22, "sshd")],
        }
        for host in HOSTS:
            if host.status != "active":
                continue
            for port, process in services.get(host.role, [(22, "sshd"), (8080, "java")]):
                yield self.record(
                    "port",
                    self.now - timedelta(hours=1),
                    {
                        "agent_id": host.agent_id,
                        "agent_name": host.name,
                        "local": {"ip": ANY_ADDRESS, "port": port},
                        "remote": {"ip": ANY_ADDRESS, "port": 0},
                        "protocol": "tcp",
                        "process": process,
                        "state": "listening",
                    },
                )

    def sca(self) -> Iterator[RawRecord]:
        for host in HOSTS:
            if host.status != "active":
                continue
            for check_id, title, remediation in SCA_CHECKS:
                if self.random.random() < 0.35:
                    continue  # this host passes it
                yield self.record(
                    "sca_check",
                    self.now - timedelta(hours=6),
                    {
                        "agent_id": host.agent_id,
                        "agent_name": host.name,
                        "id": check_id,
                        "title": title,
                        "description": f"{title.rstrip('.')} on every host in scope.",
                        "rationale": "Hardening recommended by the CIS Benchmark.",
                        "remediation": remediation,
                        "result": "failed",
                        "policy": POLICY,
                        "policy_id": POLICY["policy_id"],
                        "compliance": [{"key": "cis", "value": "5.1"}],
                    },
                )

    def vulnerabilities(self) -> Iterator[RawRecord]:
        for cve in CVES:
            name, version = cve["package"]
            for host_name in cve["hosts"]:
                host = BY_NAME[host_name]
                detected = self.now - timedelta(days=3, hours=self.random.randint(0, 48))
                yield self.record(
                    "vulnerability",
                    detected,
                    {
                        "agent": {"id": host.agent_id, "name": host.name, "version": "v4.14.9"},
                        "package": {
                            "name": name,
                            "version": version,
                            "type": "deb",
                            "architecture": "amd64",
                        },
                        "vulnerability": {
                            "id": cve["id"],
                            "severity": cve["severity"],
                            "score": {"base": cve["score"], "version": "3.1"},
                            "description": cve["description"],
                            "detected_at": detected.isoformat(),
                            "reference": f"https://nvd.nist.gov/vuln/detail/{cve['id']}, "
                            f"https://ubuntu.com/security/{cve['id']}",
                            "scanner": {"source": "Canonical Security Tracker", "vendor": "Wazuh"},
                            "enumeration": "CVE",
                        },
                    },
                )

    def alert(
        self,
        host: Host,
        when: datetime,
        rule: tuple[str, int, str, list[str], list[str]],
        *,
        data: dict[str, Any] | None = None,
        full_log: str = "",
        location: str = "journald",
    ) -> RawRecord:
        rule_id, level, description, groups, mitre = rule
        self.alert_number += 1
        return self.record(
            "alert",
            when,
            {
                "id": f"{1795100000 + self.alert_number}.{self.alert_number * 7919}",
                "timestamp": _iso(when),
                "agent": {"id": host.agent_id, "name": host.name, "ip": host.ip},
                "manager": {"name": "wazuh.manager"},
                "rule": {
                    "id": rule_id,
                    "level": level,
                    "description": description,
                    "groups": groups,
                    "mitre": {"id": mitre} if mitre else {},
                },
                "data": data or {},
                "full_log": full_log or description,
                "location": location,
            },
        )

    def attack(self) -> Iterator[RawRecord]:
        """Brute force on web-prod-03, then a login and a planted SSH key."""
        target = BY_NAME["web-prod-03"]
        start = self.now - timedelta(hours=2, minutes=14)
        # Single failures are level 5 and below the connector's default threshold; Wazuh's
        # frequency rules fire once the attempts pile up.
        for n, (rule, user) in enumerate(
            [
                (
                    (
                        "5712",
                        10,
                        "sshd: brute force trying to get access to the system. Non existent user.",
                        ["sshd", "authentication_failures"],
                        ["T1110"],
                    ),
                    "josé.martínez",
                ),
                (
                    (
                        "5763",
                        10,
                        "sshd: brute force trying to get access to the system. "
                        "Authentication failed.",
                        ["sshd", "authentication_failures"],
                        ["T1110"],
                    ),
                    "deploy",
                ),
            ]
        ):
            when = start + timedelta(seconds=20 * (n + 1))
            yield self.alert(
                target,
                when,
                rule,
                data={"srcip": ATTACKER, "srcport": str(51400 + n), "dstuser": user},
                full_log=f"{when:%b %d %H:%M:%S} web-prod-03 sshd[4243]: Failed password for "
                f"{user} from {ATTACKER} port {51400 + n} ssh2",
            )
        success = start + timedelta(seconds=52)
        yield self.alert(
            target,
            success,
            (
                "40112",
                12,
                "Multiple authentication failures followed by a success.",
                ["syslog", "attacks"],
                ["T1078", "T1110"],
            ),
            data={"srcip": ATTACKER, "srcport": "51422", "dstuser": "deploy"},
            full_log=f"{success:%b %d %H:%M:%S} web-prod-03 sshd[4243]: Accepted password for "
            f"deploy from {ATTACKER} port 51422 ssh2",
        )
        yield self.alert(
            target,
            success + timedelta(minutes=3),
            ("550", 7, "Integrity checksum changed.", ["ossec", "syscheck"], ["T1098.004"]),
            data={"dstuser": "deploy"},
            full_log="File '/home/deploy/.ssh/authorized_keys' modified",
            location="syscheck",
        )
        # A web probe whose decoded user agent ends up in the rule description: attacker text.
        yield self.alert(
            target,
            start - timedelta(minutes=20),
            (
                "100200",
                10,
                f"Web request with a suspicious user agent: {HTML}",
                ["local", "web"],
                ["T1190"],
            ),
            data={"srcip": ATTACKER, "url": "/login"},
            full_log=f'{ATTACKER} - - "GET /login HTTP/1.1" 200 512 "-" "{HTML}"',
            location="/var/log/nginx/access.log",
        )

    def people(self) -> Iterator[RawRecord]:
        jump = BY_NAME["jump-01"]
        for n in range(3):
            when = self.now - timedelta(hours=30, minutes=n * 4)
            yield self.alert(
                jump,
                when,
                (
                    "5551",
                    10,
                    "PAM: Multiple failed logins in a small period of time.",
                    ["pam"],
                    ["T1110"],
                ),
                data={"srcip": "10.20.0.77", "dstuser": "김민준"},
                full_log=f"{when:%b %d %H:%M:%S} jump-01 sshd[811]: pam_unix(sshd:auth): "
                "authentication failure; user=김민준",
            )
        yield self.alert(
            jump,
            self.now - timedelta(hours=5),
            LONG_RULE,
            data={"srcip": "10.20.0.77", "dstuser": "josé.martínez"},
            full_log="pam_faillock(sshd:auth): Consecutive login failures for user josé.martínez",
        )

    def noise(self) -> Iterator[RawRecord]:
        """Everyday alerts across the fleet, spread over the last week."""
        active = [h for h in HOSTS if h.status == "active"]
        count = int(9800 * self.scale)
        for _ in range(count):
            host = self.random.choice(active)
            rule = self.random.choices(NOISE_RULES, weights=[60, 15, 10, 2, 13])[0]
            when = self.now - timedelta(minutes=self.random.randint(30, 7 * 24 * 60))
            data: dict[str, Any] = {}
            if rule[0] in ("31151", "2502"):
                data["srcip"] = f"198.51.100.{self.random.randint(1, 254)}"
            yield self.alert(host, when, rule, data=data)

    def all(self) -> Iterator[RawRecord]:
        yield from self.agents()
        yield from self.hardware()
        yield from self.ports()
        yield from self.sca()
        yield from self.vulnerabilities()
        yield from self.attack()
        yield from self.people()
        yield from self.noise()


def records(now: datetime, scale: float = 1.0) -> Iterator[RawRecord]:
    """Every demo record, oldest data first per kind. ``scale`` shrinks the noise for tests."""
    return Builder(now, scale).all()

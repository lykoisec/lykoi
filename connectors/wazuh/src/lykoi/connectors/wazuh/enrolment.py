# SPDX-License-Identifier: AGPL-3.0-or-later
"""Enrolment commands for Wazuh agents and links to the Wazuh dashboard (ADR 0020).

Every command installs one exact agent version, never newer than the manager, and
checks the package is Wazuh's: through the signed package repository on Linux, and
the package's own signature on Windows and macOS. Values are quoted for the shell
they run in, so an address or password can hold any character.
"""

import re
import shlex
from collections.abc import Sequence

from lykoi.connectors.sdk import Enrolment, EnrolmentCommand, ExternalLink, Identifier
from lykoi.connectors.wazuh.config import WazuhConfig

PACKAGES = "https://packages.wazuh.com"
GPG_KEY = f"{PACKAGES}/key/GPG-KEY-WAZUH"
ADDRESS_PLACEHOLDER = "MANAGER_ADDRESS"
AGENT_ID = re.compile(r"^\d{3,}$")


def _ps(value: str) -> str:
    """A PowerShell single-quoted string."""
    return "'" + value.replace("'", "''") + "'"


def _sh(lines: list[str]) -> str:
    """Lines that stop at the first failure, even when pasted together."""
    return " &&\n".join(lines)


def _powershell(lines: list[str]) -> str:
    """A block that stops at the first error, even when pasted together."""
    body = "\n".join(f"  {line}" for line in ["$ErrorActionPreference = 'Stop'", *lines])
    return f"& {{\n{body}\n}}"


def commands(address: str, version: str, password: str | None) -> list[EnrolmentCommand]:
    branch = f"{version.split('.')[0]}.x"
    package = f"{version}-1"
    sh_vars = f"WAZUH_MANAGER={shlex.quote(address)}"
    ps_vars = f"WAZUH_MANAGER={_ps(address)}"
    if password:
        sh_vars += f" WAZUH_REGISTRATION_PASSWORD={shlex.quote(password)}"
        ps_vars += f" WAZUH_REGISTRATION_PASSWORD={_ps(password)}"
    start = "sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent"
    repo = (
        f"[wazuh]\\ngpgcheck=1\\ngpgkey={GPG_KEY}\\nenabled=1\\nname=EL-$releasever - Wazuh\\n"
        f"baseurl={PACKAGES}/{branch}/yum/\\npriority=1\\n"
    )
    msi = f"wazuh-agent-{package}.msi"
    # The macOS package reads its settings from this file, as Wazuh documents it.
    envs = f"WAZUH_MANAGER={shlex.quote(address)}"
    if password:
        envs += f" && WAZUH_REGISTRATION_PASSWORD={shlex.quote(password)}"
    mac = _sh(
        [
            f"(umask 077; printf '%s\\n' {shlex.quote(envs)} > /tmp/wazuh_envs)",
            "curl -fsSLo /tmp/wazuh-agent.pkg "
            f"{PACKAGES}/{branch}/macos/wazuh-agent-{package}.ARCH.pkg",
            "pkgutil --check-signature /tmp/wazuh-agent.pkg",
            "sudo installer -pkg /tmp/wazuh-agent.pkg -target /",
            "sudo /Library/Ossec/bin/wazuh-control start",
        ]
    )
    return [
        EnrolmentCommand(
            platform="Debian or Ubuntu",
            language="sh",
            command=_sh(
                [
                    f"curl -fsSL {GPG_KEY} | sudo gpg --yes --dearmor "
                    "-o /usr/share/keyrings/wazuh.gpg",
                    'echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] '
                    f'{PACKAGES}/{branch}/apt/ stable main" | sudo tee '
                    "/etc/apt/sources.list.d/wazuh.list",
                    "sudo apt-get update",
                    f"sudo env {sh_vars} apt-get install -y wazuh-agent={package}",
                    start,
                ]
            ),
        ),
        EnrolmentCommand(
            platform="Red Hat, Rocky, Alma or Amazon Linux",
            language="sh",
            command=_sh(
                [
                    f"sudo rpm --import {GPG_KEY}",
                    f"printf '{repo}' | sudo tee /etc/yum.repos.d/wazuh.repo",
                    f"sudo env {sh_vars} dnf install -y wazuh-agent-{package}",
                    start,
                ]
            ),
        ),
        EnrolmentCommand(
            platform="Windows (PowerShell as administrator)",
            language="powershell",
            command=_powershell(
                [
                    f'$msi = "$env:TEMP\\{msi}"',
                    f"Invoke-WebRequest -Uri {PACKAGES}/{branch}/windows/{msi} -OutFile $msi",
                    "if ((Get-AuthenticodeSignature $msi).Status -ne 'Valid') "
                    '{ throw "The package is not signed by Wazuh." }',
                    f"msiexec.exe /i $msi /q {ps_vars}",
                    "Start-Sleep -Seconds 10; NET START Wazuh",
                ]
            ),
        ),
        EnrolmentCommand(
            platform="macOS (Apple silicon)",
            language="sh",
            command=mac.replace(".ARCH.", ".arm64."),
        ),
        EnrolmentCommand(
            platform="macOS (Intel)", language="sh", command=mac.replace(".ARCH.", ".intel64.")
        ),
    ]


def enrolment(config: WazuhConfig, password: str | None) -> Enrolment | None:
    if not config.agent_version:
        return Enrolment(
            commands=(),
            notes=(
                "Set the agent version in this source's settings (the manager's version, "
                "or an older one) to see the commands.",
            ),
        )
    notes = []
    address = config.agent_address
    if not address:
        address = ADDRESS_PLACEHOLDER
        notes.append(
            f"Replace {ADDRESS_PLACEHOLDER} with the address the machine reaches the Wazuh "
            "manager at, or set it in this source's settings."
        )
    if not password:
        notes.append(
            "This source has no enrolment password: the commands only work if the manager "
            "accepts agents without one."
        )
    notes.append(
        "The machine needs to reach the manager on TCP 1514 and 1515. The commands hold "
        "the enrolment password: share them as you would the password."
    )
    return Enrolment(
        commands=tuple(commands(address, config.agent_version, password)), notes=tuple(notes)
    )


def links(config: WazuhConfig, identifiers: Sequence[Identifier]) -> list[ExternalLink]:
    """The agent's page in the Wazuh dashboard, for agents of this deployment."""
    if config.dashboard_url is None:
        return []
    base = str(config.dashboard_url).rstrip("/")
    prefix = f"{config.instance_id}:"
    for identifier in identifiers:
        if identifier.scheme == "wazuh_agent" and identifier.value.startswith(prefix):
            agent = identifier.value.removeprefix(prefix)
            if AGENT_ID.match(agent):
                url = f"{base}/app/endpoints-summary#/agents?tab=welcome&agent={agent}"
                return [ExternalLink(label="See in Wazuh", url=url)]  # type: ignore[arg-type]
    return []

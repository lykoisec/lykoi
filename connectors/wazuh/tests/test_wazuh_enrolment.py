# SPDX-License-Identifier: AGPL-3.0-or-later
"""Enrolment commands and dashboard links for Wazuh agents (ADR 0020)."""

import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from lykoi.connectors.sdk import Connector, Identifier
from lykoi.connectors.wazuh import WazuhConnector
from lykoi.connectors.wazuh.enrolment import ADDRESS_PLACEHOLDER

CONFIG: dict[str, Any] = {
    "manager_url": "https://wazuh.example:55000",
    "indexer_url": "https://wazuh.example:9200",
    "manager_username": "lykoi",
    "indexer_username": "lykoi",
    "instance": "wazuh-lab",
    "agent_version": "4.14.11",
    "agent_address": "wazuh.example.com",
    "dashboard_url": "https://wazuh-dashboard.example:5601",
}
# Every character a shell could misread.
PASSWORD = 'it\'s $HOME `id` "x" & y'  # noqa: S105 - a test value


def build(password: str | None = PASSWORD, **config: Any) -> WazuhConnector:
    secrets = {"manager_password": "m", "indexer_password": "i"}
    if password is not None:
        secrets["enrolment_password"] = password
    return WazuhConnector.build({**CONFIG, **config}, secrets)


def commands(c: WazuhConnector) -> dict[str, str]:
    found = c.enrolment()
    assert found is not None
    return {command.platform: command.command for command in found.commands}


def test_wazuh_says_it_has_agents_to_enrol() -> None:
    assert WazuhConnector.enrolment is not Connector.enrolment


def test_linux_installs_the_exact_version_from_the_signed_repository() -> None:
    found = commands(build())
    debian = found["Debian or Ubuntu"]
    redhat = found["Red Hat, Rocky, Alma or Amazon Linux"]

    assert "signed-by=/usr/share/keyrings/wazuh.gpg" in debian
    assert "apt-get install -y wazuh-agent=4.14.11-1" in debian
    assert "packages.wazuh.com/4.x/apt/" in debian
    assert "gpgcheck=1" in redhat and "wazuh-agent-4.14.11-1" in redhat
    # Pasted at once, a failing step stops the rest.
    assert all(line.endswith(" &&") for line in debian.splitlines()[:-1])


def test_the_password_reaches_the_installer_exactly_as_written() -> None:
    debian = commands(build())["Debian or Ubuntu"]
    install = next(line for line in debian.splitlines() if "apt-get install" in line)
    words = shlex.split(install.removesuffix(" &&"))

    assert f"WAZUH_REGISTRATION_PASSWORD={PASSWORD}" in words
    assert "WAZUH_MANAGER=wazuh.example.com" in words
    assert words[:2] == ["sudo", "env"]


def test_windows_checks_the_signature_and_quotes_for_powershell() -> None:
    windows = commands(build())["Windows (PowerShell as administrator)"]

    assert windows.startswith("& {") and "$ErrorActionPreference = 'Stop'" in windows
    assert "Get-AuthenticodeSignature" in windows
    assert "WAZUH_REGISTRATION_PASSWORD='it''s $HOME `id` \"x\" & y'" in windows


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_macos_writes_settings_the_installer_reads_back_unchanged(tmp_path: Path) -> None:
    mac = commands(build())["macOS (Apple silicon)"]
    first = (
        mac.splitlines()[0]
        .removesuffix(" &&")
        .replace(
            "/tmp/wazuh_envs",  # noqa: S108 - what the command writes; the test redirects it
            str(tmp_path / "e"),
        )
    )
    assert "pkgutil --check-signature" in mac and ".arm64.pkg" in mac

    # The macOS package sources this file: read it back the same way.
    read = f'{first} && . {tmp_path / "e"} && printf %s "$WAZUH_REGISTRATION_PASSWORD"'
    out = subprocess.run(["bash", "-c", read], capture_output=True, text=True, check=True)  # noqa: S603, S607

    assert out.stdout == PASSWORD
    assert (tmp_path / "e").stat().st_mode & 0o077 == 0  # readable by its owner only


def test_missing_settings_are_said_not_guessed() -> None:
    without_address = build(agent_address=None).enrolment()
    without_version = build(agent_version=None).enrolment()
    without_password = build(password=None).enrolment()
    assert without_address and without_version and without_password

    assert ADDRESS_PLACEHOLDER in without_address.commands[0].command
    assert any(ADDRESS_PLACEHOLDER in note for note in without_address.notes)
    assert without_version.commands == () and "agent version" in without_version.notes[0]
    assert "PASSWORD" not in without_password.commands[0].command
    assert any("no enrolment password" in note for note in without_password.notes)


def test_a_host_of_this_deployment_links_to_its_agent_page() -> None:
    config = build().config
    agent = Identifier(scheme="wazuh_agent", value="wazuh-lab:002")

    (link,) = WazuhConnector.links(config, [agent])

    assert link.label == "See in Wazuh"
    assert str(link.url) == (
        "https://wazuh-dashboard.example:5601/app/endpoints-summary#/agents?tab=welcome&agent=002"
    )


@pytest.mark.parametrize(
    ("value", "config"),
    [
        ("other-lab:002", {}),  # another deployment's agent
        ("wazuh-lab:002/../x", {}),  # not an agent ID
        ("wazuh-lab:002", {"dashboard_url": None}),  # no dashboard
    ],
)
def test_no_link_when_it_would_be_wrong(value: str, config: dict[str, Any]) -> None:
    identifier = Identifier(scheme="wazuh_agent", value=value)

    assert WazuhConnector.links(build(**config).config, [identifier]) == []

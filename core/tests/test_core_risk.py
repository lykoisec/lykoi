# SPDX-License-Identifier: AGPL-3.0-or-later
"""Risk arithmetic (ADR 0010): domains, per-domain caps, incidents and the overall cap."""

import uuid

from lykoi.core.risk import _cap, _Line, domain_of

ENTITY = uuid.uuid4()


def _line(domain: str, points: float, incident: bool = False) -> _Line:
    return _Line(ENTITY, domain, points, "reason", None, uuid.uuid4() if incident else None)


def test_domains_come_from_the_problem_and_the_entity() -> None:
    assert domain_of("cve:CVE-2024-6387", "host") == "vulnerability"
    assert domain_of("prowler:check:s3", "cloud_resource") == "cloud"
    assert domain_of("wazuh:rule:5551", "user") == "identity"
    assert domain_of("wazuh:rule:31151", "ip") == "network"
    assert domain_of("wazuh:rule:510", "host") == "endpoint"


def test_cloud_iam_checks_are_identity_even_on_a_cloud_account() -> None:
    assert domain_of("prowler:check:iam_root_hardware_mfa_enabled", "cloud_account") == "identity"
    assert domain_of("prowler:check:iam_user_mfa_enabled_console_access", "cloud_resource") == (
        "identity"
    )
    assert domain_of("prowler:check:guardduty_is_enabled", "cloud_account") == "cloud"
    assert domain_of("wazuh:check:cis:iam_like", "host") == "endpoint"  # not a check ID prefix


def test_each_domain_is_capped_and_the_biggest_lines_count_first() -> None:
    lines = [_line("vulnerability", 10) for _ in range(6)] + [_line("endpoint", 5)]

    kept = _cap(lines)

    assert sum(x.points for x in kept if x.domain == "vulnerability") == 40
    assert sum(x.points for x in kept) == 45
    assert all(x.points > 0 for x in kept)


def test_incidents_sit_outside_domain_caps_but_inside_one_hundred() -> None:
    lines = [_line("vulnerability", 10) for _ in range(4)]
    lines += [_line("endpoint", 10) for _ in range(4)]
    lines += [_line("endpoint", 30, incident=True)]

    kept = _cap(lines)

    assert sum(x.points for x in kept) == 100
    assert any(x.incident_id for x in kept)  # the incident is never squeezed out first

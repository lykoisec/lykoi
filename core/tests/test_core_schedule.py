# SPDX-License-Identifier: AGPL-3.0-or-later
"""When a source runs (ADR 0021)."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from lykoi.connectors.intel import IntelFeedsConnector
from lykoi.connectors.wazuh import WazuhConnector
from lykoi.core.schedule import At, Every, default_for, due, parse

CREATED = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
NIGHTLY_MADRID = At(time="03:00", timezone="Europe/Madrid")


def when(schedule: Every | At, now: datetime, **runs: datetime | None) -> datetime | None:
    return due(
        schedule,
        now=now,
        last_run_at=runs.get("last_run_at", CREATED),
        last_scheduled_at=runs.get("last_scheduled_at"),
        created_at=CREATED,
    )


def test_an_interval_counts_from_the_last_run() -> None:
    every = Every(minutes=60)
    ran = datetime(2026, 11, 26, 10, 0, tzinfo=UTC)

    assert when(every, ran + timedelta(minutes=59), last_run_at=ran) is None
    assert when(every, ran + timedelta(minutes=60), last_run_at=ran) is not None


def test_a_time_of_day_runs_at_that_time_in_its_zone() -> None:
    # 03:00 in Madrid is 02:00 UTC in winter.
    before = datetime(2026, 11, 26, 1, 59, tzinfo=UTC)
    after = datetime(2026, 11, 26, 2, 0, tzinfo=UTC)
    yesterday = datetime(2026, 11, 25, 2, 0, tzinfo=UTC)

    assert when(NIGHTLY_MADRID, before, last_scheduled_at=yesterday) is None
    assert when(NIGHTLY_MADRID, after, last_scheduled_at=yesterday) == after


def test_summer_time_moves_the_utc_hour_not_the_local_one() -> None:
    summer = datetime(2026, 7, 1, 1, 0, tzinfo=UTC)  # 03:00 in Madrid (UTC+2)
    assert when(NIGHTLY_MADRID, summer, last_scheduled_at=summer - timedelta(days=1)) == summer


def test_a_run_by_hand_does_not_move_a_time_of_day() -> None:
    by_hand = datetime(2026, 11, 26, 1, 30, tzinfo=UTC)
    yesterday = datetime(2026, 11, 25, 2, 0, tzinfo=UTC)
    tonight = datetime(2026, 11, 26, 2, 0, tzinfo=UTC)

    assert (
        when(NIGHTLY_MADRID, tonight, last_run_at=by_hand, last_scheduled_at=yesterday) == tonight
    )


def test_only_the_chosen_days() -> None:
    weekdays = At(time="06:00", days=("mon", "tue", "wed", "thu", "fri"))
    saturday = datetime(2026, 11, 28, 6, 0, tzinfo=UTC)
    friday = datetime(2026, 11, 27, 6, 0, tzinfo=UTC)

    # On Saturday the latest time due is still Friday's, already run.
    assert when(weekdays, saturday, last_scheduled_at=friday) is None
    monday = datetime(2026, 11, 30, 6, 0, tzinfo=UTC)
    assert when(weekdays, monday, last_scheduled_at=friday) == monday


def test_after_a_week_down_it_runs_once_not_seven_times() -> None:
    back = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)
    week_ago = datetime(2026, 11, 19, 2, 0, tzinfo=UTC)

    first = when(NIGHTLY_MADRID, back, last_scheduled_at=week_ago)
    assert first == datetime(2026, 11, 26, 2, 0, tzinfo=UTC)
    assert when(NIGHTLY_MADRID, back, last_scheduled_at=first) is None


def test_a_source_that_never_ran_runs_at_once() -> None:
    now = datetime(2026, 11, 26, 14, 0, tzinfo=UTC)
    assert when(NIGHTLY_MADRID, now, last_run_at=None) == now
    assert when(Every(minutes=15), now, last_run_at=None) == now


@pytest.mark.parametrize(
    "raw",
    [
        {"kind": "at", "time": "25:00"},
        {"kind": "at", "time": "03:00", "timezone": "Mars/Olympus"},
        {"kind": "at", "time": "03:00", "days": []},
        {"kind": "every", "minutes": 1},
        {"kind": "cron", "expression": "* * * * *"},
    ],
)
def test_schedules_that_cannot_be_kept_are_refused(raw: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        parse(raw)


def test_days_are_kept_in_week_order() -> None:
    assert At(time="03:00", days=("fri", "mon")).days == ("mon", "fri")


def test_each_kind_of_source_has_a_sensible_default() -> None:
    assert default_for(WazuhConnector, "connect") == Every(minutes=15)
    assert default_for(IntelFeedsConnector, "connect") == Every(minutes=360)
    assert default_for(None, "managed") == At(time="03:00")

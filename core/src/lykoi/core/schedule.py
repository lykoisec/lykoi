# SPDX-License-Identifier: AGPL-3.0-or-later
"""When a source runs (ADR 0021): every N minutes, or at a time of day on chosen days.

No cron: an interval, or a time, the days and a time zone, is what people pick.
"""

from datetime import date, datetime, time, timedelta
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator

from lykoi.connectors.sdk import Connector, IntelSource

Day = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
DAYS: tuple[Day, ...] = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
WEEK_MINUTES = 7 * 24 * 60


class Every(BaseModel):
    """Every N minutes, counted from the last run, manual or not."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    kind: Literal["every"] = "every"
    minutes: int = Field(ge=5, le=WEEK_MINUTES, description="Between 5 minutes and a week.")


class At(BaseModel):
    """At a time of day, on the chosen days, in a time zone. A run started by hand does
    not move it."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    kind: Literal["at"] = "at"
    time: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$", description="HH:MM, 24-hour clock.")
    days: tuple[Day, ...] = Field(default=DAYS, min_length=1, max_length=7)
    timezone: str = Field(default="UTC", max_length=64, description="An IANA time zone.")

    @field_validator("days")
    @classmethod
    def _week_order(cls, days: tuple[Day, ...]) -> tuple[Day, ...]:
        return tuple(d for d in DAYS if d in days)

    @field_validator("timezone")
    @classmethod
    def _known(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("not a known time zone") from None
        if value not in available_timezones() and value != "UTC":
            raise ValueError("not a known time zone")
        return value


Schedule = Annotated[Every | At, Field(discriminator="kind")]
SCHEDULE: TypeAdapter[Every | At] = TypeAdapter(Schedule)

EVERY_15_MINUTES = Every(minutes=15)
EVERY_6_HOURS = Every(minutes=360)
NIGHTLY = At(time="03:00")


def default_for(cls: type[Connector] | None, mode: str) -> Every | At:
    """What a new source runs on unless told otherwise: tools Lykoi reads every 15
    minutes, threat intelligence feeds every 6 hours, scanners every night at 03:00 UTC."""
    if mode == "managed":
        return NIGHTLY
    if cls is not None and issubclass(cls, IntelSource):
        return EVERY_6_HOURS
    return EVERY_15_MINUTES


def parse(raw: dict[str, Any] | None) -> Every | At:
    return SCHEDULE.validate_python(raw or EVERY_15_MINUTES.model_dump())


def last_occurrence(schedule: At, now: datetime) -> datetime:
    """The latest time at or before ``now`` that the schedule names."""
    zone = ZoneInfo(schedule.timezone)
    local = now.astimezone(zone)
    hour, minute = (int(part) for part in schedule.time.split(":"))
    for back in range(8):
        day: date = local.date() - timedelta(days=back)
        if DAYS[day.weekday()] not in schedule.days:
            continue
        when = datetime.combine(day, time(hour, minute), tzinfo=zone)
        if when <= now:
            return when
    raise AssertionError("a schedule with at least one day always has one in the last week")


def due(
    schedule: Every | At,
    *,
    now: datetime,
    last_run_at: datetime | None,
    last_scheduled_at: datetime | None,
    created_at: datetime,
) -> datetime | None:
    """The scheduled time now due, or None. A source that never ran runs at once; one
    that was down runs once on its return, not once per time it missed."""
    if last_run_at is None:
        return now
    if isinstance(schedule, Every):
        return now if last_run_at + timedelta(minutes=schedule.minutes) <= now else None
    when = last_occurrence(schedule, now)
    if when <= (last_scheduled_at or created_at):
        return None
    return when

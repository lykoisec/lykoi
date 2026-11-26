// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { describeSchedule } from "./schedule";

describe("a schedule in words", () => {
  it("says intervals in the largest whole unit", () => {
    expect(describeSchedule({ kind: "every", minutes: 15 })).toBe("Every 15 minutes");
    expect(describeSchedule({ kind: "every", minutes: 60 })).toBe("Every hour");
    expect(describeSchedule({ kind: "every", minutes: 360 })).toBe("Every 6 hours");
    expect(describeSchedule({ kind: "every", minutes: 90 })).toBe("Every 90 minutes");
  });

  it("says the days, the time and the zone", () => {
    const at = { kind: "at" as const, time: "03:00", timezone: "UTC" };
    expect(
      describeSchedule({ ...at, days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] }),
    ).toBe("Every day at 03:00 UTC");
    expect(describeSchedule({ ...at, days: ["mon", "tue", "wed", "thu", "fri"] })).toBe(
      "Weekdays at 03:00 UTC",
    );
    expect(describeSchedule({ ...at, days: ["sun"], timezone: "Europe/Madrid" })).toBe(
      "Sunday at 03:00 Europe/Madrid",
    );
    expect(describeSchedule({ ...at, days: ["mon", "thu"] })).toBe("Mon, Thu at 03:00 UTC");
  });
});

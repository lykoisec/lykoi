// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * When a source runs (ADR 0021): every so many minutes or hours, or at a time of day,
 * every day or on chosen days, in a time zone. No cron to learn.
 */
import { useState } from "react";

import { Button } from "../../components/Button";
import { Checkbox, TextField } from "../../components/Fields";
import { Segmented } from "../../components/Filters";
import { DAYS, describeSchedule, localZone, type Day, type Schedule } from "./schedule";
import styles from "./Sources.module.css";

type How = "every" | "daily" | "days";
type Unit = "minutes" | "hours";

const ALL_DAYS: Day[] = DAYS.map((d) => d.id);

function initial(schedule: Schedule) {
  if (schedule.kind === "every") {
    const hours = schedule.minutes % 60 === 0;
    return {
      how: "every" as How,
      amount: String(hours ? schedule.minutes / 60 : schedule.minutes),
      unit: (hours ? "hours" : "minutes") as Unit,
      time: "03:00",
      days: ALL_DAYS,
      timezone: localZone(),
    };
  }
  return {
    how: (schedule.days.length === 7 ? "daily" : "days") as How,
    amount: "15",
    unit: "minutes" as Unit,
    time: schedule.time,
    days: [...schedule.days],
    timezone: schedule.timezone,
  };
}

export function SchedulePicker({
  schedule,
  verb,
  isSaving,
  onSave,
}: {
  schedule: Schedule;
  /** "Collect" or "Scan". */
  verb: string;
  isSaving: boolean;
  onSave: (schedule: Schedule) => void;
}) {
  const [state, setState] = useState(() => initial(schedule));
  const set = (change: Partial<typeof state>) => setState({ ...state, ...change });

  const amount = Number(state.amount);
  const minutes = state.unit === "hours" ? amount * 60 : amount;
  const chosen: Schedule =
    state.how === "every"
      ? { kind: "every", minutes }
      : {
          kind: "at",
          time: state.time,
          days: state.how === "daily" ? ALL_DAYS : state.days,
          timezone: state.timezone.trim(),
        };
  const problem =
    state.how === "every"
      ? !Number.isInteger(amount) || minutes < 5 || minutes > 7 * 24 * 60
        ? "Between 5 minutes and a week."
        : undefined
      : state.how === "days" && state.days.length === 0
        ? "Pick at least one day."
        : undefined;

  return (
    <form
      className={styles.schedule}
      onSubmit={(event) => {
        event.preventDefault();
        if (!problem) onSave(chosen);
      }}
    >
      <Segmented
        label={`${verb} how often`}
        value={state.how}
        onChange={(how) => set({ how: how as How })}
        options={[
          { id: "every", label: "Every" },
          { id: "daily", label: "Every day at" },
          { id: "days", label: "On some days at" },
        ]}
      />
      {state.how === "every" ? (
        <div className={styles.inline}>
          <TextField
            label="Every"
            type="number"
            value={state.amount}
            onChange={(value) => set({ amount: value })}
            error={problem}
          />
          <Segmented
            label="Unit"
            value={state.unit}
            onChange={(unit) => set({ unit: unit as Unit })}
            options={[
              { id: "minutes", label: "Minutes" },
              { id: "hours", label: "Hours" },
            ]}
          />
        </div>
      ) : (
        <>
          {state.how === "days" && (
            <fieldset className={styles.days}>
              <legend className={styles.label}>Days</legend>
              {DAYS.map((day) => (
                <Checkbox
                  key={day.id}
                  isSelected={state.days.includes(day.id)}
                  onChange={(on) =>
                    set({
                      days: on
                        ? ALL_DAYS.filter((d) => d === day.id || state.days.includes(d))
                        : state.days.filter((d) => d !== day.id),
                    })
                  }
                >
                  {day.short}
                </Checkbox>
              ))}
              {problem && <span className={styles.liveError}>{problem}</span>}
            </fieldset>
          )}
          <div className={`${styles.inline} ${styles.top}`}>
            <TextField
              label="Time"
              type="time"
              value={state.time}
              onChange={(time) => set({ time })}
            />
            <TextField
              label="Time zone"
              value={state.timezone}
              onChange={(timezone) => set({ timezone })}
              help="An IANA name, such as Europe/Madrid or UTC."
            />
          </div>
        </>
      )}
      <p className={styles.muted}>
        {problem ? "" : `${describeSchedule(chosen)}. `}
        {state.how === "every"
          ? "Counted from the last run, also one started by hand."
          : "A run started by hand does not move it."}
      </p>
      <Button type="submit" isWorking={isSaving} workingLabel="Saving" isDisabled={!!problem}>
        Save schedule
      </Button>
    </form>
  );
}

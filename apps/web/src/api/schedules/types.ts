/**
 * Contract of `GET/POST/PATCH/DELETE /api/v1/pwnagent/schedules` (docs/api.md,
 * «Schedules and external messages», lot 6 / D9).
 *
 * `kind` and `action` use the closed server vocabularies in
 * `pwnproxy/services/pwnagent/schedule_calc.py`
 * (`SCHEDULE_KINDS`, `SCHEDULE_ACTIONS`). `next_run_at` and `last_result` are
 * server-owned: no request body of this module carries them.
 */

export type ScheduleKind = "interval" | "daily" | "weekly";

export type ScheduleAction = "turn" | "cartographer" | "kick";

/** `interval`: `{minutes}` (>= 15). */
export interface IntervalSpec {
  minutes: number;
}

/** `daily`: `{time}` ("HH:MM", 24-hour, the schedule's own zone). */
export interface DailySpec {
  time: string;
}

/** `weekly`: `{time, weekdays}` with ISO numbers, 1 = Monday, 7 = Sunday. */
export interface WeeklySpec {
  time: string;
  weekdays: number[];
}

export type ScheduleSpec = IntervalSpec | DailySpec | WeeklySpec;

/** One row as the server publishes it (`_schedule_item`). */
export interface Schedule {
  id: string;
  kind: ScheduleKind;
  /** The stored spec object; read per `kind`, never assumed. */
  spec: Record<string, unknown>;
  tz: string;
  action: ScheduleAction;
  enabled: boolean;
  /** ISO instant (UTC) or `null` while disabled. Server-owned. */
  next_run_at: string | null;
  /** One short sentence, kept exactly as sent. Server-owned; `null` before any run. */
  last_result: string | null;
  /** ISO instant of the last claim or `null`. */
  last_run_at: string | null;
  created_at: string;
  updated_at: string;
}

/** Body of `POST /schedules` (the server forbids extra fields). */
export interface ScheduleCreateBody {
  kind: ScheduleKind;
  spec: ScheduleSpec;
  tz: string;
  action: ScheduleAction;
  enabled: boolean;
}

/** Body of `PATCH /schedules/{id}`: every field optional, no extras. */
export interface SchedulePatchBody {
  kind?: ScheduleKind;
  spec?: ScheduleSpec;
  tz?: string;
  action?: ScheduleAction;
  enabled?: boolean;
}

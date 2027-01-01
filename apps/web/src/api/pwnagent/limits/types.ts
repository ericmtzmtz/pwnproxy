/**
 * Shapes of `GET`/`PUT /api/v1/pwnagent/limits` (`docs/api.md` "Run limits and
 * mode"; verified against `pwnproxy/transport/rest/pwnagent_limits.py` and
 * `pwnproxy/services/pwnagent/run_limits.py`).
 *
 * The server decides every value, bound and label: this module only names
 * them. `unit` and `label` are the server's own wording and are shown as
 * text, never as HTML.
 */

/** One mode the server offers, in display order (`ask_me`, `yolo`). */
export interface RunMode {
  id: string;
  label: string;
}

/**
 * One limit of the catalogue, in display order. `value` is the effective one
 * (saved, else factory), `default` the factory one, `min`/`max` its bounds and
 * `required_in` the modes that require it.
 *
 * The answer does not say whether decimals are accepted: only `unit: "usd"`
 * accepts them, every other limit is a whole number.
 */
export interface RunLimitEntry {
  key: string;
  label: string;
  unit: string;
  value: number;
  default: number;
  min: number;
  max: number;
  required_in: string[];
}

/** The `GET /limits` answer: the current mode, both modes and the five limits. */
export interface RunLimitsResponse {
  mode: string;
  modes: RunMode[];
  limits: RunLimitEntry[];
}

/**
 * Body of `PUT /limits`: only what is sent changes, `null` restores the
 * factory value of that limit.
 */
export interface RunLimitsPatch {
  mode?: string;
  limits?: Record<string, number | null>;
}

/**
 * Body of `PATCH /pwnagent/runs/{run_id}/limits` (`docs/api.md` "Run limits
 * and mode"): only the limits that changed, and whether a paused run goes on
 * after saving. `mode` never travels here: a run's mode is fixed at kick.
 */
export interface RunLimitsChangeBody {
  limits: Record<string, number>;
  resume: boolean;
}

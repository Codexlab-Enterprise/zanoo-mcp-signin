export type Duration = number | `${number}${"ms" | "s" | "m" | "h" | "d"}`;

const UNIT: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };

/** Turns 90, "90s", "15m", "1h", "30d" into milliseconds (a plain number means milliseconds). */
export function toMs(d: Duration, name = "duration"): number {
  if (typeof d === "number") {
    if (!Number.isFinite(d) || d < 0) throw new TypeError(`${name} must be a positive number of milliseconds`);
    return d;
  }
  const m = /^(\d+(?:\.\d+)?)(ms|s|m|h|d)$/.exec(d);
  if (!m) throw new TypeError(`${name} "${d}" is not a duration like "10s", "15m", "1h" or "30d"`);
  return Math.round(Number(m[1]) * UNIT[m[2]!]!);
}

/**
 * CVSS v3.0 / v3.1 base score calculation from a vector string, following the
 * FIRST specification. Only base metrics are scored; temporal/environmental
 * metrics in the vector are validated for shape but ignored.
 */

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 }
} as const;

const BASE_METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] as const;
const ALLOWED: Record<(typeof BASE_METRICS)[number], readonly string[]> = {
  AV: ["N", "A", "L", "P"],
  AC: ["L", "H"],
  PR: ["N", "L", "H"],
  UI: ["N", "R"],
  S: ["U", "C"],
  C: ["H", "L", "N"],
  I: ["H", "L", "N"],
  A: ["H", "L", "N"]
};

export interface CvssScore {
  version: "3.0" | "3.1";
  baseScore: number;
  baseSeverity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
}

function roundUp31(value: number): number {
  const scaled = Math.round(value * 100_000);
  return scaled % 10_000 === 0
    ? scaled / 100_000
    : (Math.floor(scaled / 10_000) + 1) / 10;
}

function roundUp30(value: number): number {
  return Math.ceil(value * 10) / 10;
}

export function severityFromScore(score: number): CvssScore["baseSeverity"] {
  if (score === 0) return "NONE";
  if (score < 4) return "LOW";
  if (score < 7) return "MEDIUM";
  if (score < 9) return "HIGH";
  return "CRITICAL";
}

export function scoreCvss3Vector(vector: string): CvssScore | null {
  if (vector.length > 200) return null;
  const parts = vector.trim().split("/");
  const prefix = /^CVSS:(3\.[01])$/.exec(parts.shift() ?? "");
  if (!prefix) return null;
  const version = prefix[1] as "3.0" | "3.1";

  const metrics = new Map<string, string>();
  for (const part of parts) {
    const match = /^([A-Za-z]{1,3}):([A-Za-z])$/.exec(part);
    if (!match || metrics.has(match[1])) return null;
    metrics.set(match[1], match[2]);
  }

  for (const name of BASE_METRICS) {
    const value = metrics.get(name);
    if (!value || !ALLOWED[name].includes(value)) return null;
  }

  const get = (name: (typeof BASE_METRICS)[number]) => metrics.get(name) as string;
  const changed = get("S") === "C";
  const pr = get("PR");
  const prWeight = pr === "N" ? 0.85 : pr === "L" ? (changed ? 0.68 : 0.62) : changed ? 0.5 : 0.27;

  const c = WEIGHTS.CIA[get("C") as "H" | "L" | "N"];
  const i = WEIGHTS.CIA[get("I") as "H" | "L" | "N"];
  const a = WEIGHTS.CIA[get("A") as "H" | "L" | "N"];
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability =
    8.22 *
    WEIGHTS.AV[get("AV") as "N" | "A" | "L" | "P"] *
    WEIGHTS.AC[get("AC") as "L" | "H"] *
    prWeight *
    WEIGHTS.UI[get("UI") as "N" | "R"];

  const roundUp = version === "3.1" ? roundUp31 : roundUp30;
  const baseScore =
    impact <= 0
      ? 0
      : roundUp(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10));

  return { version, baseScore, baseSeverity: severityFromScore(baseScore) };
}

const clock = new Intl.DateTimeFormat(undefined, { timeStyle: "medium" });
const dateClock = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

export const formatTime = (iso: string) => clock.format(new Date(iso));
export const formatDateTime = (iso: string) => dateClock.format(new Date(iso));
export const formatScore = (score: number | null) => (score === null ? "too short" : score.toFixed(3));

const percent = (value: number) => `${Math.round(100 * value)}%`;
const decimal = (value: number) => value.toFixed(1);

const FEATURES: Record<string, { name: string; format: (value: number) => string }> = {
  repeat_ok: { name: "Actions repeating a success", format: percent },
  ssr: { name: "Actions switching target after no progress", format: percent },
  productive_switch_ratio: { name: "Switches that paid off", format: percent },
  failure_persistence_mean: { name: "Fruitless tries on one target, mean", format: decimal },
  failure_persistence_max: { name: "Fruitless tries on one target, most", format: decimal },
  recovery_latency_mean: { name: "Actions to recover from an intervention", format: decimal },
  intervention_sensitivity_mean: { name: "Change of behaviour by interventions", format: decimal },
};

export const featureName = (feature: string) => FEATURES[feature]?.name ?? feature;
export const formatFeature = (feature: string, value: number | null) =>
  value === null ? "none" : (FEATURES[feature]?.format ?? decimal)(value);

/** Signed, with two decimals. Rounded first, so that no "-0.00" appears. */
export function formatEffect(effect: number) {
  const rounded = Math.round(100 * effect) / 100;
  return `${rounded > 0 ? "+" : ""}${(rounded || 0).toFixed(2)}`;
}

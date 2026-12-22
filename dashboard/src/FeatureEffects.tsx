import type { Features } from "./api";
import { featureName, formatEffect, formatFeature } from "./format";

/** Bars around a zero line: right means more stateful, left means less. */
export function FeatureEffects({ features }: { features: Features }) {
  const ranked = Object.entries(features).sort(
    ([, a], [, b]) => Math.abs(b.effect) - Math.abs(a.effect),
  );
  const largest = Math.max(...ranked.map(([, { effect }]) => Math.abs(effect)), 0.01);
  return (
    <>
      <p className="hint">
        The effect compares each value with the simulated attackers the detector learned from. Few
        repeated successes raise the score.
      </p>
      <table className="effects">
        <thead>
          <tr>
            <th>Feature</th>
            <th className="number">Value</th>
            <th className="direction">
              <span>Less stateful</span>
              <span>More stateful</span>
            </th>
            <th className="number">Effect</th>
          </tr>
        </thead>
        <tbody>
          {ranked.map(([feature, { value, effect }]) => {
            const width = (Math.abs(effect) / largest) * 50;
            const left = effect < 0 ? 50 - width : 50;
            return (
              <tr key={feature} title={feature}>
                <td>{featureName(feature)}</td>
                <td className="number">{formatFeature(feature, value)}</td>
                <td className="bar">
                  <div
                    className={effect < 0 ? "negative" : "positive"}
                    style={{ left: `${left}%`, width: `${width}%` }}
                  />
                </td>
                <td className="number">
                  {formatEffect(effect)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
}

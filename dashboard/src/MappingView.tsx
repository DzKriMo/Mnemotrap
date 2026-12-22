import { type CoverageRow, useResource } from "./api";

export function MappingView({ revision }: { revision: number }) {
  const { data, error } = useResource<CoverageRow[]>("/api/coverage", revision);
  if (error) return <p className="error">Could not load the mapping. {error}</p>;
  if (!data) return <p>Loading</p>;

  const of = (outcome: CoverageRow["outcome"]) => data.filter((row) => row.outcome === outcome);
  const sum = (rows: CoverageRow[]) => rows.reduce((total, row) => total + row.count, 0);
  const mapped = sum(of("mapped"));
  const unmapped = sum(of("unmapped"));
  const relevant = mapped + unmapped;
  return (
    <>
      <h1>Event mapping</h1>
      <dl className="facts">
        <div>
          <dt>Relevant events mapped</dt>
          <dd>{relevant ? `${((100 * mapped) / relevant).toFixed(1)}%` : "none yet"}</dd>
        </div>
        <div>
          <dt>Mapped</dt>
          <dd>{mapped}</dd>
        </div>
        <div>
          <dt>Unmapped</dt>
          <dd>{unmapped}</dd>
        </div>
        <div>
          <dt>Ignored by a rule</dt>
          <dd>{sum(of("ignored"))}</dd>
        </div>
      </dl>
      <h2>Unmapped events</h2>
      <p className="hint">Nothing is guessed. Each kind here needs a rule, or a reason to ignore it.</p>
      <Kinds rows={of("unmapped")} empty="Every event so far has a rule." />
      <h2>Rules that produced actions</h2>
      <Kinds rows={of("mapped")} empty="No actions yet." />
      <h2>Rules that ignored events</h2>
      <Kinds rows={of("ignored")} empty="None." />
    </>
  );
}

function Kinds({ rows, empty }: { rows: CoverageRow[]; empty: string }) {
  if (!rows.length) return <p>{empty}</p>;
  const hasExamples = rows.some((row) => row.example);
  return (
    <table className={hasExamples ? undefined : "compact"}>
      <thead>
        <tr>
          <th className="number">Count</th>
          <th>{hasExamples ? "Kind" : "Rule"}</th>
          {hasExamples && <th>Latest example</th>}
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.kind}>
            <td className="number">{row.count}</td>
            <td>{row.kind}</td>
            {hasExamples && (
              <td className="code">
                <pre>{row.example}</pre>
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

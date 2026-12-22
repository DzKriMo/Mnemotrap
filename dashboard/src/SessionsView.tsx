import { type Session, useResource } from "./api";
import { TRAP_STATES } from "./TrapView";
import { formatDateTime, formatScore, formatTime } from "./format";

const LABELS = { true_positive: "True positive", false_positive: "False positive" };

export function SessionsView({ revision }: { revision: number }) {
  const { data, error } = useResource<Session[]>("/api/sessions", revision);
  if (error) return <p className="error">Could not load sessions. {error}</p>;
  if (!data) return <p>Loading</p>;
  return (
    <>
      <h1>Attack sessions</h1>
      <p className="hint">
        Caught sessions come first, then the rest by how stateful the behaviour looks. The score
        orders sessions. It is not a probability, and it does not tell a person from a program.
      </p>
      {data.length === 0 ? (
        <p>No activity yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th className="number">Score</th>
              <th>Origin</th>
              <th>Trap</th>
              <th>Hosts reached</th>
              <th className="number">Actions</th>
              <th>Started</th>
              <th>Last seen</th>
              <th>Verdict</th>
            </tr>
          </thead>
          <tbody>
            {data.map((session) => (
              <tr key={session.id}>
                <td className="number">{formatScore(session.score)}</td>
                <td>
                  <a href={`#/session/${encodeURIComponent(session.id)}`}>{session.origin}</a>
                </td>
                <td className={session.trap === "caught" ? "caught" : undefined}>
                  {session.trap && TRAP_STATES[session.trap]}
                </td>
                <td>{session.hosts.join(", ")}</td>
                <td className="number">{session.action_count}</td>
                <td>{formatDateTime(session.started)}</td>
                <td>{formatTime(session.last_seen)}</td>
                <td>{session.label ? LABELS[session.label] : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

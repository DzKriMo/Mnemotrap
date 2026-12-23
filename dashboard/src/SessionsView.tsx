import { type Session, useResource } from "./api";
import { TRAP_STATES } from "./TrapView";
import { formatDateTime, formatScore, formatTime } from "./format";

const LABELS = { true_positive: "True positive", false_positive: "False positive" };

export function SessionsView({ revision }: { revision: number }) {
  const { data, error } = useResource<Session[]>("/api/sessions", revision);
  if (error) return <p className="error">Could not load sessions. {error}</p>;
  if (!data) return <p>Loading</p>;
  // Whoever uses bait is a suspect, listed or not.
  const isJob = (session: Session) => session.is_known_job && session.trap !== "caught";
  const suspects = data.filter((session) => !isJob(session));
  const jobs = data.filter(isJob);
  return (
    <>
      <h1>Attack sessions</h1>
      <p className="hint">
        Caught sessions come first, then the rest by how stateful the behaviour looks. The score
        orders sessions. It is not a probability, and it does not tell a person from a program.
      </p>
      {suspects.length === 0 ? <p>No activity yet.</p> : <SessionTable sessions={suspects} />}
      {jobs.length > 0 && (
        <details>
          <summary>Known jobs ({jobs.length})</summary>
          <p className="hint">
            Sessions that did only what a listed job does. They get no bait. The first action that
            does not fit moves a session to the list above.
          </p>
          <JobTable sessions={jobs} />
        </details>
      )}
    </>
  );
}

function SessionTable({ sessions }: { sessions: Session[] }) {
  return (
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
        {sessions.map((session) => (
          <tr key={session.id}>
            <td className="number">{formatScore(session.score)}</td>
            <td>
              <SessionLink session={session} />
              {session.left_job_at !== null && <div className="note">No longer {session.job}</div>}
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
  );
}

function JobTable({ sessions }: { sessions: Session[] }) {
  const latestFirst = [...sessions].sort(
    (a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen),
  );
  return (
    <table>
      <thead>
        <tr>
          <th>Job</th>
          <th>Origin</th>
          <th>Hosts reached</th>
          <th className="number">Actions</th>
          <th>Started</th>
          <th>Last seen</th>
        </tr>
      </thead>
      <tbody>
        {latestFirst.map((session) => (
          <tr key={session.id}>
            <td>{session.job}</td>
            <td>
              <SessionLink session={session} />
            </td>
            <td>{session.hosts.join(", ")}</td>
            <td className="number">{session.action_count}</td>
            <td>{formatDateTime(session.started)}</td>
            <td>{formatTime(session.last_seen)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function SessionLink({ session }: { session: Session }) {
  return <a href={`#/session/${encodeURIComponent(session.id)}`}>{session.origin}</a>;
}

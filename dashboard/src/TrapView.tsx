import { useState } from "react";
import {
  type Bait,
  decide,
  type Mode,
  setMode,
  type Touch,
  type Trap,
  type Unbaited,
  useResource,
} from "./api";
import { formatDateTime, formatTime } from "./format";

const MODES: { mode: Mode; name: string; effect: string }[] = [
  { mode: "off", name: "Off", effect: "Nothing is planted, and bait on the hosts is removed." },
  { mode: "dry_run", name: "Dry run", effect: "Decisions are recorded, but nothing is planted." },
  {
    mode: "on",
    name: "On",
    effect: "Bait is planted, after your approval where the policy asks for it.",
  },
];

export const TRAP_STATES: Record<string, string> = {
  dry_run: "Dry run",
  proposed: "Needs approval",
  rejected: "Rejected",
  approved: "Approved",
  sent: "Being planted",
  planted: "Bait planted",
  removing: "Being removed",
  removed: "Bait removed",
  failed: "Not planted",
  read: "Bait read",
  caught: "Caught",
};

export function TrapView({ revision }: { revision: number }) {
  const [edits, setEdits] = useState(0);
  const [failure, setFailure] = useState<string>();
  const { data, error } = useResource<Trap>("/api/trap", revision + edits);
  if (error) return <p className="error">Could not load the trap. {error}</p>;
  if (!data) return <p>Loading</p>;
  const act = (request: Promise<void>) =>
    request
      .then(() => setFailure(undefined))
      .catch((reason: Error) => setFailure(reason.message))
      .finally(() => setEdits((count) => count + 1));
  const waiting = data.baits.filter((bait) => bait.state === "proposed").length;
  return (
    <>
      <h1>Trap</h1>
      <p className="hint">
        Each attacker gets a note with a login nobody else has seen. It leads to a decoy server.
        Whoever uses it is caught, whatever address or account they come from. So is whoever tries
        the decoy without it, because nobody has a reason to go there.
      </p>
      <div className="verdict" role="group" aria-label="Mode of the trap">
        {MODES.map(({ mode, name }) => (
          <button key={mode} aria-pressed={data.mode === mode} onClick={() => act(setMode(mode))}>
            {name}
          </button>
        ))}
        {failure && <span className="error">Not done. {failure}</span>}
      </div>
      <p className="hint">{MODES.find(({ mode }) => mode === data.mode)?.effect}</p>
      <h2>Bait{waiting > 0 && `, ${waiting} waiting for approval`}</h2>
      {data.baits.length === 0 ? (
        <p>No bait yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>For session</th>
              <th>Host</th>
              <th>User</th>
              <th>State</th>
              <th>Read</th>
              <th>Used</th>
              <th>
                <span className="visually-hidden">Decision</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {data.baits.map((bait) => (
              <tr key={bait.id}>
                <td>
                  <a href={`#/session/${encodeURIComponent(bait.session_id)}`}>
                    {bait.origin ?? bait.session_id}
                  </a>
                </td>
                <td>{bait.host}</td>
                <td>{bait.account}</td>
                <td>{TRAP_STATES[bait.state]}</td>
                <td>{first(bait, "read")}</td>
                <td>{first(bait, "used")}</td>
                <td>
                  <Decision bait={bait} act={act} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data.unbaited.length > 0 && (
        <>
          <h2>Tried the decoy without bait</h2>
          <table>
            <thead>
              <tr>
                <th>Session</th>
                <th>First attempt</th>
                <th>As</th>
                <th className="number">Attempts</th>
              </tr>
            </thead>
            <tbody>
              {data.unbaited.map((visit) => (
                <tr key={visit.session_id}>
                  <td>
                    <a href={`#/session/${encodeURIComponent(visit.session_id)}`}>
                      {visit.origin}
                    </a>
                  </td>
                  <td>{formatDateTime(visit.time)}</td>
                  <td className="code">{visit.account}</td>
                  <td className="number">{visit.attempts}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <h2>Log</h2>
      <table className="compact">
        <tbody>
          {data.log.map((entry) => (
            <tr key={entry.id}>
              <td>{formatDateTime(entry.time)}</td>
              <td>{entry.actor}</td>
              <td>{entry.event.replace("_", " ")}</td>
              <td className="code">{entry.bait_id}</td>
              <td>{entry.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function first(bait: Bait, kind: Touch["kind"]) {
  const touch = bait.touches.find((item) => item.kind === kind);
  if (!touch) return "";
  const by = touch.session_id === bait.session_id ? "" : ` by ${touch.origin}`;
  return `${formatTime(touch.time)}${by}`;
}

function Decision({ bait, act }: { bait: Bait; act: (request: Promise<void>) => void }) {
  if (bait.state === "proposed")
    return (
      <span className="verdict">
        <button onClick={() => act(decide(bait.id, "approve"))}>Approve</button>
        <button onClick={() => act(decide(bait.id, "reject"))}>Reject</button>
      </span>
    );
  if (bait.state === "planted")
    return <button onClick={() => act(decide(bait.id, "remove"))}>Remove</button>;
  return null;
}

/** What the trap knows about one session, in plain sentences. */
export function SessionTrap({
  id,
  baits,
  unbaited,
}: {
  id: string;
  baits: Bait[];
  unbaited: Unbaited | null;
}) {
  if (baits.length === 0 && !unbaited) return null;
  return (
    <section>
      <h2>Trap</h2>
      {unbaited && (
        <ul className="trap">
          <li>
            {formatTime(unbaited.time)}: tried to log in to the decoy as{" "}
            <strong>{unbaited.account}</strong>, without bait
            {unbaited.attempts > 1 && `, ${unbaited.attempts} attempts in total`}. Nobody has a
            reason to go there.
          </li>
        </ul>
      )}
      {baits.map((bait) => (
        <ul key={bait.id} className="trap">
          <li>
            {bait.session_id === id ? (
              <>
                Bait for this session: a note for <strong>{bait.account}</strong> on{" "}
                <strong>{bait.host}</strong>. {TRAP_STATES[bait.state]}
                {bait.planted &&
                  `${bait.state === "planted" ? " at" : ", planted"} ${formatTime(bait.planted)}`}
                .
              </>
            ) : (
              <>
                Touched the bait of session{" "}
                <a href={`#/session/${encodeURIComponent(bait.session_id)}`}>
                  {bait.origin ?? bait.session_id}
                </a>
                . Both are the same attacker, or share what they find.
              </>
            )}
          </li>
          {bait.touches.map((touch) => (
            <li key={`${touch.session_id}-${touch.sequence}`}>
              {formatTime(touch.time)}: {touch.kind === "read" ? "note read" : "login used on the decoy"}
              {touch.session_id === id ? `, action ${touch.sequence}` : ` by ${touch.origin}`}
            </li>
          ))}
        </ul>
      ))}
    </section>
  );
}

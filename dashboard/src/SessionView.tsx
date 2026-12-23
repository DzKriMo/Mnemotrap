import { useState } from "react";
import { type Action, ALARMS, type Label, type SessionDetail, setLabel, useResource } from "./api";
import { FeatureEffects } from "./FeatureEffects";
import { formatDateTime, formatScore, formatTime } from "./format";
import { ScoreChart } from "./ScoreChart";
import { SessionTrap } from "./TrapView";

export function SessionView({ id, revision }: { id: string; revision: number }) {
  const [edits, setEdits] = useState(0);
  const [labelError, setLabelError] = useState<string>();
  const { data, error } = useResource<SessionDetail>(
    `/api/sessions/${encodeURIComponent(id)}`,
    revision + edits,
  );
  if (error) return <p className="error">Could not load this session. {error}</p>;
  if (!data) return <p>Loading</p>;

  const judge = (label: Label) =>
    setLabel(id, data.label === label ? null : label)
      .then(() => setLabelError(undefined))
      .catch((reason: Error) => setLabelError(reason.message))
      .finally(() => setEdits((count) => count + 1));

  return (
    <>
      <p>
        <a href="#/">All sessions</a>
      </p>
      <h1>{data.origin}</h1>
      <dl className="facts">
        <div>
          <dt>Score</dt>
          <dd>{formatScore(data.score)}</dd>
        </div>
        <div>
          <dt>Actions</dt>
          <dd>{data.action_count}</dd>
        </div>
        <div>
          <dt>Hosts reached</dt>
          <dd>{data.hosts.join(", ")}</dd>
        </div>
        <div>
          <dt>Started</dt>
          <dd>{formatDateTime(data.started)}</dd>
        </div>
      </dl>
      <div className="verdict" role="group" aria-label="Verdict">
        <button aria-pressed={data.label === "true_positive"} onClick={() => judge("true_positive")}>
          True positive
        </button>
        <button
          aria-pressed={data.label === "false_positive"}
          onClick={() => judge("false_positive")}
        >
          False positive
        </button>
        {labelError && <span className="error">Not saved. {labelError}</span>}
      </div>
      {data.job && (
        <p>
          {data.left_job_at === null ? (
            <>
              This is the known job <strong>{data.job}</strong>. It gets no bait.
            </>
          ) : (
            <>
              Comes from the address of the known job <strong>{data.job}</strong>, but action{" "}
              {data.left_job_at} is not part of it. Somebody may be using its login.
            </>
          )}
        </p>
      )}
      <SessionTrap id={id} baits={data.baits} unbaited={data.unbaited} />
      {data.alarms.length > 0 && (
        <p>
          Reported to Wazuh:{" "}
          {data.alarms
            .map(({ reason, sent }) => `${ALARMS[reason]} (${formatTime(sent)})`)
            .join(", ")}
          .
        </p>
      )}
      {data.features ? (
        <div className="panels">
          <section>
            <h2>Score after each action</h2>
            <ScoreChart actions={data.actions} />
          </section>
          <section>
            <h2>What moved the score</h2>
            <FeatureEffects features={data.features} />
          </section>
        </div>
      ) : (
        <p className="hint">The first score appears after 25 actions.</p>
      )}
      <h2>Actions</h2>
      <p className="hint">Select a row to see the raw event it was mapped from.</p>
      <Timeline actions={data.actions} />
    </>
  );
}

function Timeline({ actions }: { actions: Action[] }) {
  const [open, setOpen] = useState<number>();
  return (
    <table>
      <thead>
        <tr>
          <th className="number">No.</th>
          <th>Time</th>
          <th>Verb</th>
          <th>Target</th>
          <th>Status</th>
          <th>Seen on</th>
          <th>Account</th>
          <th className="number">Score</th>
        </tr>
      </thead>
      {actions.map((action) => {
        const isOpen = open === action.sequence;
        return (
          <tbody key={action.sequence}>
            <tr>
              <td className="number">
                <button
                  className="row"
                  aria-expanded={isOpen}
                  onClick={() => setOpen(isOpen ? undefined : action.sequence)}
                >
                  {action.sequence}
                </button>
              </td>
              <td>{formatTime(action.time)}</td>
              <td>{action.verb}</td>
              <td className="code">{action.target}</td>
              <td>{action.status}</td>
              <td>{action.host}</td>
              <td>{action.account}</td>
              <td className="number">{action.score?.toFixed(3)}</td>
            </tr>
            {isOpen && (
              <tr className="raw">
                <td colSpan={8}>
                  <p>Rule: {action.rule}</p>
                  <pre>{action.raw}</pre>
                </td>
              </tr>
            )}
          </tbody>
        );
      })}
    </table>
  );
}

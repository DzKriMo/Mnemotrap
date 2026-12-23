import { useEffect, useState } from "react";

export type Label = "true_positive" | "false_positive" | null;
export type Features = Record<string, { value: number | null; effect: number }>;

export interface Session {
  id: string;
  origin: string;
  started: string;
  last_seen: string;
  hosts: string[];
  action_count: number;
  score: number | null;
  features: Features | null;
  label: Label;
  /** State of its bait, "read" once it was read, or "caught". */
  trap: string | null;
  /** Name of the listed job it comes from. */
  job: string | null;
  /** The first action that was not part of that job. */
  left_job_at: number | null;
  is_known_job: boolean;
}

export interface Action {
  sequence: number;
  time: string;
  verb: string;
  target: string;
  status: string;
  host: string;
  account: string | null;
  rule: string;
  raw: string;
  score: number | null;
  features: Features | null;
}

export interface SessionDetail extends Session {
  actions: Action[];
  baits: Bait[];
  unbaited: Unbaited | null;
  /** What Wazuh was told about this session, and when. */
  alarms: { reason: keyof typeof ALARMS; sent: string }[];
}

export const ALARMS = {
  bait_used: "used a bait",
  bait_shared: "its bait was used by somebody else",
  decoy_login: "tried the decoy",
  left_job: "no longer fits its job",
};

export type Mode = "off" | "dry_run" | "on";

export interface Touch {
  session_id: string;
  origin: string;
  sequence: number;
  time: string;
  kind: "read" | "used";
}

export interface Bait {
  id: string;
  session_id: string;
  /** Null if the session no longer exists. */
  origin: string | null;
  host: string;
  account: string;
  state: string;
  planted: string | null;
  touches: Touch[];
}

/** Login attempts at the decoy without bait, by one session. */
export interface Unbaited {
  session_id: string;
  origin: string;
  /** Of the first attempt, like the account. */
  time: string;
  account: string;
  attempts: number;
}

export interface Trap {
  mode: Mode;
  baits: Bait[];
  unbaited: Unbaited[];
  log: {
    id: number;
    time: string;
    actor: string;
    event: string;
    bait_id: string | null;
    detail: string | null;
  }[];
}

export interface CoverageRow {
  outcome: "mapped" | "ignored" | "unmapped";
  kind: string;
  count: number;
  example: string | null;
}

async function get<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`${path}: ${response.status} ${response.statusText}`);
  return response.json() as Promise<T>;
}

async function put(path: string, body: object): Promise<void> {
  const response = await fetch(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${path}: ${response.status} ${response.statusText}`);
}

export const setLabel = (id: string, label: Label) =>
  put(`/api/sessions/${encodeURIComponent(id)}/label`, { label });
export const setMode = (mode: Mode) => put("/api/trap/mode", { mode });
export const decide = (bait: string, decision: "approve" | "reject" | "remove") =>
  put(`/api/trap/baits/${encodeURIComponent(bait)}`, { decision });

/** Load a resource, and again whenever `revision` changes. Old data stays visible. */
export function useResource<T>(path: string, revision: number) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string>();
  useEffect(() => {
    let isCurrent = true;
    get<T>(path)
      .then((value) => {
        if (!isCurrent) return;
        setData(value);
        setError(undefined);
      })
      .catch((reason: Error) => isCurrent && setError(reason.message));
    return () => {
      isCurrent = false;
    };
  }, [path, revision]);
  return { data, error };
}

const REFRESH_INTERVAL = 500;
const RECONNECT_DELAY = 2000;

/**
 * Count changes announced by the server, at most two per second. After a lost
 * connection everything is reloaded, since announcements may have been missed.
 */
export function useLiveRevision() {
  const [revision, setRevision] = useState(0);
  const [isLive, setIsLive] = useState(false);
  useEffect(() => {
    let socket: WebSocket;
    let reconnect: number | undefined;
    let pending: number | undefined;
    const refresh = () => {
      pending ??= window.setTimeout(() => {
        pending = undefined;
        setRevision((value) => value + 1);
      }, REFRESH_INTERVAL);
    };
    const connect = () => {
      const scheme = location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${scheme}://${location.host}/api/live`);
      socket.onopen = () => {
        setIsLive(true);
        refresh();
      };
      socket.onmessage = (event: MessageEvent<string>) => {
        const { sessions } = JSON.parse(event.data) as { sessions: string[] };
        if (sessions.length) refresh();
      };
      socket.onclose = () => {
        setIsLive(false);
        reconnect = window.setTimeout(connect, RECONNECT_DELAY);
      };
    };
    connect();
    return () => {
      socket.onclose = null;
      socket.close();
      window.clearTimeout(reconnect);
      window.clearTimeout(pending);
    };
  }, []);
  return { revision, isLive };
}

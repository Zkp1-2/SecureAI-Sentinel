import React, {useEffect, useState} from "react";

export function Watch({call, openTasks}) {
  const [snapshot, setSnapshot] = useState(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let stopped = false;
    async function load() {
      try {
        const next = await call("watch");
        if (!stopped) {
          setSnapshot(next);
          setError(false);
        }
      } catch { if (!stopped) setError(true); }
    }
    load();
    const timer = setInterval(load, 60000);
    return () => { stopped = true; clearInterval(timer); };
  }, []);
  return <>
    <p>Active tasks are reviewed every minute while this view is open. Fixed tasks leave the queue automatically.</p>
    {error && <p role="alert">Refresh failed. Results may be out of date.</p>}
    {snapshot && <>
      <section className="stats4">
        {Object.entries(snapshot.counts).map(([k, count]) =>
          <article key={k}><span>{k.replaceAll("_", " ").toUpperCase()}</span><strong>{count}</strong></article>)}
      </section>
      <h2>Review queue</h2>
      {snapshot.alerts.length === 0 && <p>No policy alerts.</p>}
      {snapshot.alerts.map(a => <article key={a.id}>
        <small>{a.priority} · #{a.id} · {a.due}</small>
        <h3>{a.asset} · {a.owner}</h3>
        <p>{a.reasons.join(" / ")}</p>
      </article>)}
      <button onClick={openTasks}>Open remediation</button>
    </>}
  </>;
}

export function Sessions({call, attempt}) {
  const [state, setState] = useState(null);
  async function load() { setState(await call("session")); }
  useEffect(() => { attempt(load); }, []);
  return state && <>
    <p>Workspace · {state.workspace} / Authenticator · {state.mfa ? "Enabled" : "Not enrolled"}</p>
    {!state.mfa && <p>Enroll with enroll_mfa.py on the backend. See START-HERE.md.</p>}
    {state.sessions.map(s => <article key={s.sid}>
      <strong>{s.current ? "Current session" : "Other session"}</strong>
      <p>Started {new Date(s.started*1000).toLocaleString()} · Expires {new Date(s.expires*1000).toLocaleString()}</p>
      {!s.current && <button onClick={() => attempt(async () => {
        await call("session/" + s.sid, {}, "DELETE");
        await load();
      })}>Revoke</button>}
    </article>)}
  </>;
}

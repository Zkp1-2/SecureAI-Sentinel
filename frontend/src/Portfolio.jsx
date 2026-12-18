import React, { useState } from "react";
import { CircleCheck, Clock3, Globe, ListTodo } from "lucide-react";
import "./portfolio.css";

export default function Portfolio({ tasks, openTasks }) {
  const [owner, setOwner] = useState("");
  const [scope, setScope] = useState("Active");
  const [external, setExternal] = useState(false);
  const [limit, setLimit] = useState(8);
  const [band, setBand] = useState("");
  const owners = [...new Set(tasks.map(t => t.owner))].sort();
  const pool = tasks.filter(t => (!owner || t.owner === owner) && (!external || t.exposed));
  const active = pool.filter(t => t.state !== "Fixed");
  const late = active.filter(t => t.overdue);
  const fixed = pool.length - active.length;
  const filtered = pool.filter(t => scope === "All" || (scope === "Active" && t.state !== "Fixed")
    || (scope === "Overdue" && t.overdue) || t.state === scope)
    .sort((a, b) => Number(b.overdue) - Number(a.overdue) || a.due.localeCompare(b.due) || b.score - a.score);
  const ranges = [["0–39",0,39],["40–59",40,59],["60–79",60,79],["80–100",80,100]];
  const byScore = ([,lo,hi]) => filtered.filter(t => t.score >= lo && t.score <= hi);
  const due = band ? byScore(ranges.find(r => r[0] === band)) : filtered;
  const risks = [
    ["Critical assets", active.filter(t => t.criticality === 5).length],
    ["Internet exposed", active.filter(t => t.exposed).length],
    ["Risk score ≥ 80", active.filter(t => t.score >= 80).length],
    ["Past due", late.length],
  ];
  const rate = pool.length ? Math.round(100 * fixed / pool.length) : 0;
  return <section className="portfolio">
    <p>Track ownership, deadlines and exposure across all saved projects.</p>
    <div className="filters">
      <label>Owner<select value={owner} onChange={e => {setOwner(e.target.value); setLimit(8);}}>
        <option value="">All owners</option>
        {owners.map(name => <option key={name}>{name}</option>)}
      </select></label>
      <label>Exposure<select value={external ? "external" : "all"} onChange={e => {setExternal(e.target.value === "external"); setLimit(8);}}>
        <option value="all">All assets</option><option value="external">Internet exposed</option>
      </select></label>
      <button onClick={() => {setOwner(""); setExternal(false); setScope("Active"); setLimit(8); setBand("");}}>Reset filters</button>
    </div>
    <div className="stats4">
      {[[ListTodo, "Active", active.length], [Clock3, "Overdue", late.length],
        [CircleCheck, "Fixed", fixed], [Globe, "All", pool.length]].map(([Icon, name, n]) =>
        <button type="button" key={name} aria-pressed={scope === name} onClick={() => {setScope(name);setLimit(8);}}>
          <Icon size={19}/>{name}<strong>{n}</strong>
        </button>)}
    </div>
    <div className="signals">
      <article><h2>Resolution</h2>
        <div className="resolution">
          <div className="ring" style={{"--angle": rate * 3.6 + "deg"}}><strong>{pool.length ? rate + "%" : "—"}</strong></div>
          <p>{fixed} of {pool.length} tasks fixed<br/>{active.length - late.length} active within deadline</p>
        </div>
      </article>
      <article><h2>Active workload</h2>
        {risks.map(([label, n]) => <div key={label} className="signal">{label}
          <progress aria-label={label} max={active.length || 1} value={n}/><strong>{n}</strong></div>)}
      </article>
    </div>
    <article className="score-chart">
      <h2>Risk score · {scope.toLowerCase()} tasks</h2>
      {ranges.map(range => {
        const n = byScore(range).length;
        return <button key={range[0]} aria-pressed={band === range[0]}
          onClick={() => {setBand(band === range[0] ? "" : range[0]);setLimit(8);}}>
          <span>{range[0]}</span><i><b style={{width: (n * 100 / (filtered.length || 1)) + "%"}} /></i>
          <strong>{n}</strong>
        </button>;
      })}
    </article>
    <h2 aria-live="polite">{scope} tasks · {due.length}</h2>
    {due.length ? <div className="queue"><table>
      <thead><tr>{["Asset", "Owner", "Risk", "Due", "Status"].map(s => <th key={s}>{s}</th>)}</tr></thead>
      <tbody>{due.slice(0, limit).map(t => <tr key={t.id}>
        <td><b>{t.name}</b><small>{t.title}</small></td><td>{t.owner}</td>
        <td>{t.score}/100</td><td className={t.overdue ? "late" : ""}>{t.due}{t.overdue && " · Overdue"}</td><td>{t.state}</td>
      </tr>)}</tbody>
    </table></div> : <p>No tasks match this view.</p>}
    {limit < due.length && <button onClick={() => setLimit(limit + 8)}>Show more</button>}
    <button onClick={openTasks}>Open remediation</button>
  </section>;
}

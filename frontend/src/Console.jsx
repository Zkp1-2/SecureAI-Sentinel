import React, { useState, useEffect } from "react";
import {
  ShieldCheck,
  LogOut,
  Server,
  CheckSquare,
  AlertTriangle,
  FileText,
} from "lucide-react";
import "./console.css";
import Portfolio from "./Portfolio";
import Decisions from "./Decisions";
import { Watch, Sessions } from "./Watch";

const base = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";
let token = "";
let team = "default";
export async function apiFetch(url, options = {}) {
  const sent = token;
  const res = await fetch(url, {
    ...options,
    headers: { ...options.headers, Authorization: "Bearer " + sent, "X-Workspace": team },
  });
  if (sent !== token) throw Error("Session changed.");
  if (res.status === 401) window.dispatchEvent(new Event("sentinel-expired"));
  return res;
}
async function call(path, data, method = "POST") {
  const res = await apiFetch(
    base + "/api/" + path,
    data === undefined
      ? {}
      : {
          method,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(data),
        },
  );
  const json = await res.json();
  if (!res.ok)
    throw Error(
      typeof json.detail === "string"
        ? json.detail
        : "Check the submitted values.",
    );
  return json;
}
function Grid({ items, change }) {
  if (!items.length) return <p>No records yet.</p>;
  const fields = Object.keys(items[0]);
  return (
    <div className="review-scroll">
      <table>
        <thead>
          <tr>
            {fields.map((k) => (
              <th key={k}>{k.replaceAll("_", " ")}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.map((row, i) => (
            <tr key={i}>
              {fields.map((k) => (
                <td key={k}>
                  {k === "state" && change ? (
                    <select
                      aria-label={"Task " + row.id}
                      value={row.state}
                      onChange={(e) => change(row.id, e.target.value)}
                    >
                      {["Open", "In progress", "Fixed"].map((x) => (
                        <option key={x}>{x}</option>
                      ))}
                    </select>
                  ) : k === "exposed" || k === "overdue" ? (
                    row[k] ? (
                      "Yes"
                    ) : (
                      "No"
                    )
                  ) : (
                    String(row[k] ?? "")
                  )}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export default function Console({ children }) {
  const [user, setUser] = useState(null),
    [page, setPage] = useState("Overview"),
    [error, setError] = useState("");
  const [data, setData] = useState({
    assets: [],
    tasks: [],
    analyses: [],
    events: [],
    users: [],
  });
  const [history, setHistory] = useState([]),
    [asking, setAsking] = useState(false),
    [lookup, setLookup] = useState(null);
  const admin = user?.role === "admin",
    edit = user && user.role !== "viewer";
  function logout() {
    token = "";
    team = "default";
    setUser(null);
    setPage("Overview");
    setHistory([]);
    setAsking(false);
    setLookup(null);
    setError("");
    setData({ assets: [], tasks: [], analyses: [], events: [], users: [] });
  }
  useEffect(() => {
    window.addEventListener("sentinel-expired", logout);
    return () => window.removeEventListener("sentinel-expired", logout);
  }, []);
  async function attempt(fn) {
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(e.message);
    }
  }
  async function refresh() {
    const current = token;
    const paths = [
      "assets",
      "analyses",
      "tasks",
      ...(admin ? ["users", "events"] : []),
    ];
    const pairs = await Promise.all(paths.map(async (k) => [k, await call(k)]));
    if (token === current)
      setData((prev) => ({ ...prev, ...Object.fromEntries(pairs) }));
  }
  useEffect(() => {
    if (user) attempt(refresh);
  }, [page, user]);
  function submit(action) {
    return (e) => {
      e.preventDefault();
      const form = e.currentTarget,
        values = Object.fromEntries(new FormData(form));
      attempt(async () => {
        await action(values);
        form.reset();
      });
    };
  }
  function save(path) {
    return submit(async (v) => {
      await call(path, v);
      await refresh();
    });
  }
  const credentials = (
    <>
      <label>
        Username
        <input required name="name" minLength="2" autoComplete="username" />
      </label>
      <label>
        Password
        <input
          required
          name="password"
          type="password"
          minLength="12"
          autoComplete={user ? "new-password" : "current-password"}
        />
      </label>
    </>
  );
  if (!user)
    return (
      <main className="ops login4">
        <ShieldCheck size={40} color="#65dac6" />
        <h1>SecureAI Sentinel</h1>
        <p>Sign in to your security workspace.</p>
        <form
          onSubmit={submit(async (v) => {
            team = v.team.trim() || "default";
            delete v.team;
            const u = await call("login", v);
            token = u.token;
            setUser({ name: u.name, role: u.role });
          })}
        >
          <label>Workspace<input name="team" defaultValue="default" required /></label>
          {credentials}
          <label>Authenticator code (if enrolled)
            <input name="otp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" />
          </label>
          <button>Sign in</button>
        </form>
        <p role="alert">{error}</p>
        <small>
          First use? Create an account from the backend terminal. See
          START-HERE.md.
        </small>
      </main>
    );
  const { assets, analyses, tasks, events, users } = data;
  const choose = (
    <label>
      Saved analysis
      <select name="analysis_id" required>
        <option value="">Select report</option>
        {analyses.map((a) => (
          <option key={a.id} value={a.id}>
            #{a.id} {a.title}
          </option>
        ))}
      </select>
    </label>
  );
  const pages = [
    "Overview",
    "Portfolio",
    "Watch",
    ...(edit ? ["Analyze"] : []),
    "Assets",
    "Remediation",
    "Reports",
    ...(edit ? ["Intelligence", "Copilot", "Decisions"] : []),
    ...(admin ? ["Users", "Audit"] : []),
    "Sessions",
  ];
  async function download(kind) {
    const training = kind === "training";
    const res = await apiFetch(base + (training ? "/api/decisions/training.csv" : "/api/reports/" + kind));
    if (!res.ok) throw Error("Export unavailable");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await res.blob());
    a.download = training ? "training.csv" : "analyses." + kind;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  return (
    <div className="layout4">
      <aside className="menu4">
        <h2>
          <ShieldCheck size={24} /> Sentinel
        </h2>
        {pages.map((x) => (
          <button
            key={x}
            aria-current={page === x ? "page" : undefined}
            onClick={() => {
              setPage(x);
              setError("");
            }}
          >
            {x}
          </button>
        ))}
        <small>
          {user.name} · {user.role} · {team}
        </small>
        <button onClick={() => attempt(async () => {
          await call("session/current", {}, "DELETE");
          logout();
        })}>
          <LogOut size={14} /> Sign out
        </button>
      </aside>
      <div className="body4">
        <div hidden={page !== "Analyze"}>{edit && children}</div>
        {page !== "Analyze" && (
          <main className="ops">
            <small>SECURITY OPERATIONS / V6 PREVIEW</small>
            <h1>{page}</h1>
            {error && <p role="alert">{error}</p>}
            {page === "Portfolio" && <Portfolio tasks={tasks} openTasks={() => setPage("Remediation")} />}
            {page === "Watch" && <Watch call={call} openTasks={() => setPage("Remediation")}/>}
            {page === "Sessions" && <Sessions call={call} attempt={attempt}/>}
            {page === "Decisions" && edit && <Decisions {...{choose, submit, call, admin, download, attempt}} />}
            {page === "Overview" && (
              <>
                <section className="stats4">
                  {[
                    [Server, "Assets", assets.length],
                    [FileText, "Reports (latest 200)", analyses.length],
                    [
                      CheckSquare,
                      "Active tasks",
                      tasks.filter((t) => t.state !== "Fixed").length,
                    ],
                    [
                      AlertTriangle,
                      "Overdue",
                      tasks.filter((t) => t.overdue).length,
                    ],
                  ].map(([Icon, label, count]) => (
                    <article key={label}>
                      <Icon size={20} />
                      <span>{label}</span>
                      <strong>{count}</strong>
                    </article>
                  ))}
                </section>
                <h2>Risk distribution · latest 200 reports</h2>
                {["Critical", "High", "Medium", "Low"].map((s) => {
                  const n = analyses.filter((a) => a.severity === s).length;
                  return (
                    <div className="bar4" key={s}>
                      {s}
                      <progress value={n} max={analyses.length || 1} />
                      {n}
                    </div>
                  );
                })}
                <h2>Latest saved analyses</h2>
                <Grid items={analyses.slice(0, 6)} />
                {edit && (
                  <button onClick={() => setPage("Analyze")}>
                    Analyze a report
                  </button>
                )}
              </>
            )}
            {page === "Assets" && (
              <>
                {edit && (
                  <form onSubmit={save("assets")}>
                    <label>
                      Asset name
                      <input name="name" minLength="2" required />
                    </label>
                    <label>
                      Criticality (1–5)
                      <input
                        type="number"
                        name="criticality"
                        min="1"
                        max="5"
                        defaultValue="3"
                        required
                      />
                    </label>
                    <label>
                      Exposure
                      <select name="exposed">
                        <option value="false">Internal</option>
                        <option value="true">Internet exposed</option>
                      </select>
                    </label>
                    <button>Add asset</button>
                  </form>
                )}
                <Grid items={assets} />
              </>
            )}
            {page === "Remediation" && (
              <>
                {edit && (
                  <form onSubmit={save("tasks")}>
                    {choose}
                    <label>
                      Asset
                      <select required name="asset_id">
                        <option value="">Select asset</option>
                        {assets.map((a) => (
                          <option value={a.id} key={a.id}>
                            {a.name}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Owner
                      <input name="owner" required />
                    </label>
                    <label>
                      Due date
                      <input name="due" type="date" required />
                    </label>
                    <button>Create task</button>
                  </form>
                )}
                <Grid
                  items={tasks}
                  change={
                    edit
                      ? (id, state) =>
                          attempt(async () => {
                            await call(
                              "tasks/" +
                                id +
                                "?state=" +
                                encodeURIComponent(state),
                              {},
                              "PATCH",
                            );
                            await refresh();
                          })
                      : null
                  }
                />
              </>
            )}
            {page === "Reports" && (
              <>
                <p>Latest 200 saved analyses</p>
                {["csv", "json", "pdf"].map((k) => (
                  <button key={k} onClick={() => attempt(() => download(k))}>
                    Export {k.toUpperCase()}
                  </button>
                ))}
                <Grid items={analyses} />
              </>
            )}
            {page === "Intelligence" && (
              <>
                <p>Look up one CVE in NVD. Only the ID is sent to NIST.</p>
                <form
                  onSubmit={submit(async (v) => {
                    setLookup(null);
                    setLookup(
                      await call(
                        "enrich?cve=" +
                          encodeURIComponent(v.id.trim().toUpperCase()),
                        {},
                      ),
                    );
                  })}
                >
                  <label>
                    CVE identifier
                    <input name="id" required placeholder="CVE-YYYY-NNNN" />
                  </label>
                  <button>Look up CVSS</button>
                </form>
                {lookup && <Grid items={[lookup]} />}
              </>
            )}
            {page === "Copilot" && (
              <>
                <p>
                  IntentGuard · Read-only search in saved evidence and local references.
                  History lasts until sign-out.
                </p>
                <form
                  onSubmit={submit(async (v) => {
                    const current = token;
                    setAsking(true);
                    try {
                      const response = await call("copilot", v);
                      if (current === token) {
                        setHistory((h) => [{ ...v, ...response }, ...h].slice(0, 20));
                      }
                    } finally {
                      if (current === token) setAsking(false);
                    }
                  })}
                >
                  {choose}
                  <label>
                    Question
                    <input
                      name="question"
                      required
                      placeholder="Explain the risk or suggest a fix"
                    />
                  </label>
                  <label>Response language
                    <select name="language">
                      <option value="auto">Automatic</option>
                      <option value="en">English</option>
                      <option value="vi">Vietnamese</option>
                    </select>
                  </label>
                  <label>
                    Use local AI
                    <input type="checkbox" name="local_ai" value="true" />
                  </label>
                  <button disabled={asking}>{asking ? "Reviewing…" : "Ask"}</button>
                </form>
                {history.map((h, i) => (
                  <article key={i}>
                    <strong>
                      #{h.analysis_id} · {h.question}
                    </strong>
                    <p>{h.answer}</p>
                      <p>{h.mode} · {h.retrieval} · IntentGuard: {h.intent_guard}</p>
                      {h.validation && <p>Evidence check · {h.validation}</p>}
                      {h.sources.length > 0 && <small>Related references · {h.sources.join(" · ")}</small>}
                  </article>
                ))}
              </>
            )}
            {page === "Users" && (
              <>
                <form onSubmit={save("users")}>
                  {credentials}
                  <label>
                    Role
                    <select name="role">
                      <option>viewer</option>
                      <option>analyst</option>
                      <option>admin</option>
                    </select>
                  </label>
                  <button>Create user</button>
                </form>
                <Grid items={users} />
              </>
            )}
            {page === "Audit" && <Grid items={events} />}
          </main>
        )}
      </div>
    </div>
  );
}

import React, { useState, useEffect } from "react";

export default function Decisions({ choose, submit, call, admin, download, attempt }) {
  const [saved, setSaved] = useState("");
  const [study, setStudy] = useState(null);
  const refresh = async () => setStudy(await call("learning"));
  useEffect(() => { if (admin) attempt(refresh); }, [admin]);
  return <>
    <p>Record one analyst decision per saved report. Use values known at review time.
      Skip the record if evidence is missing. Submissions are final and do not change risk scores.</p>
    <form onSubmit={submit(async values => {
      setSaved("");
      await call("decisions", values);
      setSaved("Decision recorded for report #" + values.analysis_id);
      if (admin) await refresh();
    })}>
      {choose}
      <label>CVSS (0–10)<input name="cvss" type="number" step="any" min="0" max="10" required /></label>
      <label>EPSS (0–1)<input name="epss" type="number" step="any" min="0" max="1" required /></label>
      <label>Asset criticality<input name="criticality" type="number" min="1" max="5" required /></label>
      <label>Age in days<input name="age_days" type="number" min="0" max="100000" required /></label>
      {[["kev", "Listed in KEV"], ["exposed", "Internet exposed"], ["patch_available", "Patch available"],
        ["urgent", "Urgent review"]].map(([name, title]) =>
        <label key={name}>{title}<select name={name} required>
          <option value="">Choose</option><option value="1">Yes</option><option value="0">No</option>
        </select></label>)}
      <button>Record decision</button>
    </form>
    <p role="status">{saved}</p>
    {admin && <button onClick={() => attempt(() => download("training"))}>Export training CSV</button>}
    {study && <article>
      <h2>Offline priority evaluation</h2>
      <p>{study.rows} decisions · {study.urgent} urgent. Requires 50 decisions and both labels in each time partition.</p>
      <button disabled={!study.ready} onClick={() => attempt(async () => {
        await call("learning/train", {});
        await refresh();
      })}>Train and evaluate</button>
      {study.model && <>
        <p>Last evaluation · {study.model.rows} decisions · {study.model.trained}</p>
        {Object.entries(study.model.metrics).map(([name, value]) =>
          <p key={name}>{name.toUpperCase()} · {value.toFixed(3)}</p>)}
      </>}
    </article>}
  </>;
}

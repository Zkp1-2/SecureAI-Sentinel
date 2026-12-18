import React, { useState } from "react";

export default function Decisions({ choose, submit, call, admin, download, attempt }) {
  const [saved, setSaved] = useState("");
  return <>
    <p>Record one analyst decision per saved report. Use values known at review time.
      Skip the record if evidence is missing. Submissions are final and do not change risk scores.</p>
    <form onSubmit={submit(async values => {
      setSaved("");
      await call("decisions", values);
      setSaved("Decision recorded for report #" + values.analysis_id);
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
  </>;
}

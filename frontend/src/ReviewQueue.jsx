import React from 'react';

export default function ReviewQueue({ info }) {
  if (!info?.rows?.length) return null;
  return (
    <section className="review-queue wide-wrapper">
      <h3>CVE review queue · {info.rows.length}</h3>
      <small>{Object.entries(info.feeds).map(([name, state]) => name + ' · ' + state).join('   /   ')}</small>
      <div className="review-scroll">
        <table>
          <thead><tr>{['Review', 'CVE', 'KEV', 'EPSS · 30 days', 'Score date', 'Reason'].map(key =>
            <th key={key}>{key}</th>)}</tr></thead>
          <tbody>{info.rows.map(row => (
            <tr key={row.cve}>
              <td><b data-tier={row.tier}>{row.review}</b></td>
              <td>{row.cve}</td>
              <td>{row.kev == null ? 'Unknown' : row.kev ? 'Yes' : 'No'}</td>
              <td>{row.epss == null ? 'Unknown' : (row.epss * 100).toFixed(3) + '%'}</td>
              <td>{row.date || '—'}</td><td>{row.reason}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {info.omitted > 0 && <p>{info.omitted} more IDs outside the 50-ID limit.</p>}
      <small>Report mentions only. Verify affected assets and versions independently of the case risk score.</small>
    </section>
  );
}

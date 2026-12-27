import type { Analysis, AuthResult } from './api'

// Everything from the email is rendered as text. Links are never made clickable.
export const bandStyle: Record<string, string> = {
  low: 'bg-slate-700 text-slate-100',
  medium: 'bg-amber-900 text-amber-100',
  high: 'bg-red-900 text-red-100',
}
const card = 'rounded-lg border border-slate-800 bg-slate-900 p-4'

function AuthRow({ r }: { r: AuthResult }) {
  const source = r.source === 'reported' ? `reported, ${r.trusted ? 'trusted server' : 'not trusted'}` : r.source
  return (
    <tr className="border-t border-slate-800 align-top">
      <td className="py-1 pr-3 font-semibold uppercase">{r.method}</td>
      <td className="pr-3">{r.result}</td>
      <td className="pr-3 whitespace-nowrap">{source}</td>
      <td className="break-all text-slate-400">{[r.domain, r.detail].filter(Boolean).join(': ')}</td>
    </tr>
  )
}

export function Result({ a }: { a: Analysis }) {
  return (
    <div className="space-y-4">
      <section className={card}>
        <p className="break-all text-sm text-slate-400">{a.from}</p>
        <h2 className="break-words text-lg font-semibold">{a.subject || '(no subject)'}</h2>
        <p className="mt-2">
          <span className={`w-fit rounded px-2 py-1 text-sm font-bold uppercase ${bandStyle[a.band]}`}>{a.band}</span>
          <span className="ml-3 text-2xl font-bold">{a.score}</span><span className="text-slate-400"> / 100</span>
        </p>
        <p className="mt-2 text-sm text-slate-400">The score ranks mail by warning signs. It is not a probability, and low does not mean safe.</p>
        {a.notes.map((n) => <p key={n} className="text-sm text-amber-300">{n}</p>)}
        <a className="mt-2 inline-block text-sm underline" href={`/api/analyses/${a.id}/report`}>Download report</a>
      </section>

      <section className={card}>
        <h3 className="font-semibold">Findings ({a.findings.length})</h3>
        {a.findings.length === 0 && <p className="text-sm text-slate-400">No indicator matched. Fraud that is only persuasive text is not detected.</p>}
        {a.findings.map((f) => (
          <article key={f.id} className="mt-3 border-t border-slate-800 pt-3">
            <h4 className="font-medium">{f.title} <span className="text-sm text-slate-400">{f.id}, +{f.points}</span></h4>
            <pre className="my-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-slate-950 p-2 text-xs">{f.evidence.join('\n')}</pre>
            <p className="text-sm"><b>Why it matters:</b> {f.why}</p>
            <p className="text-sm"><b>Possible impact:</b> {f.impact}</p>
            <p className="text-sm"><b>What to do:</b> {f.action}</p>
          </article>
        ))}
      </section>

      <section className={card}>
        <h3 className="font-semibold">Authentication</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <tbody>{[...a.authentication.computed, ...a.authentication.reported].map((r, i) => <AuthRow key={i} r={r} />)}</tbody>
          </table>
        </div>
        <p className="mt-2 text-xs text-slate-400">A pass shows control of a domain, not that the sender is honest.</p>
      </section>

      {(a.links.length > 0 || a.attachments.length > 0) && (
        <section className={card}>
          <h3 className="font-semibold">Links and attachments (not opened)</h3>
          <ul className="mt-2 space-y-1 text-xs">
            {a.links.map((l, i) => <li key={i} className="break-all">{l.text && <span className="text-slate-400">"{l.text}" goes to </span>}<code>{l.url}</code></li>)}
            {a.attachments.map((f) => <li key={f.sha256} className="break-all">{f.filename}, {f.type}, {f.size} bytes, sha256 <code>{f.sha256}</code></li>)}
          </ul>
        </section>
      )}
    </div>
  )
}

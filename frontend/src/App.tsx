import { useEffect, useRef, useState, type FormEvent } from 'react'
import { request, type Analysis, type Summary } from './api'
import { bandStyle, Result } from './Result'

const field = 'w-full rounded border border-slate-700 bg-slate-950 p-2 text-sm'

export function App() {
  const [history, setHistory] = useState<Summary[]>([])
  const [analysis, setAnalysis] = useState<Analysis>()
  const [recorded, setRecorded] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const form = useRef<HTMLFormElement>(null)

  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e))
  const refresh = () => request<Summary[]>('/analyses').then(setHistory).catch(fail)
  useEffect(() => {
    refresh()
    const linked = location.hash.match(/^#(\d+)$/) // /#12 opens analysis 12
    if (linked) open(Number(linked[1]))
    request<{ recorded_dns: boolean }>('/config').then((c) => setRecorded(c.recorded_dns)).catch(fail)
  }, [])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    if (!(data.get('file') as File | null)?.name) data.delete('file')
    setBusy(true)
    setError('')
    try {
      setAnalysis(await request<Analysis>('/analyses', { method: 'POST', body: data }))
      form.current?.reset()
      await refresh()
    } catch (e) {
      setAnalysis(undefined)
      fail(e)
    } finally {
      setBusy(false)
    }
  }

  async function open(id: number) {
    setError('')
    await request<Analysis>(`/analyses/${id}`).then(setAnalysis).catch(fail)
  }

  async function remove(id: number) {
    await request(`/analyses/${id}`, { method: 'DELETE' }).catch(fail)
    if (analysis?.id === id) setAnalysis(undefined)
    await refresh()
  }

  return (
    <main className="mx-auto max-w-4xl space-y-4 p-4">
      <h1 className="text-2xl font-bold">Phishing email checker</h1>
      {recorded && <p className="rounded border border-sky-800 bg-sky-950 p-2 text-sm">Demo mode: DNS answers come from recorded test data, so authentication results are labelled simulated.</p>}

      <form ref={form} onSubmit={submit} className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
        <label className="block text-sm">Upload an .eml file (best for DKIM)
          <input type="file" name="file" accept=".eml,message/rfc822" className={field} />
        </label>
        <label className="block text-sm">or paste the full message source, including headers
          <textarea name="text" rows={7} className={`${field} font-mono`} />
        </label>
        <label className="block text-sm">Your receiving mail server (optional; only its reported results are trusted)
          <input name="trusted_server" placeholder="mx.example.com" className={field} />
        </label>
        {!recorded && (
          <label className="flex gap-2 text-sm"><input type="checkbox" name="use_dns" value="true" />
            Look up SPF, DKIM and DMARC in DNS. The domain's owner may see that someone checked.
          </label>
        )}
        <button disabled={busy} className="rounded bg-sky-700 px-4 py-2 font-semibold disabled:opacity-50">{busy ? 'Checking…' : 'Analyse'}</button>
      </form>

      {error && <p role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-sm">{error}</p>}
      {analysis && <Result a={analysis} />}

      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h2 className="font-semibold">History</h2>
        {history.length === 0 && <p className="text-sm text-slate-400">Nothing analysed yet.</p>}
        <ul>
          {history.map((h) => (
            <li key={h.id} className="flex items-center gap-3 border-t border-slate-800 py-2 text-sm">
              <span className={`w-16 rounded px-2 text-center text-xs font-bold uppercase ${bandStyle[h.band]}`}>{h.band}</span>
              <button onClick={() => open(h.id)} className="min-w-0 flex-1 truncate text-left underline">{h.subject || '(no subject)'}: {h.from_address}</button>
              <button onClick={() => remove(h.id)} className="text-slate-400">Delete</button>
            </li>
          ))}
        </ul>
      </section>
    </main>
  )
}

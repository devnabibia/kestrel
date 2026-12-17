import { useCallback, useEffect, useState } from 'react'
import { api } from './api'
import type { TokenInfo } from './types'

const ROLE_HINT: Record<string, string> = {
  viewer: 'Can read alerts, events and stats.',
  analyst: 'Can also acknowledge, resolve, block and unblock.',
  ingest: 'Can only send events. Use this for log shippers.',
  admin: 'Everything above, plus managing access tokens.',
}

const when = (iso?: string) => (iso ? new Date(iso).toLocaleDateString() : '—')

export default function Access() {
  const [tokens, setTokens] = useState<TokenInfo[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null)
  const [copied, setCopied] = useState(false)
  const [form, setForm] = useState({ name: '', role: 'ingest', days: '90' })
  const [confirming, setConfirming] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    const r = await api('/api/tokens')
    if (r.ok) setTokens((await r.json()) as TokenInfo[])
    else setError(((await r.json().catch(() => ({}))) as { error?: string }).error ?? 'Could not load tokens.')
  }, [])
  useEffect(() => {
    load().catch(() => setError('Could not reach the Kestrel core.'))
  }, [load])

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    setCreated(null)
    const r = await api('/api/tokens', {
      method: 'POST',
      body: JSON.stringify({ name: form.name.trim(), role: form.role, expires_in_days: Number(form.days) }),
    })
    const body = (await r.json().catch(() => ({}))) as { error?: string; token?: string; name?: string }
    setBusy(false)
    if (!r.ok || !body.token) return setError(body.error ?? `Could not create the token (HTTP ${r.status}).`)
    setCreated({ name: body.name ?? form.name, token: body.token })
    setCopied(false)
    setForm({ ...form, name: '' })
    load()
  }

  const revoke = async (name: string) => {
    setConfirming(null)
    setError(null)
    const r = await api(`/api/tokens/${encodeURIComponent(name)}`, { method: 'DELETE' })
    if (!r.ok) setError(((await r.json().catch(() => ({}))) as { error?: string }).error ?? `Could not revoke (HTTP ${r.status}).`)
    load()
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(created!.token)
      setCopied(true)
    } catch {
      setError('Copy was blocked by the browser. Select the token text and copy it manually.')
    }
  }

  return (
    <section className="panel access">
      <div className="panel-head">
        <h3>Access tokens</h3>
      </div>

      {created && (
        <div className="reveal" role="status">
          <strong>Token for {created.name}.</strong> Copy it now. It is shown once and Kestrel keeps only a hash, so it can’t be
          recovered later.
          <div className="token-row">
            <code className="mono token">{created.token}</code>
            <button onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
            <button className="link" onClick={() => setCreated(null)}>
              Done
            </button>
          </div>
        </div>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <form className="token-form" onSubmit={create}>
        <label>
          Name
          <input
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            placeholder="e.g. web1-shipper"
            maxLength={64}
            pattern="[A-Za-z0-9._\-]+"
            title="Letters, digits, dots, dashes and underscores"
            required
          />
        </label>
        <label>
          Role
          <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            {Object.keys(ROLE_HINT).map((r) => (
              <option key={r}>{r}</option>
            ))}
          </select>
        </label>
        <label>
          Expires
          <select value={form.days} onChange={(e) => setForm({ ...form, days: e.target.value })}>
            <option value="30">in 30 days</option>
            <option value="90">in 90 days</option>
            <option value="365">in 1 year</option>
            <option value="0">never</option>
          </select>
        </label>
        <button type="submit" className="primary" disabled={busy || !form.name.trim()}>
          {busy ? 'Creating…' : 'Create token'}
        </button>
        <p className="hint wide-hint">{ROLE_HINT[form.role]}</p>
      </form>

      {tokens === null ? (
        <p className="empty">Loading…</p>
      ) : (
        <div className="table-scroll">
          <table className="tokens">
            <thead>
              <tr>
                <th>Name</th>
                <th>Role</th>
                <th>Created</th>
                <th>Expires</th>
                <th title="Resets when the core restarts">Last used</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {tokens.map((t) => (
                <tr key={t.name} className={t.expired ? 'expired' : ''}>
                  <td className="mono">
                    {t.name}
                    {t.current && <span className="you"> (you)</span>}
                  </td>
                  <td>{t.role}</td>
                  <td>{when(t.created)}</td>
                  <td>{t.expired ? 'expired' : t.expires ? when(t.expires) : 'never'}</td>
                  <td>{t.last_used ? new Date(t.last_used).toLocaleString() : '—'}</td>
                  <td className="row-actions">
                    {t.current ? (
                      <span className="hint">in use</span>
                    ) : confirming === t.name ? (
                      <>
                        <button className="danger" onClick={() => revoke(t.name)}>
                          Confirm revoke
                        </button>
                        <button className="link" onClick={() => setConfirming(null)}>
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button onClick={() => setConfirming(t.name)}>Revoke</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="hint">Revoking a token takes effect immediately and ends any dashboard session that used it.</p>
    </section>
  )
}

import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, authEvents } from './api'
import Access from './Access'
import { useKestrel } from './useKestrel'
import type { Alert, Me, Severity, Stats } from './types'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']
const clock = (iso: string) => new Date(iso).toLocaleTimeString([], { hour12: false })

function Timeline({ data }: { data: Stats['timeline'] }) {
  const W = 600
  const H = 96
  const peak = Math.max(8, ...data.map((d) => d.events))
  const bw = W / data.length
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="timeline" role="img" aria-label="Events per 10 seconds, last 5 minutes">
      {data.map((d, i) => {
        const h = (d.events / peak) * (H - 6)
        const fh = (d.flagged / peak) * (H - 6)
        return (
          <g key={d.t}>
            <rect x={i * bw + 2} y={H - h} width={bw - 4} height={h} className="bar" />
            {d.flagged > 0 && <rect x={i * bw + 2} y={H - fh} width={bw - 4} height={fh} className="bar-flagged" />}
          </g>
        )
      })}
    </svg>
  )
}

function Detail({
  alert,
  error,
  busy,
  canRespond,
  onStatus,
  onBlock,
  onUnblock,
}: {
  alert: Alert
  error: string | null
  busy: boolean
  canRespond: boolean
  onStatus: (s: 'acknowledged' | 'resolved' | 'open') => void
  onBlock: () => void
  onUnblock: () => void
}) {
  return (
    <aside className="detail">
      <div className={`sev-tag ${alert.severity}`}>{alert.severity}</div>
      <h2>{alert.title}</h2>
      <p className="detail-text">{alert.detail}</p>
      <dl>
        <dt>Source address</dt>
        <dd className="mono">{alert.src_ip}</dd>
        {alert.user && (
          <>
            <dt>Account</dt>
            <dd className="mono">{alert.user}</dd>
          </>
        )}
        <dt>Detected</dt>
        <dd>{new Date(alert.time).toLocaleString()}</dd>
        <dt>Rule</dt>
        <dd className="mono">{alert.rule}</dd>
        {alert.mitre && (
          <>
            <dt>MITRE ATT&amp;CK</dt>
            <dd className="mono">{alert.mitre}</dd>
          </>
        )}
        <dt>Status</dt>
        <dd>{alert.status}</dd>
        {alert.block_result && (
          <>
            <dt>Block</dt>
            <dd>{alert.block_result}</dd>
          </>
        )}
      </dl>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {canRespond ? (
      <div className="actions">
        {alert.status === 'open' && <button onClick={() => onStatus('acknowledged')}>Acknowledge</button>}
        {alert.status !== 'resolved' ? (
          <button onClick={() => onStatus('resolved')}>Resolve</button>
        ) : (
          <button onClick={() => onStatus('open')}>Reopen</button>
        )}
        {alert.blocked ? (
          <button disabled={busy} onClick={onUnblock}>
            Unblock address
          </button>
        ) : (
          <button className="danger" disabled={busy} onClick={onBlock}>
            {busy ? 'Blocking…' : 'Block address'}
          </button>
        )}
      </div>
      ) : (
        <p className="empty">Your role is read-only, so response actions are hidden.</p>
      )}
    </aside>
  )
}

function Dashboard({ me, onSignOut }: { me: Me; onSignOut: () => void }) {
  const { alerts, events, stats, connected, setStatus, respond } = useKestrel()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [hideResolved, setHideResolved] = useState(true)
  const [view, setView] = useState<'monitor' | 'access'>('monitor')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<{ id: string; msg: string } | null>(null)

  const run = async (id: string, action: 'block' | 'unblock') => {
    setBusy(true)
    setError(null)
    const msg = await respond(id, action)
    setBusy(false)
    if (msg) setError({ id, msg })
  }

  const visible = useMemo(() => alerts.filter((a) => !hideResolved || a.status !== 'resolved'), [alerts, hideResolved])
  const selected = alerts.find((a) => a.id === selectedId) ?? visible[0]

  return (
    <div className="shell">
      <header className="top">
        <h1>Kestrel</h1>
        {me.auth_enabled && me.role === 'admin' && (
          <nav className="nav" aria-label="Sections">
            <button className={view === 'monitor' ? 'on' : ''} onClick={() => setView('monitor')}>
              Monitor
            </button>
            <button className={view === 'access' ? 'on' : ''} onClick={() => setView('access')}>
              Access
            </button>
          </nav>
        )}
        <div className="health">
          <span className={`dot ${connected ? 'ok' : 'bad'}`} />
          {connected ? 'Live' : 'Reconnecting'}
          <span className={`dot ${stats?.engine_up ? 'ok' : 'bad'}`} />
          Detection engine {stats?.engine_up ? 'online' : 'offline'}
          {me.auth_enabled && (
            <span className="who">
              {me.name} ({me.role})
              <button className="link" onClick={onSignOut}>
                Sign out
              </button>
            </span>
          )}
        </div>
      </header>

      {view === 'access' ? (
        <Access />
      ) : (
        <>
      <section className="tiles">
        {SEVERITIES.map((s) => (
          <div key={s} className={`tile ${s}`}>
            <div className="n">{stats?.by_severity[s] ?? 0}</div>
            <div className="l">{s} alerts</div>
          </div>
        ))}
        <div className="tile plain">
          <div className="n">{(stats?.total_events ?? 0).toLocaleString()}</div>
          <div className="l">events analysed</div>
        </div>
        <div className="tile plain">
          <div className="n">{stats?.blocked_ips ?? 0}</div>
          <div className="l">addresses blocked</div>
        </div>
      </section>

      <section className="panel wide">
        <div className="panel-head">
          <h3>Event volume, last 5 minutes</h3>
          <span className="legend">
            <i className="sw bar" /> all events <i className="sw bar-flagged" /> flagged by the engine
          </span>
        </div>
        {stats ? <Timeline data={stats.timeline} /> : <p className="empty">Waiting for data…</p>}
      </section>

      <section className="panel alerts">
        <div className="panel-head">
          <h3>Alerts</h3>
          <label className="toggle">
            <input type="checkbox" checked={hideResolved} onChange={(e) => setHideResolved(e.target.checked)} />
            Hide resolved
          </label>
        </div>
        {visible.length === 0 ? (
          <p className="empty">No alerts. Send events to POST /api/events or start the core with -simulate.</p>
        ) : (
          <ul className="alert-list">
            {visible.slice(0, 60).map((a) => (
              <li key={a.id}>
                <button
                  className={`alert-row ${a.severity} ${selected?.id === a.id ? 'sel' : ''} ${a.status}`}
                  onClick={() => setSelectedId(a.id)}
                >
                  <span className="t mono">{clock(a.time)}</span>
                  <span className="title">{a.title}</span>
                  <span className="ip mono">{a.src_ip}</span>
                  <span className="st">{a.blocked ? 'blocked' : a.status}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {selected ? (
        <Detail
          alert={selected}
          busy={busy}
          canRespond={me.role !== 'viewer'}
          error={error?.id === selected.id ? error.msg : null}
          onStatus={(s) => setStatus(selected.id, s)}
          onBlock={() => run(selected.id, 'block')}
          onUnblock={() => run(selected.id, 'unblock')}
        />
      ) : (
        <aside className="detail">
          <p className="empty">Select an alert to see what triggered it and respond.</p>
        </aside>
      )}

      <section className="panel sources">
        <div className="panel-head">
          <h3>Noisiest sources</h3>
        </div>
        {(stats?.top_sources ?? []).length === 0 ? (
          <p className="empty">No alerting sources yet.</p>
        ) : (
          <ul className="plain-list">
            {stats!.top_sources.map((s) => (
              <li key={s.ip}>
                <span className="mono">{s.ip}</span>
                <span>
                  {s.alerts} {s.alerts === 1 ? 'alert' : 'alerts'}
                  {s.blocked && ' · blocked'}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel tail">
        <div className="panel-head">
          <h3>Live events</h3>
        </div>
        <ul className="event-list mono">
          {events.slice(0, 40).map((e) => (
            <li key={e.id} className={e.score >= 0.6 ? 'flag' : ''}>
              <span>{clock(e.time)}</span>
              <span>{e.source}</span>
              <span>{e.src_ip}</span>
              <span className="msg">
                {e.type}
                {e.user ? ` ${e.user}` : ''}
                {e.host ? ` ${e.host.length > 36 ? e.host.slice(0, 36) + '…' : e.host}` : ''}
                {e.message ? ` ${e.message.slice(0, 70)}` : ''}
              </span>
              <span>{e.tags?.join(',')}</span>
            </li>
          ))}
        </ul>
      </section>
        </>
      )}
    </div>
  )
}

function Login({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const r = await api('/api/login', { method: 'POST', body: JSON.stringify({ token }) })
      if (r.ok) return onDone()
      const body = (await r.json().catch(() => ({}))) as { error?: string }
      setError(body.error ?? `Sign-in failed (HTTP ${r.status})`)
    } catch {
      setError('Could not reach the Kestrel core.')
    } finally {
      setBusy(false)
      setToken('')
    }
  }

  return (
    <main className="login">
      <form onSubmit={submit}>
        <h1>Kestrel</h1>
        <p className="empty">Sign in with your access token.</p>
        <label htmlFor="token">Access token</label>
        <input
          id="token"
          type="password"
          autoComplete="off"
          autoFocus
          value={token}
          onChange={(e) => setToken(e.target.value)}
        />
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" disabled={busy || token.trim() === ''}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <p className="hint">Ask an administrator for a token, or create one with <span className="mono">kestrel-core token</span>.</p>
      </form>
    </main>
  )
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null)
  const [failed, setFailed] = useState(false)

  const load = useCallback(() => {
    api('/api/me')
      .then((r) => r.json())
      .then((m: Me) => {
        setMe(m)
        setFailed(false)
      })
      .catch(() => setFailed(true))
  }, [])

  useEffect(() => {
    load()
    authEvents.addEventListener('unauthorized', load) // session expired mid-use
    return () => authEvents.removeEventListener('unauthorized', load)
  }, [load])

  const signOut = async () => {
    await api('/api/logout', { method: 'POST' })
    load()
  }

  if (failed) return <p className="empty center">Can't reach the Kestrel core. Is it running?</p>
  if (!me) return <p className="empty center">Loading…</p>
  if (me.auth_enabled && !me.authenticated) return <Login onDone={load} />
  return <Dashboard me={me} onSignOut={signOut} />
}

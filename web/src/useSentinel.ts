import { useCallback, useEffect, useState } from 'react'
import { api } from './api'
import type { Alert, SecEvent, Stats, Status } from './types'

const MAX_EVENTS = 200

export function useSentinel() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [events, setEvents] = useState<SecEvent[]>([])
  const [stats, setStats] = useState<Stats | null>(null)
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    let alive = true
    const load = async () => {
      const [a, e] = await Promise.all([
        api('/api/alerts').then((r) => r.json()),
        api('/api/events?limit=100').then((r) => r.json()),
      ])
      if (alive && Array.isArray(a) && Array.isArray(e)) {
        setAlerts(a as Alert[])
        setEvents(e as SecEvent[])
      }
    }
    load().catch(() => {})

    const es = new EventSource('/api/stream')
    es.onopen = () => setConnected(true)
    es.onerror = () => setConnected(false)
    es.addEventListener('event', (m) => {
      const ev = JSON.parse((m as MessageEvent).data) as SecEvent
      setEvents((prev) => [ev, ...prev].slice(0, MAX_EVENTS))
    })
    es.addEventListener('alert', (m) => {
      const a = JSON.parse((m as MessageEvent).data) as Alert
      setAlerts((prev) => [a, ...prev.filter((x) => x.id !== a.id)])
    })
    es.addEventListener('alert_update', (m) => {
      const a = JSON.parse((m as MessageEvent).data) as Alert
      setAlerts((prev) => prev.map((x) => (x.id === a.id ? a : x)))
    })

    const poll = () =>
      api('/api/stats')
        .then((r) => (r.ok ? r.json() : Promise.reject()))
        .then((s: Stats) => alive && setStats(s))
        .catch(() => {})
    poll()
    const timer = setInterval(poll, 2000)

    return () => {
      alive = false
      es.close()
      clearInterval(timer)
    }
  }, [])

  const setStatus = useCallback(
    (id: string, status: Status) =>
      api(`/api/alerts/${id}/status`, { method: 'POST', body: JSON.stringify({ status }) }),
    [],
  )
  // Returns an error message to show the analyst, or null on success.
  const respond = useCallback(async (id: string, action: 'block' | 'unblock'): Promise<string | null> => {
    try {
      const r = await api(`/api/alerts/${id}/${action}`, { method: 'POST' })
      if (r.ok) return null
      const body = await r.json().catch(() => ({}))
      return (body as { error?: string }).error ?? `Request failed (HTTP ${r.status})`
    } catch {
      return 'Could not reach the Sentinel core.'
    }
  }, [])

  return { alerts, events, stats, connected, setStatus, respond }
}

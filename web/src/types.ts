export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type Status = 'open' | 'acknowledged' | 'resolved'

export interface SecEvent {
  id: string
  time: string
  source: string
  type: string
  src_ip: string
  user?: string
  host?: string
  port?: number
  bytes?: number
  message?: string
  score: number
  tags?: string[]
  reasons?: string[]
}

export interface Alert {
  id: string
  time: string
  rule: string
  title: string
  severity: Severity
  mitre?: string
  src_ip: string
  user?: string
  detail: string
  status: Status
  blocked: boolean
  block_result?: string
  event_ids: string[]
}

export interface Stats {
  total_events: number
  total_alerts: number
  open_alerts: number
  by_severity: Record<Severity, number>
  blocked_ips: number
  dropped_blocked: number
  engine_up: boolean
  timeline: { t: number; events: number; flagged: number }[]
  top_sources: { ip: string; alerts: number; blocked: boolean }[]
}

export type Role = 'viewer' | 'analyst' | 'admin'
export interface Me {
  auth_enabled: boolean
  authenticated: boolean
  name: string
  role: Role
}

export interface TokenInfo {
  name: string
  role: 'viewer' | 'analyst' | 'ingest' | 'admin'
  created?: string
  expires?: string
  last_used?: string
  expired: boolean
  current: boolean
}

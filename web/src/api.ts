// All calls go through here so the CSRF header is always sent and an expired
// session anywhere sends the user back to the sign-in screen.
export const authEvents = new EventTarget()

export async function api(path: string, init: RequestInit = {}): Promise<Response> {
  const headers: Record<string, string> = { 'X-Requested-With': 'sentinel' }
  if (init.body) headers['Content-Type'] = 'application/json'
  const res = await fetch(path, { ...init, credentials: 'same-origin', headers: { ...headers, ...(init.headers as object) } })
  if (res.status === 401 && path !== '/api/login') authEvents.dispatchEvent(new Event('unauthorized'))
  return res
}

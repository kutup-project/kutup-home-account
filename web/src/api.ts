import i18n from './i18n'

import type { SwitcherApp } from './ui/components/app-switcher'

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** The server's own wording, before translation. */
    readonly raw: string = message,
  ) {
    super(message)
  }
}

/** The server wants a recent sign-in or the current passphrase for this change. */
export const REAUTH_REQUIRED = 'confirm it is you'

const SERVER_ERRORS: Record<string, string> = {
  'not logged in': 'errors.notLoggedIn',
  'wrong passphrase': 'errors.wrongPassphrase',
  'too many attempts, wait a few minutes': 'errors.tooMany',
  'not found': 'errors.notFound',
  'internal error': 'errors.internal',
  'admins only': 'errors.adminsOnly',
  'username is taken': 'errors.usernameTaken',
  'that email address belongs to another account': 'errors.emailTaken',
  [REAUTH_REQUIRED]: 'errors.reauth',
  'busy, try again in a moment': 'errors.busy',
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: 'same-origin',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) {
    let msg = `HTTP ${res.status}`
    try {
      const data = (await res.json()) as { error?: string }
      if (data.error) msg = data.error
    } catch {
      // not JSON
    }
    const key = SERVER_ERRORS[msg]
    throw new ApiError(res.status, key ? i18n.t(key) : msg, msg)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

/** This service's own id in the app list (src/apps.rs). */
export const ACCOUNT_APP_ID = 'kutup:account'


export interface Me {
  id: number
  uuid: string
  username: string
  display_name: string
  email: string | null
  /** Set by an admin; an address you type yourself is passed to apps as unverified. */
  email_verified: boolean
  is_admin: boolean
  groups: string[]
  has_password: boolean
  session_id: number
  session_method: string
  totp: boolean
  recovery_codes_left: number
  passkeys: number
  apps: SwitcherApp[]
  name: string
  version: string
}

export interface SessionRow {
  id: number
  method: string
  ip: string | null
  user_agent: string | null
  created_at: number
  last_seen: number
  current: boolean
}

export interface PasskeyRow {
  id: number
  name: string
  created_at: number
  last_used_at: number | null
  compromised: boolean
}

export interface EventRow {
  id: number
  user_id: number | null
  username: string | null
  kind: string
  detail: string | null
  ip: string | null
  user_agent: string | null
  created_at: number
}

export interface UserRow {
  id: number
  username: string
  display_name: string
  email: string | null
  is_admin: boolean
  disabled: boolean
  groups: string[]
  has_password: boolean
  totp: boolean
  passkeys: number
  created_at: number
  last_login_at: number | null
}

export interface AppsConfig {
  issuer: string
  discovery: string
  clients: { id: string; name: string; url: string | null; redirect_uris: string[]; public: boolean; allowed_groups: string[] }[]
  gates: { host: string; name: string; allowed_groups: string[] }[]
}

export interface DashService {
  key: string
  name: string
  desc: string | null
  url: string | null
  host: string | null
  checked: boolean
  optional: boolean
  state: 'up' | 'down' | 'off' | 'pending' | null
  latency_ms: number | null
  checked_at: number | null
  detail: string | null
  uptime_24h: number | null
  hourly: (number | null)[]
}

export interface Dashboard {
  generated_at: number
  groups: { name: string; services: DashService[] }[]
}

type Json = Record<string, unknown>

export const api = {
  dashboard: () => request<Dashboard>('GET', '/dashboard'),
  info: () => request<{ name: string; version: string }>('GET', '/info'),
  me: () => request<Me>('GET', '/me'),
  login: (username: string, password: string) =>
    request<{ second_factor: 'totp'; token: string } | undefined>('POST', '/login', { username, password }),
  loginTotp: (token: string, code: string | null, recovery_code: string | null) =>
    request<void>('POST', '/login/totp', { token, code, recovery_code }),
  passkeyLoginStart: () => request<Json>('POST', '/login/passkey/start', {}),
  passkeyLoginFinish: (response: Json) => request<void>('POST', '/login/passkey/finish', { response }),
  logout: () => request<void>('POST', '/logout', {}),

  updateMe: (b: { display_name?: string; email?: string }) => request<void>('PATCH', '/me', b),
  changePassword: (current: string | null, next: string) => request<void>('POST', '/me/password', { current, new: next }),
  sessions: () => request<SessionRow[]>('GET', '/me/sessions'),
  revokeSession: (id: number) => request<void>('DELETE', `/me/sessions/${id}`),
  revokeOthers: () => request<{ ended: number }>('POST', '/me/sessions/revoke-others', {}),
  passkeys: () => request<PasskeyRow[]>('GET', '/me/passkeys'),
  passkeyAddStart: (password?: string) => request<Json>('POST', '/me/passkeys/start', password ? { password } : {}),
  passkeyAddFinish: (response: Json, name: string) => request<{ id: number }>('POST', '/me/passkeys/finish', { response, name }),
  passkeyRename: (id: number, name: string) => request<void>('PATCH', `/me/passkeys/${id}`, { name }),
  passkeyDelete: (id: number) => request<void>('DELETE', `/me/passkeys/${id}`),
  totpStart: () => request<{ secret: string; otpauth_url: string; qr_svg: string }>('POST', '/me/totp/start', {}),
  totpConfirm: (code: string) => request<{ recovery_codes: string[] }>('POST', '/me/totp/confirm', { code }),
  totpDisable: (password: string) => request<void>('DELETE', '/me/totp', { password }),
  recoveryRegenerate: (password: string) => request<{ recovery_codes: string[] }>('POST', '/me/recovery-codes', { password }),
  myEvents: (before?: number) => request<EventRow[]>('GET', `/me/events${before ? `?before=${before}` : ''}`),

  users: () => request<UserRow[]>('GET', '/admin/users'),
  createUser: (b: { username: string; display_name: string; email: string; password: string; is_admin: boolean; groups: string[] }) =>
    request<{ id: number }>('POST', '/admin/users', b),
  updateUser: (id: number, b: Partial<{ display_name: string; email: string; is_admin: boolean; disabled: boolean; groups: string[] }>) =>
    request<void>('PATCH', `/admin/users/${id}`, b),
  setUserPassword: (id: number, password: string) => request<void>('POST', `/admin/users/${id}/password`, { password }),
  resetUserTotp: (id: number) => request<void>('DELETE', `/admin/users/${id}/totp`),
  deleteUser: (id: number) => request<void>('DELETE', `/admin/users/${id}`),
  allEvents: (before?: number) => request<EventRow[]>('GET', `/admin/events${before ? `?before=${before}` : ''}`),
  apps: () => request<AppsConfig>('GET', '/admin/apps'),
}

/** Only our own server paths may be continued to after sign-in. */
export function safeNext(next: string | null): string | null {
  if (!next) return null
  if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return null
  return next.startsWith('/oauth2/') || next.startsWith('/gate/') ? next : null
}

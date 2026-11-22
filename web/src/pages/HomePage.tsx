import { useCallback, useEffect, useMemo, useState } from 'react'
import { ExternalLink, KeyRound, Search, ShieldCheck } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useSession } from '../App'
import i18n, { locale } from '../i18n'
import { ACCOUNT_APP_ID, api, type DashService, type Dashboard } from '../api'
import { Badge } from '../ui/components/badge'
import { Button } from '../ui/components/button'
import { Card } from '../ui/components/card'
import { Input } from '../ui/components/input'
import { PageBody, PageHeader } from '../ui/components/page'
import { EmptyState, LoadingPanel } from '../ui/components/states'
import { cn } from '../ui/lib/cn'

const REFRESH_MS = 30_000

/** The home page: the dashboard (service cards with live status), or the app launcher when no dashboard is configured. */
export function HomePage() {
  const { t } = useTranslation()
  const [dash, setDash] = useState<Dashboard | null>(null)
  const refresh = useCallback(() => {
    api.dashboard().then(setDash, () => undefined)
  }, [])
  useEffect(() => {
    refresh()
    const timer = setInterval(() => {
      if (!document.hidden) refresh()
    }, REFRESH_MS)
    const onVisible = () => {
      if (!document.hidden) refresh()
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [refresh])

  if (!dash) return <LoadingPanel label={t('common.loading')} />
  if (dash.groups.length === 0) return <Launcher />
  return <DashboardView dash={dash} />
}

function anchor(name: string) {
  return `g-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`
}

function DashboardView({ dash }: { dash: Dashboard }) {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const q = (params.get('q') ?? '').trim().toLowerCase()

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = document.getElementById('service-search')
      const typing = document.activeElement instanceof HTMLInputElement || document.activeElement instanceof HTMLTextAreaElement
      if (e.key === '/' && !typing) {
        e.preventDefault()
        el?.focus()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  const counts = useMemo(() => {
    const c = { up: 0, down: 0, off: 0 }
    for (const g of dash.groups) for (const s of g.services) if (s.state && s.state !== 'pending') c[s.state]++
    return c
  }, [dash])

  const shown = dash.groups
    .map((g) => ({ ...g, services: g.services.filter((s) => !q || [s.name, s.desc ?? '', s.host ?? ''].some((v) => v.toLowerCase().includes(q))) }))
    .filter((g) => g.services.length > 0)

  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody>
        <PageHeader
          title={t('dash.title')}
          description={t('dash.updated', { time: new Date(dash.generated_at * 1000).toLocaleTimeString(locale()) })}
          actions={
            <span className="flex items-center gap-1.5" aria-live="polite">
              <Badge variant="ok">{t('dash.countUp', { count: counts.up })}</Badge>
              {counts.down ? <Badge variant="danger">{t('dash.countDown', { count: counts.down })}</Badge> : null}
              {counts.off ? <Badge variant="neutral">{t('dash.countOff', { count: counts.off })}</Badge> : null}
            </span>
          }
        />
        <label className="relative block max-w-md">
          <span className="sr-only">{t('dash.search')}</span>
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input
            id="service-search"
            type="search"
            value={params.get('q') ?? ''}
            placeholder={t('dash.searchPlaceholder')}
            className="pl-9"
            autoComplete="off"
            onChange={(e) => {
              const next = new URLSearchParams(params)
              if (e.target.value) next.set('q', e.target.value)
              else next.delete('q')
              setParams(next, { replace: true })
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                const first = document.querySelector<HTMLAnchorElement>('a[data-service]')
                if (first) window.open(first.href, '_blank', 'noopener')
              } else if (e.key === 'Escape') {
                setParams(new URLSearchParams(), { replace: true })
                e.currentTarget.blur()
              }
            }}
          />
        </label>
        {shown.length === 0 ? (
          <EmptyState title={t('dash.noMatch')} description={t('dash.noMatchDescription', { q })} />
        ) : (
          shown.map((g) => (
            <section key={g.name} id={anchor(g.name)} className="scroll-mt-20">
              <h2 className="mb-3 font-display text-sm font-semibold uppercase tracking-wide text-muted-foreground">{g.name}</h2>
              <ul className="grid gap-3 [grid-template-columns:repeat(auto-fill,minmax(16rem,1fr))]">
                {g.services.map((s) => (
                  <li key={s.key}>
                    <ServiceCard s={s} now={dash.generated_at} />
                  </li>
                ))}
              </ul>
            </section>
          ))
        )}
      </PageBody>
    </div>
  )
}

const DOT: Record<string, string> = {
  up: 'bg-status-ok',
  down: 'bg-destructive ring-4 ring-destructive/20',
  off: 'bg-muted-foreground/50',
  pending: 'bg-status-warn',
}

function age(secs: number) {
  if (secs < 60) return i18n.t('dash.secondsAgo', { n: secs })
  if (secs < 3600) return i18n.t('dash.minutesAgo', { n: Math.floor(secs / 60) })
  return i18n.t('dash.hoursAgo', { n: Math.floor(secs / 3600) })
}

function ServiceCard({ s, now }: { s: DashService; now: number }) {
  const { t } = useTranslation()
  const state = s.state
  const title = s.checked
    ? `${s.detail ?? t('dash.notChecked')} · ${t('dash.checked', { age: s.checked_at ? age(Math.max(0, now - s.checked_at)) : t('dash.never') })}`
    : undefined
  const body = (
    <Card className={cn('flex h-full flex-col gap-2 p-4 transition-colors', s.url && 'group-hover/card:border-primary group-hover/card:bg-accent/40 group-focus-visible/card:border-primary')}>
      <div className="flex items-start gap-3">
        {state ? (
          <span className={cn('mt-1.5 size-2.5 shrink-0 rounded-full', DOT[state])} aria-label={t(`dash.state.${state}`)} />
        ) : (
          <span className="mt-1.5 size-2.5 shrink-0 rounded-full border-2 border-border" aria-hidden />
        )}
        <div className="min-w-0 flex-1">
          <p className="truncate font-medium">{s.name}</p>
          {s.desc ? <p className="truncate text-sm text-muted-foreground">{s.desc}</p> : null}
          {s.host ? <p className="truncate font-mono text-xs text-muted-foreground">{s.host}</p> : null}
        </div>
        {state ? (
          <div className="flex shrink-0 flex-col items-end font-mono text-xs text-muted-foreground">
            <span className={cn(state === 'down' && 'text-destructive')}>
              {state === 'up' && s.latency_ms != null ? `${s.latency_ms} ms` : t(`dash.state.${state}`)}
            </span>
            {s.uptime_24h != null ? <span>{(s.uptime_24h * 100).toLocaleString(locale(), { maximumFractionDigits: 1 })}%</span> : null}
          </div>
        ) : null}
      </div>
      {state && s.hourly.length ? <HourlyBars hourly={s.hourly} now={now} optional={s.optional} /> : null}
    </Card>
  )
  return s.url ? (
    <a href={s.url} target="_blank" rel="noopener noreferrer" data-service title={title} className="group/card block h-full rounded-lg outline-none">
      {body}
    </a>
  ) : (
    <div title={title} className="h-full">
      {body}
    </div>
  )
}

/** Last 24 hours, one bar per hour: green all up, amber partly, red (grey if optional) down. */
function HourlyBars({ hourly, now, optional }: { hourly: (number | null)[]; now: number; optional: boolean }) {
  const { t } = useTranslation()
  const firstHour = Math.floor(now / 3600) - (hourly.length - 1)
  return (
    <div className="mt-1 grid h-3.5 gap-0.5 [grid-template-columns:repeat(24,minmax(0,1fr))]" aria-hidden>
      {hourly.map((v, i) => {
        const label = new Date((firstHour + i) * 3600 * 1000).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' })
        return (
          <span
            key={i}
            title={v === null ? t('dash.noData', { time: label }) : t('dash.hourUp', { time: label, pct: (v * 100).toFixed(0) })}
            className={cn(
              'rounded-sm',
              v === null ? 'bg-muted' : v >= 0.999 ? 'bg-status-ok' : v > 0 ? 'bg-status-warn' : optional ? 'bg-muted-foreground/40' : 'bg-destructive',
            )}
          />
        )
      })}
    </div>
  )
}

/** Without a dashboard: the apps this account may open. */
function Launcher() {
  const { me } = useSession()
  const { t } = useTranslation()
  const apps = me.apps.filter((a) => a.id !== ACCOUNT_APP_ID)
  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody>
        <PageHeader title={t('home.title')} description={t('home.description', { name: me.display_name || me.username })} />
        {apps.length === 0 ? (
          <EmptyState title={t('home.title')} description={t('home.empty')} />
        ) : (
          <ul className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {apps.map((a) => (
              <li key={a.id}>
                <a href={a.url} className="group block rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-ring">
                  <Card className="flex h-full items-center gap-4 p-4 transition-shadow group-hover:shadow-md">
                    <span aria-hidden className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-primary/10 font-display text-lg font-semibold text-primary">
                      {a.name.slice(0, 1).toUpperCase()}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium">{a.name}</span>
                      <span className="flex items-center gap-1 text-xs text-muted-foreground">
                        {a.kind === 'gate' ? <ShieldCheck className="h-3 w-3" aria-hidden /> : <KeyRound className="h-3 w-3" aria-hidden />}
                        {a.kind === 'gate' ? t('home.gate') : t('home.oidc')}
                      </span>
                    </span>
                    <ExternalLink className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
                  </Card>
                </a>
              </li>
            ))}
          </ul>
        )}
      </PageBody>
    </div>
  )
}

export function DeniedPageInner() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody width="prose">
        <PageHeader title={t('denied.title')} description={t('denied.description', { app: params.get('app') ?? '' })} />
        <Button asChild variant="outline">
          <Link to="/">{t('denied.back')}</Link>
        </Button>
      </PageBody>
    </div>
  )
}

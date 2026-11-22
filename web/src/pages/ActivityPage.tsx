import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, type EventRow } from '../api'
import { deviceLabel, fmtTime } from '../format'
import { Alert } from '../ui/components/alert'
import { Button } from '../ui/components/button'
import { Card } from '../ui/components/card'
import { PageBody, PageHeader } from '../ui/components/page'
import { LoadingPanel } from '../ui/components/states'
import { cn } from '../ui/lib/cn'

const WARN = new Set(['sign_in_failed', 'passkey_compromised', 'app_denied', 'admin_password_reset', 'admin_totp_reset'])

function detail(e: EventRow): string {
  if (!e.detail) return ''
  try {
    const d = JSON.parse(e.detail) as Record<string, unknown>
    return Object.entries(d)
      .filter(([, v]) => v !== null && v !== undefined)
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join(' · ')
  } catch {
    return e.detail
  }
}

export function ActivityPage({ all = false }: { all?: boolean }) {
  const { t } = useTranslation()
  const [rows, setRows] = useState<EventRow[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const fetchPage = useCallback((before?: number) => (all ? api.allEvents(before) : api.myEvents(before)), [all])
  useEffect(() => {
    setRows(null)
    fetchPage().then(setRows, (e: Error) => setError(e.message))
  }, [fetchPage])
  const more = async () => {
    const last = rows?.[rows.length - 1]
    if (!last) return
    const page = await fetchPage(last.id)
    if (page.length === 0) setDone(true)
    setRows((r) => [...(r ?? []), ...page])
  }
  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody width="prose">
        <PageHeader title={all ? t('activity.allTitle') : t('activity.title')} description={all ? t('activity.allDescription') : t('activity.description')} />
        {error ? <Alert variant="error">{error}</Alert> : null}
        {rows === null ? (
          error ? null : <LoadingPanel label={t('common.loading')} />
        ) : rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('activity.empty')}</p>
        ) : (
          <>
            <Card>
              <ul className="divide-y divide-border">
                {rows.map((e) => (
                  <li key={e.id} className="px-4 py-3">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                      <p className={cn('font-medium', WARN.has(e.kind) && 'text-destructive')}>
                        {t(`activity.kinds.${e.kind}`, { defaultValue: e.kind })}
                        {all && e.username ? <span className="font-normal text-muted-foreground"> · {e.username}</span> : null}
                      </p>
                      <time className="text-xs text-muted-foreground">{fmtTime(e.created_at)}</time>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {[detail(e), e.ip, e.user_agent ? deviceLabel(e.user_agent) : null].filter(Boolean).join(' · ')}
                    </p>
                  </li>
                ))}
              </ul>
            </Card>
            {!done && rows.length >= (all ? 200 : 100) ? (
              <Button variant="outline" onClick={() => void more()}>
                {t('activity.more')}
              </Button>
            ) : null}
          </>
        )}
      </PageBody>
    </div>
  )
}

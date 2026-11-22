import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, type AppsConfig } from '../api'
import { Alert } from '../ui/components/alert'
import { Badge } from '../ui/components/badge'
import { Card, CardContent } from '../ui/components/card'
import { Fact, PageBody, PageHeader, Section } from '../ui/components/page'
import { LoadingPanel } from '../ui/components/states'

export function AppsPage() {
  const { t } = useTranslation()
  const [cfg, setCfg] = useState<AppsConfig | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    api.apps().then(setCfg, (e: Error) => setError(e.message))
  }, [])
  const groups = (g: string[]) => (g.length ? g.map((x) => <Badge key={x} className="mr-1">{x}</Badge>) : t('apps.everyone'))
  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody width="prose">
        <PageHeader title={t('apps.title')} description={t('apps.description')} />
        {error ? <Alert variant="error">{error}</Alert> : null}
        {!cfg ? (
          error ? null : <LoadingPanel label={t('common.loading')} />
        ) : (
          <>
            <Card>
              <CardContent className="grid gap-4 pt-5 sm:grid-cols-2">
                <Fact label={t('apps.issuer')}>
                  <code className="break-all">{cfg.issuer}</code>
                </Fact>
                <Fact label={t('apps.discovery')}>
                  <code className="break-all">{cfg.discovery}</code>
                </Fact>
              </CardContent>
            </Card>
            <Section title={t('apps.clients')}>
              {cfg.clients.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t('apps.empty')}</p>
              ) : (
                <Card>
                  <ul className="divide-y divide-border">
                    {cfg.clients.map((c) => (
                      <li key={c.id} className="space-y-1 px-4 py-3 text-sm">
                        <p className="font-medium">
                          {c.name} <code className="text-xs text-muted-foreground">{c.id}</code> {c.public ? <Badge>{t('apps.public')}</Badge> : null}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {t('users.groups')}: {groups(c.allowed_groups)}
                        </p>
                        <p className="break-all text-xs text-muted-foreground">
                          {t('apps.redirects')}: {c.redirect_uris.join(', ')}
                        </p>
                      </li>
                    ))}
                  </ul>
                </Card>
              )}
            </Section>
            <Section title={t('apps.gates')}>
              {cfg.gates.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t('apps.empty')}</p>
              ) : (
                <Card>
                  <ul className="divide-y divide-border">
                    {cfg.gates.map((g) => (
                      <li key={g.host} className="space-y-1 px-4 py-3 text-sm">
                        <p className="font-medium">
                          {g.name} <code className="text-xs text-muted-foreground">{g.host}</code>
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {t('users.groups')}: {groups(g.allowed_groups)}
                        </p>
                      </li>
                    ))}
                  </ul>
                </Card>
              )}
            </Section>
          </>
        )}
      </PageBody>
    </div>
  )
}

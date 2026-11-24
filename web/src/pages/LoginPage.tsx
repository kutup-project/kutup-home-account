import { useState, type FormEvent } from 'react'
import { Fingerprint } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import * as webauthn from '../webauthn'
import { BrandLockup } from '../ui/components/brand'
import { Button } from '../ui/components/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/components/card'
import { Field } from '../ui/components/field'
import { Input } from '../ui/components/input'
import { PasswordInput } from '../ui/components/password-input'
import { Alert } from '../ui/components/alert'
import { LanguageMenu } from '../ui/components/language-menu'
import { ThemeToggle } from '../ui/components/theme-toggle'

export function LoginPage({ onSignedIn }: { onSignedIn: () => void }) {
  const { t } = useTranslation()
  const params = new URLSearchParams(window.location.search)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [useRecovery, setUseRecovery] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const run = async (f: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await f()
    } catch (err) {
      if (webauthn.cancelled(err)) setError(t('login.passkeyCancelled'))
      else setError(err instanceof Error ? err.message : t('login.failed'))
    } finally {
      setBusy(false)
    }
  }

  const submitPassword = (e: FormEvent) => {
    e.preventDefault()
    void run(async () => {
      const r = await api.login(username.trim(), password)
      setPassword('')
      if (r?.second_factor === 'totp') setPending(r.token)
      else onSignedIn()
    })
  }

  const submitCode = (e: FormEvent) => {
    e.preventDefault()
    if (!pending) return
    void run(async () => {
      await api.loginTotp(pending, useRecovery ? null : code.trim(), useRecovery ? code.trim() : null)
      onSignedIn()
    })
  }

  const passkey = () =>
    run(async () => {
      if (!webauthn.supported()) throw new Error(t('login.passkeyUnsupported'))
      const options = await api.passkeyLoginStart()
      const response = await webauthn.get(options)
      await api.passkeyLoginFinish(response)
      onSignedIn()
    })

  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-6 bg-muted px-4 py-10">
      <BrandLockup />
      <Card className="w-full max-w-sm">
        {pending ? (
          <>
            <CardHeader>
              <CardTitle as="h1">{t('login.totpTitle')}</CardTitle>
              <CardDescription>{useRecovery ? t('login.recovery') : t('login.totpDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <form className="space-y-4" onSubmit={submitCode}>
                <Field label={useRecovery ? t('login.recovery') : t('login.code')} required>
                  {(p) => (
                    <Input
                      {...p}
                      autoComplete="one-time-code"
                      inputMode={useRecovery ? 'text' : 'numeric'}
                      autoCapitalize="none"
                      spellCheck={false}
                      value={code}
                      onChange={(e) => setCode(e.target.value)}
                      required
                      autoFocus
                    />
                  )}
                </Field>
                {error ? <Alert variant="error">{error}</Alert> : null}
                <Button type="submit" className="w-full" loading={busy}>
                  {t('login.verify')}
                </Button>
                <Button
                  type="button"
                  variant="link"
                  className="w-full"
                  onClick={() => {
                    setUseRecovery((u) => !u)
                    setCode('')
                    setError(null)
                  }}
                >
                  {useRecovery ? t('login.useCode') : t('login.useRecovery')}
                </Button>
              </form>
            </CardContent>
          </>
        ) : (
          <>
            <CardHeader>
              <CardTitle as="h1">{t('login.title')}</CardTitle>
              <CardDescription>
                {params.get('signed_out') ? t('login.signedOut') : params.get('next') ? t('login.continueTo') : t('login.description')}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <Button type="button" variant="outline" className="w-full" onClick={passkey} disabled={busy}>
                <Fingerprint className="h-4 w-4" aria-hidden />
                {t('login.passkey')}
              </Button>
              <p className="text-center text-xs text-muted-foreground">{t('login.passkeyHint')}</p>
              <div className="flex items-center gap-3 text-xs text-muted-foreground">
                <span className="h-px flex-1 bg-border" />
                {t('login.or')}
                <span className="h-px flex-1 bg-border" />
              </div>
              <form className="space-y-4" onSubmit={submitPassword}>
                <Field label={t('login.username')} required>
                  {(p) => (
                    <Input
                      {...p}
                      autoComplete="username webauthn"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      required
                    />
                  )}
                </Field>
                <Field label={t('login.passphrase')} required>
                  {(p) => <PasswordInput {...p} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />}
                </Field>
                {error ? <Alert variant="error">{error}</Alert> : null}
                <Button type="submit" className="w-full" loading={busy}>
                  {busy ? t('login.submitting') : t('login.submit')}
                </Button>
              </form>
            </CardContent>
          </>
        )}
      </Card>
      <div className="flex items-center gap-2">
        <ThemeToggle onChrome={false} />
        <LanguageMenu onChrome={false} />
      </div>
    </div>
  )
}

import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Copy, Fingerprint, LogOut, Pencil, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useTranslation } from 'react-i18next'
import { useSession } from '../App'
import { api, type PasskeyRow, type SessionRow } from '../api'
import { deviceLabel, fmtTime } from '../format'
import * as webauthn from '../webauthn'
import { Alert } from '../ui/components/alert'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '../ui/components/alert-dialog'
import { Badge } from '../ui/components/badge'
import { Button } from '../ui/components/button'
import { Card, CardContent } from '../ui/components/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '../ui/components/dialog'
import { Field } from '../ui/components/field'
import { Input } from '../ui/components/input'
import { PageBody, PageHeader, Section } from '../ui/components/page'
import { PasswordInput } from '../ui/components/password-input'
import { LanguageMenu } from '../ui/components/language-menu'
import { ThemeToggle } from '../ui/components/theme-toggle'
import { copyText } from '../ui/lib/clipboard'

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e))

export function SecurityPage({ onSignOut }: { onSignOut: () => void }) {
  const { me } = useSession()
  const { t } = useTranslation()
  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody width="prose">
        <PageHeader title={t('security.title')} description={me.username} />
        <ProfileSection />
        <PasskeysSection />
        <PasswordSection />
        <TotpSection />
        <SessionsSection />
        <Section title={t('shell.appearance')}>
          <div className="flex items-center gap-2">
            <ThemeToggle onChrome={false} />
            <LanguageMenu onChrome={false} />
          </div>
        </Section>
        <Section title={t('shell.signOut')}>
          <Button variant="outline" onClick={onSignOut}>
            <LogOut className="h-4 w-4" aria-hidden />
            {t('shell.signOut')}
          </Button>
        </Section>
      </PageBody>
    </div>
  )
}

function ProfileSection() {
  const { me, reload } = useSession()
  const { t } = useTranslation()
  const [name, setName] = useState(me.display_name)
  const [email, setEmail] = useState(me.email ?? '')
  const [busy, setBusy] = useState(false)
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      await api.updateMe({ display_name: name, email })
      toast.success(t('common.saved'))
      reload()
    } catch (err) {
      toast.error(errMsg(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Section title={t('security.profile')} description={t('security.profileDescription')}>
      <Card>
        <CardContent className="pt-5">
          <form className="max-w-sm space-y-4" onSubmit={save}>
            <Field label={t('security.displayName')}>{(p) => <Input {...p} value={name} maxLength={80} onChange={(e) => setName(e.target.value)} />}</Field>
            <Field label={t('security.email')} description={t('security.emailHint')}>
              {(p) => <Input {...p} type="email" value={email} onChange={(e) => setEmail(e.target.value)} />}
            </Field>
            <Button type="submit" loading={busy}>
              {t('common.save')}
            </Button>
          </form>
        </CardContent>
      </Card>
    </Section>
  )
}

function PasskeysSection() {
  const { me, reload } = useSession()
  const { t } = useTranslation()
  const [keys, setKeys] = useState<PasskeyRow[]>([])
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [busy, setBusy] = useState(false)
  const [renaming, setRenaming] = useState<PasskeyRow | null>(null)
  const [removing, setRemoving] = useState<PasskeyRow | null>(null)
  const load = useCallback(() => {
    api.passkeys().then(setKeys, () => undefined)
  }, [])
  useEffect(load, [load])

  const add = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      if (!webauthn.supported()) throw new Error(t('login.passkeyUnsupported'))
      const options = await api.passkeyAddStart(passphrase || undefined)
      const response = await webauthn.create(options)
      await api.passkeyAddFinish(response, name.trim())
      toast.success(t('security.passkeyAdded'))
      setAdding(false)
      setName('')
      setPassphrase('')
      load()
      reload()
    } catch (err) {
      if (webauthn.cancelled(err)) toast.message(t('login.passkeyCancelled'))
      else toast.error(errMsg(err))
    } finally {
      setBusy(false)
    }
  }
  const rename = async (e: FormEvent) => {
    e.preventDefault()
    if (!renaming) return
    try {
      await api.passkeyRename(renaming.id, renaming.name.trim())
      setRenaming(null)
      load()
    } catch (err) {
      toast.error(errMsg(err))
    }
  }
  const remove = async () => {
    if (!removing) return
    try {
      await api.passkeyDelete(removing.id)
      setRemoving(null)
      load()
      reload()
    } catch (err) {
      toast.error(errMsg(err))
    }
  }

  return (
    <Section
      title={t('security.passkeys')}
      description={t('security.passkeysDescription')}
      actions={
        <Button variant="outline" onClick={() => setAdding(true)}>
          <Plus className="h-4 w-4" aria-hidden />
          {t('security.addPasskey')}
        </Button>
      }
    >
      {keys.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('security.noPasskeys')}</p>
      ) : (
        <Card>
          <ul className="divide-y divide-border">
            {keys.map((k) => (
              <li key={k.id} className="flex items-center gap-3 px-4 py-3">
                <Fingerprint className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
                <div className="min-w-0 flex-1">
                  <p className="truncate font-medium">
                    {k.name} {k.compromised ? <Badge variant="danger">{t('security.compromised')}</Badge> : null}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {t('security.created', { time: fmtTime(k.created_at) })}
                    {k.last_used_at ? ` · ${t('security.lastUsed', { time: fmtTime(k.last_used_at) })}` : ''}
                  </p>
                </div>
                <Button variant="ghost" size="icon" aria-label={t('security.rename')} onClick={() => setRenaming({ ...k })}>
                  <Pencil className="h-4 w-4" aria-hidden />
                </Button>
                <Button variant="ghost" size="icon" aria-label={t('common.delete')} onClick={() => setRemoving(k)}>
                  <Trash2 className="h-4 w-4" aria-hidden />
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Dialog open={adding} onOpenChange={setAdding}>
        <DialogContent>
          <form onSubmit={add} className="space-y-4">
            <DialogHeader>
              <DialogTitle>{t('security.addPasskey')}</DialogTitle>
              <DialogDescription>{t('login.passkeyHint')}</DialogDescription>
            </DialogHeader>
            <Field label={t('security.passkeyName')}>
              {(p) => <Input {...p} value={name} maxLength={60} placeholder={t('security.passkeyNamePlaceholder')} onChange={(e) => setName(e.target.value)} autoFocus />}
            </Field>
            {me.has_password ? (
              <Field label={t('security.current')} description={t('security.passkeyPassphraseHint')}>
                {(p) => <PasswordInput {...p} autoComplete="current-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} />}
              </Field>
            ) : null}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAdding(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" loading={busy}>
                {t('security.addPasskey')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={renaming !== null} onOpenChange={(o) => !o && setRenaming(null)}>
        <DialogContent>
          <form onSubmit={rename} className="space-y-4">
            <DialogHeader>
              <DialogTitle>{t('security.rename')}</DialogTitle>
            </DialogHeader>
            <Field label={t('security.passkeyName')} required>
              {(p) => (
                <Input {...p} value={renaming?.name ?? ''} maxLength={60} onChange={(e) => setRenaming((r) => (r ? { ...r, name: e.target.value } : r))} required autoFocus />
              )}
            </Field>
            <DialogFooter>
              <Button type="submit">{t('common.save')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog open={removing !== null} onOpenChange={(o) => !o && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('security.removePasskey', { name: removing?.name ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('security.removePasskeyDescription')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <Button variant="destructive" onClick={remove}>
              {t('common.delete')}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Section>
  )
}

function PasswordSection() {
  const { me, reload } = useSession()
  const { t } = useTranslation()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const mismatch = again.length > 0 && next !== again
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (next !== again) return
    setBusy(true)
    setError(null)
    try {
      await api.changePassword(me.has_password ? current : null, next)
      setCurrent('')
      setNext('')
      setAgain('')
      toast.success(t('security.changed'))
      reload()
    } catch (err) {
      setError(errMsg(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Section title={t('security.password')} description={me.has_password ? t('security.passwordDescription') : t('security.passwordNone')}>
      <Card>
        <CardContent className="pt-5">
          <form className="max-w-sm space-y-4" onSubmit={submit}>
            {me.has_password ? (
              <Field label={t('security.current')} required>
                {(p) => <PasswordInput {...p} autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />}
              </Field>
            ) : null}
            <Field label={t('security.new')} required>
              {(p) => <PasswordInput {...p} autoComplete="new-password" minLength={12} value={next} onChange={(e) => setNext(e.target.value)} required />}
            </Field>
            <Field label={t('security.again')} required error={mismatch ? t('security.mismatch') : undefined}>
              {(p) => <PasswordInput {...p} autoComplete="new-password" minLength={12} value={again} onChange={(e) => setAgain(e.target.value)} required />}
            </Field>
            {error ? <Alert variant="error">{error}</Alert> : null}
            <Button type="submit" loading={busy} disabled={mismatch}>
              {me.has_password ? t('security.change') : t('security.set')}
            </Button>
          </form>
        </CardContent>
      </Card>
    </Section>
  )
}

function RecoveryCodes({ codes }: { codes: string[] }) {
  const { t } = useTranslation()
  return (
    <div className="space-y-3">
      <ul className="grid grid-cols-2 gap-2 rounded-md border border-border bg-muted p-3 font-mono text-sm">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <Button variant="outline" size="sm" onClick={() => void copyText(codes.join('\n')).then(() => toast.success(t('common.copied')))}>
        <Copy className="h-4 w-4" aria-hidden />
        {t('common.copy')}
      </Button>
    </div>
  )
}

function TotpSection() {
  const { me, reload } = useSession()
  const { t } = useTranslation()
  const [setup, setSetup] = useState<{ secret: string; qr_svg: string } | null>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [confirming, setConfirming] = useState<'disable' | 'regenerate' | null>(null)
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const start = async () => {
    setError(null)
    try {
      setSetup(await api.totpStart())
      setCode('')
    } catch (err) {
      toast.error(errMsg(err))
    }
  }
  const confirm = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const r = await api.totpConfirm(code.trim())
      setSetup(null)
      setCodes(r.recovery_codes)
      toast.success(t('security.totpEnabled'))
      reload()
    } catch (err) {
      setError(errMsg(err))
    } finally {
      setBusy(false)
    }
  }
  const withPassword = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      if (confirming === 'disable') {
        await api.totpDisable(password)
        toast.success(t('security.totpDisabled'))
      } else {
        setCodes((await api.recoveryRegenerate(password)).recovery_codes)
      }
      setConfirming(null)
      setPassword('')
      reload()
    } catch (err) {
      setError(errMsg(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Section title={t('security.totp')} description={t('security.totpDescription')}>
      <Card>
        <CardContent className="space-y-4 pt-5">
          <p className="text-sm font-medium">{me.totp ? t('security.totpOn', { count: me.recovery_codes_left }) : t('security.totpOff')}</p>
          {!me.has_password ? (
            <p className="text-sm text-muted-foreground">{t('security.totpNeedsPassword')}</p>
          ) : me.totp ? (
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => setConfirming('regenerate')}>
                {t('security.recoveryRegenerate')}
              </Button>
              <Button variant="outline" onClick={() => setConfirming('disable')}>
                {t('security.totpDisable')}
              </Button>
            </div>
          ) : setup ? (
            <form className="space-y-4" onSubmit={confirm}>
              <p className="text-sm text-muted-foreground">{t('security.totpScan')}</p>
              <img
                src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`}
                alt=""
                className="h-48 w-48 rounded-md border border-border bg-white p-2"
              />
              <p className="text-xs">
                {t('security.totpKey')}: <code className="break-all font-mono">{setup.secret}</code>
              </p>
              <Field label={t('security.totpConfirm')} required>
                {(p) => (
                  <Input {...p} inputMode="numeric" autoComplete="one-time-code" className="max-w-40" value={code} onChange={(e) => setCode(e.target.value)} required />
                )}
              </Field>
              {error ? <Alert variant="error">{error}</Alert> : null}
              <div className="flex gap-2">
                <Button type="submit" loading={busy}>
                  {t('login.verify')}
                </Button>
                <Button type="button" variant="ghost" onClick={() => setSetup(null)}>
                  {t('common.cancel')}
                </Button>
              </div>
            </form>
          ) : (
            <Button onClick={start}>{t('security.totpEnable')}</Button>
          )}
        </CardContent>
      </Card>

      <Dialog open={codes !== null} onOpenChange={(o) => !o && setCodes(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('security.recoveryTitle')}</DialogTitle>
            <DialogDescription>{t('security.recoveryDescription')}</DialogDescription>
          </DialogHeader>
          {codes ? <RecoveryCodes codes={codes} /> : null}
          <DialogFooter>
            <Button onClick={() => setCodes(null)}>{t('common.close')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={confirming !== null} onOpenChange={(o) => !o && setConfirming(null)}>
        <DialogContent>
          <form onSubmit={withPassword} className="space-y-4">
            <DialogHeader>
              <DialogTitle>{confirming === 'disable' ? t('security.totpDisable') : t('security.recoveryRegenerate')}</DialogTitle>
            </DialogHeader>
            <Field label={t('security.confirmPassword')} required>
              {(p) => <PasswordInput {...p} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required autoFocus />}
            </Field>
            {error ? <Alert variant="error">{error}</Alert> : null}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setConfirming(null)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" variant={confirming === 'disable' ? 'destructive' : 'default'} loading={busy}>
                {confirming === 'disable' ? t('security.totpDisable') : t('security.recoveryRegenerate')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Section>
  )
}

function SessionsSection() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<SessionRow[]>([])
  const load = useCallback(() => {
    api.sessions().then(setRows, () => undefined)
  }, [])
  useEffect(load, [load])
  const revoke = async (id: number) => {
    try {
      await api.revokeSession(id)
      load()
    } catch (err) {
      toast.error(errMsg(err))
    }
  }
  const others = async () => {
    try {
      const r = await api.revokeOthers()
      toast.success(t('security.signedOutOthers', { count: r.ended }))
      load()
    } catch (err) {
      toast.error(errMsg(err))
    }
  }
  return (
    <Section
      title={t('security.sessions')}
      description={t('security.sessionsDescription')}
      actions={
        rows.length > 1 ? (
          <Button variant="outline" onClick={others}>
            {t('security.signOutOthers')}
          </Button>
        ) : undefined
      }
    >
      <Card>
        <ul className="divide-y divide-border">
          {rows.map((s) => (
            <li key={s.id} className="flex items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium">
                  {deviceLabel(s.user_agent)} {s.current ? <Badge className="ml-1">{t('security.thisDevice')}</Badge> : null}
                </p>
                <p className="text-xs text-muted-foreground">
                  {t(`security.method_${s.method}`, { defaultValue: s.method })} · {s.ip ?? '—'} · {t('security.seen', { time: fmtTime(s.last_seen) })}
                </p>
              </div>
              {!s.current ? (
                <Button variant="ghost" size="sm" onClick={() => void revoke(s.id)}>
                  {t('security.signOutDevice')}
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      </Card>
    </Section>
  )
}

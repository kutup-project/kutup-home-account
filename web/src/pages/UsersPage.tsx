import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { KeyRound, MoreHorizontal, Pencil, Plus, ShieldOff, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useTranslation } from 'react-i18next'
import { useSession } from '../App'
import { api, type UserRow } from '../api'
import { fmtTime } from '../format'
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
import { Card } from '../ui/components/card'
import { Checkbox } from '../ui/components/checkbox'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '../ui/components/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '../ui/components/dropdown-menu'
import { Field } from '../ui/components/field'
import { Input } from '../ui/components/input'
import { Label } from '../ui/components/label'
import { PageBody, PageHeader } from '../ui/components/page'
import { PasswordInput } from '../ui/components/password-input'
import { LoadingPanel } from '../ui/components/states'

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e))
const splitGroups = (s: string) => s.split(',').map((g) => g.trim()).filter(Boolean)

interface Draft {
  id?: number
  username: string
  display_name: string
  email: string
  groups: string
  is_admin: boolean
  disabled: boolean
  password: string
}

const EMPTY: Draft = { username: '', display_name: '', email: '', groups: '', is_admin: false, disabled: false, password: '' }

export function UsersPage() {
  const { me } = useSession()
  const { t } = useTranslation()
  const [users, setUsers] = useState<UserRow[] | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [pwFor, setPwFor] = useState<UserRow | null>(null)
  const [pw, setPw] = useState('')
  const [deleting, setDeleting] = useState<UserRow | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const load = useCallback(() => {
    api.users().then(setUsers, (e: Error) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (!draft) return
    setBusy(true)
    setError(null)
    try {
      if (draft.id === undefined) {
        await api.createUser({ ...draft, username: draft.username.trim(), groups: splitGroups(draft.groups) })
        toast.success(t('users.created'))
      } else {
        await api.updateUser(draft.id, {
          display_name: draft.display_name,
          email: draft.email,
          groups: splitGroups(draft.groups),
          is_admin: draft.is_admin,
          disabled: draft.disabled,
        })
        toast.success(t('common.saved'))
      }
      setDraft(null)
      load()
    } catch (err) {
      setError(errMsg(err))
    } finally {
      setBusy(false)
    }
  }
  const setPassword = async (e: FormEvent) => {
    e.preventDefault()
    if (!pwFor) return
    setBusy(true)
    try {
      await api.setUserPassword(pwFor.id, pw)
      toast.success(t('users.passwordSet'))
      setPwFor(null)
      setPw('')
      load()
    } catch (err) {
      toast.error(errMsg(err))
    } finally {
      setBusy(false)
    }
  }
  const act = async (f: () => Promise<void>, ok: string) => {
    try {
      await f()
      toast.success(ok)
      load()
    } catch (err) {
      toast.error(errMsg(err))
    }
  }

  return (
    <div className="px-4 py-6 md:px-8 md:py-8">
      <PageBody>
        <PageHeader
          title={t('users.title')}
          description={t('users.description')}
          actions={
            <Button
              onClick={() => {
                setError(null)
                setDraft({ ...EMPTY })
              }}
            >
              <Plus className="h-4 w-4" aria-hidden />
              {t('users.add')}
            </Button>
          }
        />
        {users === null ? (
          error ? <Alert variant="error">{error}</Alert> : <LoadingPanel label={t('common.loading')} />
        ) : (
          <Card>
            <ul className="divide-y divide-border">
              {users.map((u) => (
                <li key={u.id} className="flex items-center gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <p className="flex flex-wrap items-center gap-1.5 font-medium">
                      {u.username}
                      {u.display_name ? <span className="font-normal text-muted-foreground">· {u.display_name}</span> : null}
                      {u.is_admin ? <Badge>{t('users.admin')}</Badge> : null}
                      {u.disabled ? <Badge variant="danger">{t('users.disabled')}</Badge> : null}
                      {u.groups.map((g) => (
                        <Badge key={g} variant="neutral">
                          {g}
                        </Badge>
                      ))}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t('users.lastLogin')}: {fmtTime(u.last_login_at)} · {t('users.methods')}:{' '}
                      {[u.has_password ? t('security.method_password') : null, u.totp ? 'TOTP' : null, u.passkeys ? `${u.passkeys} passkey` : null]
                        .filter(Boolean)
                        .join(', ') || t('common.none')}
                    </p>
                  </div>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="icon" aria-label={u.username}>
                        <MoreHorizontal className="h-4 w-4" aria-hidden />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem
                        onSelect={() => {
                          setError(null)
                          setDraft({
                            id: u.id,
                            username: u.username,
                            display_name: u.display_name,
                            email: u.email ?? '',
                            groups: u.groups.join(', '),
                            is_admin: u.is_admin,
                            disabled: u.disabled,
                            password: '',
                          })
                        }}
                      >
                        <Pencil className="h-4 w-4" aria-hidden />
                        {t('users.edit')}
                      </DropdownMenuItem>
                      <DropdownMenuItem onSelect={() => setPwFor(u)}>
                        <KeyRound className="h-4 w-4" aria-hidden />
                        {t('users.setPassword')}
                      </DropdownMenuItem>
                      {u.totp ? (
                        <DropdownMenuItem onSelect={() => void act(() => api.resetUserTotp(u.id), t('users.totpReset'))}>
                          <ShieldOff className="h-4 w-4" aria-hidden />
                          {t('users.resetTotp')}
                        </DropdownMenuItem>
                      ) : null}
                      {u.id !== me.id ? (
                        <DropdownMenuItem onSelect={() => setDeleting(u)}>
                          <Trash2 className="h-4 w-4" aria-hidden />
                          {t('users.remove')}
                        </DropdownMenuItem>
                      ) : null}
                    </DropdownMenuContent>
                  </DropdownMenu>
                </li>
              ))}
            </ul>
          </Card>
        )}
      </PageBody>

      <Dialog open={draft !== null} onOpenChange={(o) => !o && setDraft(null)}>
        <DialogContent>
          {draft ? (
            <form onSubmit={save} className="space-y-4">
              <DialogHeader>
                <DialogTitle>{draft.id === undefined ? t('users.add') : draft.username}</DialogTitle>
              </DialogHeader>
              {draft.id === undefined ? (
                <Field label={t('users.username')} required>
                  {(p) => (
                    <Input {...p} autoCapitalize="none" spellCheck={false} value={draft.username} onChange={(e) => setDraft({ ...draft, username: e.target.value })} required autoFocus />
                  )}
                </Field>
              ) : null}
              <Field label={t('users.displayName')}>
                {(p) => <Input {...p} value={draft.display_name} onChange={(e) => setDraft({ ...draft, display_name: e.target.value })} />}
              </Field>
              <Field label={t('users.email')}>{(p) => <Input {...p} type="email" value={draft.email} onChange={(e) => setDraft({ ...draft, email: e.target.value })} />}</Field>
              <Field label={t('users.groups')} description={t('users.groupsHint')}>
                {(p) => <Input {...p} autoCapitalize="none" value={draft.groups} onChange={(e) => setDraft({ ...draft, groups: e.target.value })} />}
              </Field>
              {draft.id === undefined ? (
                <Field label={t('users.password')} description={t('users.passwordHint')}>
                  {(p) => <PasswordInput {...p} autoComplete="new-password" value={draft.password} onChange={(e) => setDraft({ ...draft, password: e.target.value })} />}
                </Field>
              ) : null}
              <div className="flex items-center gap-2">
                <Checkbox id="u-admin" checked={draft.is_admin} onCheckedChange={(v) => setDraft({ ...draft, is_admin: v === true })} />
                <Label htmlFor="u-admin">{t('users.admin')}</Label>
              </div>
              {draft.id !== undefined && draft.id !== me.id ? (
                <div className="flex items-center gap-2">
                  <Checkbox id="u-disabled" checked={draft.disabled} onCheckedChange={(v) => setDraft({ ...draft, disabled: v === true })} />
                  <Label htmlFor="u-disabled">{t('users.disabled')}</Label>
                </div>
              ) : null}
              {error ? <Alert variant="error">{error}</Alert> : null}
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setDraft(null)}>
                  {t('common.cancel')}
                </Button>
                <Button type="submit" loading={busy}>
                  {t('common.save')}
                </Button>
              </DialogFooter>
            </form>
          ) : null}
        </DialogContent>
      </Dialog>

      <Dialog open={pwFor !== null} onOpenChange={(o) => !o && setPwFor(null)}>
        <DialogContent>
          <form onSubmit={setPassword} className="space-y-4">
            <DialogHeader>
              <DialogTitle>
                {t('users.setPassword')} · {pwFor?.username}
              </DialogTitle>
            </DialogHeader>
            <Field label={t('security.new')} required>
              {(p) => <PasswordInput {...p} autoComplete="new-password" minLength={12} value={pw} onChange={(e) => setPw(e.target.value)} required autoFocus />}
            </Field>
            <DialogFooter>
              <Button type="submit" loading={busy}>
                {t('common.save')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleting !== null} onOpenChange={(o) => !o && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('users.removeTitle', { name: deleting?.username ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('users.removeDescription')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <Button
              variant="destructive"
              onClick={() => {
                const u = deleting
                setDeleting(null)
                if (u) void act(() => api.deleteUser(u.id), t('common.saved'))
              }}
            >
              {t('common.delete')}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

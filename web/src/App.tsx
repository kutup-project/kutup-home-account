import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { Activity, AppWindow, LayoutGrid, ScrollText, ShieldCheck, Users } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { ACCOUNT_APP_ID, api, safeNext, type Me } from './api'
import { ActivityPage } from './pages/ActivityPage'
import { AppsPage } from './pages/AppsPage'
import { DeniedPage } from './pages/DeniedPage'
import { HomePage } from './pages/HomePage'
import { LoginPage } from './pages/LoginPage'
import { SecurityPage } from './pages/SecurityPage'
import { UsersPage } from './pages/UsersPage'
import { AppShell, SidebarNavLink } from './ui/components/app-shell'
import { AppSwitcher } from './ui/components/app-switcher'
import { LoadingPanel } from './ui/components/states'
import { UserMenu } from './ui/components/user-menu'

const SessionContext = createContext<{ me: Me; reload: () => void } | null>(null)

export function useSession() {
  const s = useContext(SessionContext)
  if (!s) throw new Error('useSession outside a signed-in shell')
  return s
}

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const load = useCallback(() => {
    api.me().then(setMe, () => setMe(null))
  }, [])
  useEffect(load, [load])

  // signed in and asked to continue to an app: go there (server routes, full navigation)
  const params = new URLSearchParams(window.location.search)
  const next = safeNext(params.get('next'))
  // an app asked for a new sign-in (OIDC prompt=login / max_age): the session alone is not enough
  const [reauthenticated, setReauthenticated] = useState(false)
  const mustSignIn = params.get('reauth') === '1' && next !== null && !reauthenticated
  useEffect(() => {
    if (me && next && !mustSignIn) window.location.replace(next)
  }, [me, next, mustSignIn])

  if (me === undefined) return <LoadingPanel label="…" />
  if (me === null || mustSignIn)
    return (
      <LoginPage
        onSignedIn={() => {
          setReauthenticated(true)
          load()
        }}
      />
    )
  if (next) return <LoadingPanel label="…" />
  return (
    <SessionContext.Provider value={{ me, reload: load }}>
      <Shell onSignedOut={() => setMe(null)} />
    </SessionContext.Provider>
  )
}

function Shell({ onSignedOut }: { onSignedOut: () => void }) {
  const { me } = useSession()
  const { t } = useTranslation()
  const navigate = useNavigate()
  // the same list the other apps get from /oauth2/apps
  const apps = useMemo(() => ({ current: ACCOUNT_APP_ID, apps: me.apps }), [me.apps])
  const signOut = () => {
    void api
      .logout()
      .catch(() => undefined)
      .then(() => {
        navigate('/', { replace: true })
        onSignedOut()
      })
  }
  return (
    <AppShell
      appName=""
      nav={
        <>
          <SidebarNavLink to="/" end icon={<LayoutGrid />} label={t('nav.home')} />
          <SidebarNavLink to="/security" icon={<ShieldCheck />} label={t('nav.security')} />
          <SidebarNavLink to="/activity" icon={<Activity />} label={t('nav.activity')} />
          {me.is_admin ? (
            <>
              <SidebarNavLink to="/admin/users" icon={<Users />} label={t('nav.users')} />
              <SidebarNavLink to="/admin/apps" icon={<AppWindow />} label={t('nav.apps')} />
              <SidebarNavLink to="/admin/log" icon={<ScrollText />} label={t('nav.log')} />
            </>
          ) : null}
        </>
      }
      sidebarFooter={
        <p className="px-1 text-xs text-chrome-muted">
          kutup-home-accounts {me.version} ·{' '}
          <a className="underline" href="/THIRD-PARTY-LICENSES.txt" target="_blank" rel="noreferrer">
            {t('shell.licenses')}
          </a>
        </p>
      }
      switcher={<AppSwitcher list={apps} />}
      headerEnd={<UserMenu name={me.display_name || me.username} address={me.username} settingsHref="/security" onSignOut={signOut} />}
    >
      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/security" element={<SecurityPage onSignOut={signOut} />} />
        <Route path="/activity" element={<ActivityPage />} />
        <Route path="/denied" element={<DeniedPage />} />
        {me.is_admin ? (
          <>
            <Route path="/admin/users" element={<UsersPage />} />
            <Route path="/admin/apps" element={<AppsPage />} />
            <Route path="/admin/log" element={<ActivityPage all />} />
          </>
        ) : null}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  )
}

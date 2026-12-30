import { useRef, useState, type FormEvent } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { Eye, EyeOff, Fingerprint, LockKeyhole, Monitor, Moon, ShieldCheck, Sun } from 'lucide-react'
import { request, type Session } from '../api'
import { ForensicAmbient3D } from '../components/ForensicScene3D'
import { Button } from '../components/ui'
import { useGsapReveal } from '../hooks/useMotion'
import { usePreferences } from '../preferences'
import { useSession } from '../session'

export function AuthPage({ mode }: { mode: 'login' | 'register' }) {
  const isRegister = mode === 'register'
  const navigate = useNavigate()
  const { token, setSession } = useSession()
  const { theme, resolvedTheme, cycleTheme } = usePreferences()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [showPw, setShowPw] = useState(false)
  const layoutRef = useRef<HTMLElement>(null)
  useGsapReveal(layoutRef, [mode])
  if (token) return <Navigate to="/dashboard" replace />

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setPending(true)
    const values = Object.fromEntries(new FormData(event.currentTarget).entries()) as Record<string, string>
    try {
      const session = await request<Session>(`/auth/${mode}`, { method: 'POST', body: JSON.stringify(values) })
      setSession(session.access_token, session.user)
      navigate('/dashboard', { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not connect to the FusionTrace API. Please check that the backend is running.')
    } finally {
      setPending(false)
    }
  }

  const ThemeIcon = theme === 'system' ? Monitor : resolvedTheme === 'light' ? Sun : Moon

  return (
    <main ref={layoutRef} className="auth-layout">
      <section className="auth-aside overflow-hidden">
        <ForensicAmbient3D className="pointer-events-none absolute inset-0 opacity-65" />
        <div className="auth-brand relative z-10 gsap-reveal">
          <div className="brand-symbol"><Fingerprint size={22} /></div>
          <span>FUSIONTRACE</span>
        </div>
        <div className="auth-aside-copy relative z-10 gsap-reveal">
          <div className="eyebrow">DIGITAL FORENSIC WORKSPACE</div>
          <h2>Build the case<br /><em>from the evidence.</em></h2>
          <p>Organize investigations, verify file integrity, analyze external drives safely in read-only mode, and generate clear, evidence-backed reports.</p>
          <div className="auth-proof">
            <span><ShieldCheck size={16} /> Your evidence stays local by default</span>
            <span><LockKeyhole size={16} /> Tamper-evident chain of custody</span>
          </div>
        </div>
        <div className="auth-aside-foot relative z-10 gsap-reveal">FUSIONTRACE · LOCAL-FIRST FORENSIC PLATFORM</div>
      </section>

      <section className="auth-main">
        <button
          type="button"
          className="icon-button auth-theme-toggle"
          onClick={cycleTheme}
          aria-label={`Theme: ${theme} (click to switch)`}
          title={`Theme: ${theme}`}
        >
          <ThemeIcon size={18} />
        </button>

        <div className="auth-card gsap-reveal">
          <div className="eyebrow">{isRegister ? 'NEW INVESTIGATOR ACCOUNT' : 'SECURE SIGN IN'}</div>
          <h1>{isRegister ? 'Create your account' : 'Welcome back'}</h1>
          <p className="auth-subtitle">{isRegister ? 'Set up an account to start managing cases and evidence.' : 'Sign in to access your investigations.'}</p>
          <form className="auth-form" onSubmit={submit}>
            {isRegister && (
              <label>
                Full name
                <input name="full_name" required minLength={1} maxLength={160} autoComplete="name" placeholder="e.g. Alex Morgan" />
              </label>
            )}
            <label>
              Email address
              <input name="email" required type="email" autoComplete="email" placeholder="name@organization.org" />
            </label>
            <label>
              Password
              <span className="password-field">
                <input
                  name="password"
                  required
                  type={showPw ? 'text' : 'password'}
                  minLength={isRegister ? 12 : 1}
                  maxLength={256}
                  autoComplete={isRegister ? 'new-password' : 'current-password'}
                  placeholder={isRegister ? 'At least 12 characters' : 'Enter your password'}
                />
                <button
                  type="button"
                  className="password-toggle"
                  aria-label={showPw ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPw((v) => !v)}
                >
                  {showPw ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </span>
            </label>
            {error && <div className="auth-error" role="alert">{error}</div>}
            <Button type="submit" className="auth-submit" disabled={pending}>
              {pending ? 'Checking credentials…' : isRegister ? 'Create account' : 'Sign in to workspace'}
            </Button>
          </form>
          <div className="auth-switch">
            {isRegister ? 'Already have an account?' : 'New to FusionTrace?'}{' '}
            <Link to={isRegister ? '/login' : '/register'}>{isRegister ? 'Sign in' : 'Create an account'}</Link>
          </div>
          {isRegister && (
            <p className="auth-hint">New accounts receive standard investigator access. Administrator accounts are created separately via the backend CLI.</p>
          )}
        </div>
        <div className="auth-footer">Local session protection · Rate-limited authentication</div>
      </section>
    </main>
  )
}

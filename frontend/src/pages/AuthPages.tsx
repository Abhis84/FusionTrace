import { useRef, useState, type FormEvent } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { Fingerprint, LockKeyhole, ShieldCheck } from 'lucide-react'
import { request, type Session } from '../api'
import { ForensicAmbient3D } from '../components/ForensicScene3D'
import { Button } from '../components/ui'
import { useGsapReveal } from '../hooks/useMotion'
import { useSession } from '../session'

export function AuthPage({ mode }: { mode: 'login' | 'register' }) {
  const isRegister = mode === 'register'
  const navigate = useNavigate()
  const { token, setSession } = useSession()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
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
      setError(err instanceof Error ? err.message : 'Could not connect to the FusionTrace API')
    } finally {
      setPending(false)
    }
  }

  return (
    <main ref={layoutRef} className="auth-layout">
      <section className="auth-aside overflow-hidden">
        <ForensicAmbient3D className="pointer-events-none absolute inset-0 opacity-65" />
        <div className="auth-brand relative z-10 gsap-reveal"><div className="brand-symbol"><Fingerprint size={22} /></div><span>FUSIONTRACE</span></div>
        <div className="auth-aside-copy relative z-10 gsap-reveal"><div className="eyebrow">DIGITAL FORENSIC WORKSPACE</div><h2>Build the case<br /><em>from the evidence.</em></h2><p>Investigation management and evidence workflows with traceable provenance at every step.</p><div className="auth-proof"><span><ShieldCheck size={15} /> Local-first access</span><span><LockKeyhole size={15} /> Protected case workspace</span></div></div>
        <div className="auth-aside-foot relative z-10 gsap-reveal">FUSIONTRACE · HYBRID FORENSIC PLATFORM</div>
      </section>
      <section className="auth-main"><div className="auth-card gsap-reveal"><div className="eyebrow">{isRegister ? 'NEW INVESTIGATOR ACCOUNT' : 'SECURE SIGN IN'}</div><h1>{isRegister ? 'Create your account' : 'Welcome back'}</h1><p className="auth-subtitle">{isRegister ? 'Request access to the FusionTrace case workspace.' : 'Sign in to continue to your investigations.'}</p>
        <form className="auth-form" onSubmit={submit}>
          {isRegister && <label>Full name<input name="full_name" required minLength={1} maxLength={160} autoComplete="name" placeholder="Investigator name" /></label>}
          <label>Email address<input name="email" required type="email" autoComplete="email" placeholder="name@organization.org" /></label>
          <label>Password<input name="password" required type="password" minLength={isRegister ? 12 : 1} maxLength={256} autoComplete={isRegister ? 'new-password' : 'current-password'} placeholder={isRegister ? 'At least 12 characters' : 'Enter your password'} /></label>
          {error && <div className="auth-error" role="alert">{error}</div>}
          <Button type="submit" className="auth-submit" disabled={pending}>{pending ? 'Checking credentials…' : isRegister ? 'Create investigator account' : 'Sign in to workspace'}</Button>
        </form>
        <div className="auth-switch">{isRegister ? 'Already have an account?' : 'Need an investigator account?'} <Link to={isRegister ? '/login' : '/register'}>{isRegister ? 'Sign in' : 'Register'}</Link></div>
        {isRegister && <p className="auth-hint">New registrations receive investigator access. The administrator account is created separately with the backend bootstrap command.</p>}
      </div><div className="auth-footer">Authentication is validated by the FusionTrace API.</div></section>
    </main>
  )
}

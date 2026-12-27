import { create } from 'zustand'
import type { User } from './api'

type SessionState = { user: User | null; token: string | null; setSession: (token: string, user: User) => void; setUser: (user: User | null) => void; signOut: () => void }

function readUser(): User | null {
  try { return JSON.parse(localStorage.getItem('fusiontrace_user') ?? 'null') as User | null } catch { return null }
}

export const useSession = create<SessionState>((set) => ({
  user: readUser(), token: localStorage.getItem('fusiontrace_token'),
  setSession: (token, user) => { localStorage.setItem('fusiontrace_token', token); localStorage.setItem('fusiontrace_user', JSON.stringify(user)); set({ token, user }) },
  setUser: (user) => { if (user) localStorage.setItem('fusiontrace_user', JSON.stringify(user)); else localStorage.removeItem('fusiontrace_user'); set({ user }) },
  signOut: () => { localStorage.removeItem('fusiontrace_token'); localStorage.removeItem('fusiontrace_user'); set({ token: null, user: null }) },
}))

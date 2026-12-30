import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

export type ThemeMode = 'system' | 'light' | 'dark'
export type ResolvedTheme = 'light' | 'dark'
export type DensityMode = 'comfortable' | 'compact'

export type DashboardWidgets = {
  metrics: boolean
  statusChart: boolean
  recentCases: boolean
  recentActivity: boolean
  topology: boolean
  quickStart: boolean
}

const DEFAULT_WIDGETS: DashboardWidgets = {
  metrics: true,
  statusChart: true,
  recentCases: true,
  recentActivity: true,
  topology: true,
  quickStart: true,
}

type PreferencesContextValue = {
  theme: ThemeMode
  resolvedTheme: ResolvedTheme
  setTheme: (mode: ThemeMode) => void
  cycleTheme: () => void
  density: DensityMode
  setDensity: (mode: DensityMode) => void
  reduceMotion: boolean
  setReduceMotion: (val: boolean) => void
  widgets: DashboardWidgets
  toggleWidget: (key: keyof DashboardWidgets) => void
  resetWidgets: () => void
  onboardingOpen: boolean
  openOnboarding: () => void
  closeOnboarding: (markDone?: boolean) => void
  resetOnboarding: () => void
  onboardingDone: boolean
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null)

function readStorage(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) || fallback
  } catch {
    return fallback
  }
}

function getSystemTheme(): ResolvedTheme {
  if (typeof window === 'undefined' || !window.matchMedia) return 'dark'
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(() => {
    const saved = readStorage('fusiontrace_theme', 'system')
    return saved === 'light' || saved === 'dark' || saved === 'system' ? saved : 'system'
  })
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(getSystemTheme)
  const [density, setDensityState] = useState<DensityMode>(() =>
    readStorage('fusiontrace_density', 'comfortable') === 'compact' ? 'compact' : 'comfortable',
  )
  const [reduceMotion, setReduceMotionState] = useState<boolean>(() => readStorage('fusiontrace_reduce_motion', 'false') === 'true')
  const [widgets, setWidgets] = useState<DashboardWidgets>(() => {
    try {
      const raw = localStorage.getItem('fusiontrace_widgets')
      return raw ? { ...DEFAULT_WIDGETS, ...(JSON.parse(raw) as Partial<DashboardWidgets>) } : DEFAULT_WIDGETS
    } catch {
      return DEFAULT_WIDGETS
    }
  })
  const [onboardingDone, setOnboardingDone] = useState<boolean>(() => readStorage('fusiontrace_onboarding_done', 'false') === 'true')
  const [onboardingOpen, setOnboardingOpen] = useState(false)

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: light)')
    if (!mq) return
    const onChange = (e: MediaQueryListEvent) => setSystemTheme(e.matches ? 'light' : 'dark')
    mq.addEventListener?.('change', onChange)
    return () => mq.removeEventListener?.('change', onChange)
  }, [])

  const resolvedTheme: ResolvedTheme = theme === 'system' ? systemTheme : theme

  useEffect(() => {
    const root = document.documentElement
    root.setAttribute('data-theme', resolvedTheme)
    root.style.colorScheme = resolvedTheme
    const meta = document.querySelector('meta[name="theme-color"]')
    if (meta) meta.setAttribute('content', resolvedTheme === 'light' ? '#f6f8fb' : '#0b1118')
    try {
      localStorage.setItem('fusiontrace_theme', theme)
    } catch {
      // ignore storage quota failures
    }
  }, [theme, resolvedTheme])

  useEffect(() => {
    document.documentElement.setAttribute('data-density', density)
    try {
      localStorage.setItem('fusiontrace_density', density)
    } catch {
      // ignore
    }
  }, [density])

  useEffect(() => {
    document.documentElement.setAttribute('data-reduce-motion', reduceMotion ? 'true' : 'false')
    try {
      localStorage.setItem('fusiontrace_reduce_motion', String(reduceMotion))
    } catch {
      // ignore
    }
  }, [reduceMotion])

  const setTheme = useCallback((mode: ThemeMode) => setThemeState(mode), [])
  const cycleTheme = useCallback(() => {
    setThemeState((prev) => (prev === 'dark' ? 'light' : prev === 'light' ? 'system' : 'dark'))
  }, [])
  const setDensity = useCallback((mode: DensityMode) => setDensityState(mode), [])
  const setReduceMotion = useCallback((val: boolean) => setReduceMotionState(val), [])

  const toggleWidget = useCallback((key: keyof DashboardWidgets) => {
    setWidgets((prev) => {
      const next = { ...prev, [key]: !prev[key] }
      try {
        localStorage.setItem('fusiontrace_widgets', JSON.stringify(next))
      } catch {
        // ignore
      }
      return next
    })
  }, [])

  const resetWidgets = useCallback(() => {
    setWidgets(DEFAULT_WIDGETS)
    try {
      localStorage.setItem('fusiontrace_widgets', JSON.stringify(DEFAULT_WIDGETS))
    } catch {
      // ignore
    }
  }, [])

  const openOnboarding = useCallback(() => setOnboardingOpen(true), [])
  const closeOnboarding = useCallback((markDone = true) => {
    setOnboardingOpen(false)
    if (markDone) {
      setOnboardingDone(true)
      try {
        localStorage.setItem('fusiontrace_onboarding_done', 'true')
      } catch {
        // ignore
      }
    }
  }, [])
  const resetOnboarding = useCallback(() => {
    setOnboardingDone(false)
    setOnboardingOpen(true)
    try {
      localStorage.removeItem('fusiontrace_onboarding_done')
    } catch {
      // ignore
    }
  }, [])

  const value = useMemo<PreferencesContextValue>(
    () => ({
      theme,
      resolvedTheme,
      setTheme,
      cycleTheme,
      density,
      setDensity,
      reduceMotion,
      setReduceMotion,
      widgets,
      toggleWidget,
      resetWidgets,
      onboardingOpen,
      openOnboarding,
      closeOnboarding,
      resetOnboarding,
      onboardingDone,
    }),
    [theme, resolvedTheme, setTheme, cycleTheme, density, setDensity, reduceMotion, setReduceMotion, widgets, toggleWidget, resetWidgets, onboardingOpen, openOnboarding, closeOnboarding, resetOnboarding, onboardingDone],
  )

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>
}

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext)
  if (!ctx) throw new Error('usePreferences must be used within PreferencesProvider')
  return ctx
}

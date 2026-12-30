import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, BrainCircuit, BriefcaseBusiness, FileSearch, Sparkles } from 'lucide-react'
import { usePreferences } from '../preferences'
import { Button } from './ui'

const STEPS = [
  {
    icon: Sparkles,
    eyebrow: 'STEP 1 OF 4 · WELCOME',
    title: 'Welcome to FusionTrace',
    body: 'FusionTrace helps you investigate digital evidence in one place—safely, privately, and locally on your machine. Every file you add is protected with cryptographic fingerprints so originals are never altered.',
    ctaLabel: null,
    to: null,
  },
  {
    icon: BriefcaseBusiness,
    eyebrow: 'STEP 2 OF 4 · ORGANIZE',
    title: 'Create a case first',
    body: 'Every investigation starts with a Case. Cases keep evidence, notes, findings, AI scores, and PDF reports neatly grouped—and ensure only authorized investigators can view them.',
    ctaLabel: 'Open Investigations',
    to: '/investigations',
  },
  {
    icon: FileSearch,
    eyebrow: 'STEP 3 OF 4 · EVIDENCE',
    title: 'Add files or mount an external drive',
    body: 'Upload files or folders to the Evidence Vault, or plug in a USB/external hard drive to mount it read-only and run forensics directly in place—with zero data uploaded.',
    ctaLabel: 'Open Evidence Vault',
    to: '/evidence',
  },
  {
    icon: BrainCircuit,
    eyebrow: 'STEP 4 OF 4 · ANALYZE & REPORT',
    title: 'Analyze, correlate, ask Copilot & export',
    body: 'Run Disk, Memory, Network, Browser, or Mobile engines. Spot anomalies with Explainable AI, explore the 2D/3D Evidence Graph, ask the Copilot questions grounded in real artifacts, and generate a PDF report. Press Ctrl+K anytime to jump anywhere.',
    ctaLabel: 'Try Investigation Copilot',
    to: '/copilot',
  },
]

export function OnboardingTour() {
  const { onboardingOpen, closeOnboarding } = usePreferences()
  const navigate = useNavigate()
  const [step, setStep] = useState(0)

  useEffect(() => {
    if (!onboardingOpen) return
    setStep(0)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeOnboarding(true)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onboardingOpen, closeOnboarding])

  if (!onboardingOpen) return null

  const current = STEPS[step]
  const Icon = current.icon
  const isLast = step === STEPS.length - 1

  return (
    <div className="modal-backdrop" onClick={() => closeOnboarding(true)}>
      <div className="modal-card" role="dialog" aria-modal="true" aria-labelledby="onboarding-title" onClick={(e) => e.stopPropagation()}>
        <div className="onboarding-progress" aria-hidden="true">
          {STEPS.map((_, idx) => (
            <i key={idx} className={idx <= step ? 'active' : ''} />
          ))}
        </div>
        <div className="flex items-center gap-3 mb-2">
          <div className="empty-icon" aria-hidden="true"><Icon size={20} /></div>
          <div className="eyebrow">{current.eyebrow}</div>
        </div>
        <h2 id="onboarding-title">{current.title}</h2>
        <p>{current.body}</p>
        {current.ctaLabel && current.to && (
          <div className="mt-4">
            <button
              type="button"
              className="quiet-action"
              onClick={() => { closeOnboarding(true); navigate(current.to!) }}
            >
              {current.ctaLabel} <ArrowRight size={14} />
            </button>
          </div>
        )}
        <div className="modal-actions">
          <Button type="button" variant="ghost" onClick={() => closeOnboarding(true)}>Skip tour</Button>
          {step > 0 && (
            <Button type="button" variant="secondary" onClick={() => setStep((s) => s - 1)}>Back</Button>
          )}
          <Button
            type="button"
            onClick={() => (isLast ? closeOnboarding(true) : setStep((s) => s + 1))}
          >
            {isLast ? 'Finish tour' : 'Next'}
          </Button>
        </div>
      </div>
    </div>
  )
}

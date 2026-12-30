import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, HelpCircle, Info, X, XCircle } from 'lucide-react'
import { Button } from './ui'

type ToastTone = 'success' | 'error' | 'warning' | 'info'
type ToastItem = { id: number; tone: ToastTone; message: string }

type ConfirmOptions = {
  title: string
  message: string
  confirmLabel?: string
  cancelLabel?: string
  tone?: 'primary' | 'danger'
}

type FeedbackContextValue = {
  toast: {
    success: (message: string) => void
    error: (message: string) => void
    warning: (message: string) => void
    info: (message: string) => void
  }
  confirm: (options: ConfirmOptions) => Promise<boolean>
}

const FeedbackContext = createContext<FeedbackContextValue | null>(null)

export function FeedbackProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([])
  const [dialog, setDialog] = useState<(ConfirmOptions & { resolve: (ok: boolean) => void }) | null>(null)
  const nextId = useRef(1)
  const confirmBtnRef = useRef<HTMLButtonElement>(null)
  const titleId = useId()
  const descId = useId()

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const push = useCallback((tone: ToastTone, message: string) => {
    const id = nextId.current++
    setToasts((prev) => [...prev.slice(-3), { id, tone, message }])
    window.setTimeout(() => dismiss(id), tone === 'error' ? 7000 : 4500)
  }, [dismiss])

  const toast = useMemo(
    () => ({
      success: (message: string) => push('success', message),
      error: (message: string) => push('error', message),
      warning: (message: string) => push('warning', message),
      info: (message: string) => push('info', message),
    }),
    [push],
  )

  const confirm = useCallback((options: ConfirmOptions) => {
    return new Promise<boolean>((resolve) => {
      setDialog({ ...options, resolve })
    })
  }, [])

  const settleDialog = useCallback((ok: boolean) => {
    setDialog((current) => {
      current?.resolve(ok)
      return null
    })
  }, [])

  useEffect(() => {
    if (!dialog) return
    const timer = window.setTimeout(() => confirmBtnRef.current?.focus(), 10)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') settleDialog(false)
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('keydown', onKey)
    }
  }, [dialog, settleDialog])

  const value = useMemo(() => ({ toast, confirm }), [toast, confirm])

  return (
    <FeedbackContext.Provider value={value}>
      {children}
      <div className="toast-stack" aria-live="polite" aria-relevant="additions text">
        {toasts.map((item) => (
          <div key={item.id} className={`toast-item toast-${item.tone}`} role={item.tone === 'error' ? 'alert' : 'status'}>
            <span className="toast-icon" aria-hidden="true">
              {item.tone === 'success' && <CheckCircle2 size={17} />}
              {item.tone === 'error' && <XCircle size={17} />}
              {item.tone === 'warning' && <AlertTriangle size={17} />}
              {item.tone === 'info' && <Info size={17} />}
            </span>
            <div className="toast-body">{item.message}</div>
            <button type="button" className="toast-close" aria-label="Dismiss notification" onClick={() => dismiss(item.id)}>
              <X size={15} />
            </button>
          </div>
        ))}
      </div>

      {dialog && (
        <div className="modal-backdrop" onClick={() => settleDialog(false)}>
          <div
            className="modal-card"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby={titleId}
            aria-describedby={descId}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="eyebrow">CONFIRM ACTION</div>
            <h2 id={titleId}>{dialog.title}</h2>
            <p id={descId}>{dialog.message}</p>
            <div className="modal-actions">
              <Button type="button" variant="secondary" onClick={() => settleDialog(false)}>
                {dialog.cancelLabel ?? 'Cancel'}
              </Button>
              <Button
                ref={confirmBtnRef}
                type="button"
                variant={dialog.tone === 'danger' ? 'danger' : 'primary'}
                onClick={() => settleDialog(true)}
              >
                {dialog.confirmLabel ?? 'Continue'}
              </Button>
            </div>
          </div>
        </div>
      )}
    </FeedbackContext.Provider>
  )
}

export function useToast() {
  const ctx = useContext(FeedbackContext)
  if (!ctx) throw new Error('useToast must be used within FeedbackProvider')
  return ctx.toast
}

export function useConfirm() {
  const ctx = useContext(FeedbackContext)
  if (!ctx) throw new Error('useConfirm must be used within FeedbackProvider')
  return ctx.confirm
}

export function HelpTooltip({ text, label = 'More information' }: { text: string; label?: string }) {
  const [open, setOpen] = useState(false)
  const tipId = useId()
  return (
    <span
      className="help-tooltip"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        className="help-tooltip-btn"
        aria-label={label}
        aria-describedby={open ? tipId : undefined}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={(e) => { e.preventDefault(); setOpen((v) => !v) }}
      >
        <HelpCircle size={14} />
      </button>
      {open && (
        <span id={tipId} role="tooltip" className="help-tooltip-bubble">
          {text}
        </span>
      )}
    </span>
  )
}

export function Skeleton({ className = '', height = 16, width }: { className?: string; height?: number; width?: string | number }) {
  return <div className={`skeleton ${className}`} style={{ height, width }} aria-hidden="true" />
}

export function DashboardSkeleton() {
  return (
    <div aria-busy="true" aria-label="Loading dashboard">
      <div className="mb-5 space-y-2">
        <Skeleton width={160} height={12} />
        <Skeleton width={260} height={30} />
        <Skeleton width={380} height={15} />
      </div>
      <div className="metric-grid">
        {Array.from({ length: 8 }).map((_, i) => (
          <div key={i} className="ft-card metric-card space-y-3">
            <Skeleton width="65%" height={13} />
            <Skeleton width="42%" height={28} />
            <Skeleton width="78%" height={11} />
          </div>
        ))}
      </div>
      <div className="dashboard-grid">
        <div className="ft-card chart-card space-y-4">
          <Skeleton width="45%" height={16} />
          <Skeleton height={180} />
        </div>
        <div className="ft-card recent-card space-y-3">
          <Skeleton width="45%" height={16} />
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} height={42} />
          ))}
        </div>
      </div>
    </div>
  )
}

export function TableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="p-4 space-y-2.5" aria-busy="true" aria-label="Loading records">
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} height={42} />
      ))}
    </div>
  )
}

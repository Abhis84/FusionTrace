import { forwardRef, type ButtonHTMLAttributes, type HTMLAttributes, type ReactNode } from 'react'
import { cn } from './utils'

export const Button = forwardRef<HTMLButtonElement, ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'secondary' | 'ghost' | 'danger' }>(
  function Button({ className, variant = 'primary', ...props }, ref) {
    return <button ref={ref} className={cn('ft-button', `ft-button-${variant}`, className)} {...props} />
  },
)

export function Card({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return <section className={cn('ft-card', className)} {...props} />
}

export function Badge({ children, tone = 'default' }: { children: ReactNode; tone?: 'default' | 'cyan' | 'green' | 'amber' | 'red' }) {
  return <span className={`ft-badge ft-badge-${tone}`}>{children}</span>
}

export function PageHeading({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading flex flex-col gap-3 md:flex-row md:items-end md:justify-between"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action}</div>
}

export function LoadingState({ label = 'Loading workspace data' }: { label?: string }) {
  return <div className="loading-state"><span className="loading-spinner" />{label}</div>
}

export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  return <div className="error-state" role="alert"><span>{message}</span>{retry && <Button variant="secondary" onClick={retry}>Try again</Button>}</div>
}

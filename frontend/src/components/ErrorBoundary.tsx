import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { AlertOctagon, ArrowLeft, RotateCcw } from 'lucide-react'
import { Button } from './ui'

type State = { hasError: boolean }

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { hasError: false }

  static getDerivedStateFromError(): State {
    return { hasError: true }
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Keep internal stack traces out of the rendered UI for security.
  }

  render() {
    if (!this.state.hasError) return this.props.children
    return (
      <main className="state-page" role="alert">
        <div className="empty-icon" aria-hidden="true"><AlertOctagon size={22} /></div>
        <div className="state-code">500</div>
        <h1>Something went wrong</h1>
        <p>FusionTrace hit an unexpected display error. Your saved cases and evidence remain untouched. Reload the page to continue safely.</p>
        <div className="heading-actions">
          <Button onClick={() => window.location.reload()}>
            <RotateCcw size={15} /> Reload workspace
          </Button>
          <a href="/dashboard" className="button-link button-outline" onClick={() => this.setState({ hasError: false })}>
            <ArrowLeft size={15} /> Go to Dashboard
          </a>
        </div>
      </main>
    )
  }
}

export function NotFoundPage() {
  return (
    <section className="state-page">
      <div className="state-code">404</div>
      <h1>Page not found</h1>
      <p>The page you requested does not exist or has moved. Return to the Command Center or use global search (Ctrl+K) to jump anywhere.</p>
      <Link to="/dashboard" className="button-link">
        <ArrowLeft size={15} /> Back to Command Center
      </Link>
    </section>
  )
}

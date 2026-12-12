import { Component, ReactNode } from 'react';

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
}

/**
 * Error boundary for the entity detail pane (plan F8). Before this
 * existed, ANY render throw anywhere white-screened the whole app.
 * The boundary shows an honest error card with the message instead.
 * The fallback text is a stable string tests assert on
 * ("DETAIL PANE ERROR").
 */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: unknown) {
    // Loud, per plan F8: a caught crash must be visible in the console,
    // not swallowed into a silent card.
    console.error('Entity detail pane crashed:', error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="card" style={{ marginBottom: 16, borderColor: 'var(--danger, #b03030)' }}>
          <div className="section-title" data-symbol="!">DETAIL PANE ERROR</div>
          <div style={{ fontFamily: 'var(--font-display)', fontSize: 11, color: 'var(--text-secondary)' }}>
            The detail pane failed to render. The entity list is unaffected.
          </div>
          <pre style={{ fontFamily: 'var(--font-display)', fontSize: 10, color: 'var(--text-tertiary)', whiteSpace: 'pre-wrap' }}>
            {String(this.state.error?.message || this.state.error)}
          </pre>
        </div>
      );
    }
    return this.props.children;
  }
}

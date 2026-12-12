import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import ErrorBoundary from './ErrorBoundary';

// R2 canary (plan F8): plant a throwing child and assert the error card
// renders — proves the boundary actually catches, not just exists.

function Thrower({ shouldThrow }: { shouldThrow: boolean }) {
  if (shouldThrow) throw new Error('planted canary crash');
  return <div>healthy child</div>;
}

describe('ErrorBoundary', () => {
  it('renders children when nothing throws', () => {
    render(
      <ErrorBoundary>
        <Thrower shouldThrow={false} />
      </ErrorBoundary>
    );
    expect(screen.getByText('healthy child')).toBeInTheDocument();
    expect(screen.queryByText('DETAIL PANE ERROR')).not.toBeInTheDocument();
  });

  it('catches a planted throw and shows the error card', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(
      <ErrorBoundary>
        <Thrower shouldThrow={true} />
      </ErrorBoundary>
    );
    expect(screen.getByText('DETAIL PANE ERROR')).toBeInTheDocument();
    expect(screen.getByText(/planted canary crash/)).toBeInTheDocument();
    expect(screen.queryByText('healthy child')).not.toBeInTheDocument();
    expect(spy).toHaveBeenCalled(); // loud, not swallowed (F8)
    spy.mockRestore();
  });
});

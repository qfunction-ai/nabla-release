import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import Entities from './Entities';
import fixtures from './__fixtures__/entity-detail-fixtures.json';

vi.mock('../lib/api', () => ({
  apiFetch: vi.fn(),
}));

// Witness fixtures: REAL wire payloads captured from the rig
// (frontend/src/pages/__fixtures__/ — see README.md + the Phase-0 safety
// report). Plan F9/V2: fixtures agree with reality, and the witnesses
// assert POSITIVE CONTENT plus the absence of the error card — never a
// bare "does not throw", which passes vacuously once the error boundary
// exists.

const entitiesPage = {
  entities: [
    { id: 'svc-jenkins', type: 'user', observation_count: 12, first_seen: null, last_seen: null, warm: true, risk_score: 0, account_created_at: null, is_machine: true, quarantine: null },
    { id: 'alice', type: 'user', observation_count: 168, first_seen: null, last_seen: null, warm: true, risk_score: 0, account_created_at: null, is_machine: false, quarantine: null },
    { id: 'server1', type: 'host', observation_count: 40, first_seen: null, last_seen: null, warm: true, risk_score: 0, account_created_at: null, is_machine: false, quarantine: null },
    { id: '185.42.7.70', type: 'ip', observation_count: 30, first_seen: null, last_seen: null, warm: true, risk_score: 0, account_created_at: null, is_machine: false, quarantine: null },
  ],
  total: 4, limit: 50, offset: 0,
};

async function setupMock() {
  const { apiFetch } = await import('../lib/api');
  (apiFetch as ReturnType<typeof vi.fn>).mockImplementation((url: string) => {
    if (url.startsWith('/api/entities?')) return Promise.resolve(entitiesPage);
    for (const entry of Object.values(fixtures)) {
      const eid = encodeURIComponent(entry.entity_id);
      if (url === `/api/entities/${eid}`) return Promise.resolve(entry.payload);
    }
    if (url.includes('attribution')) {
      return Promise.resolve({ entity_id: 'x', anomalies: [], incidents: [], risk: null, runs_scanned: 0 });
    }
    return Promise.resolve({ events: [], total: 0 });
  });
}

function renderEntities() {
  return render(
    <MemoryRouter>
      <Entities />
    </MemoryRouter>
  );
}

async function clickEntity(id: string) {
  await waitFor(() => expect(screen.getByText(id)).toBeInTheDocument());
  fireEvent.click(screen.getByText(id));
}

const EWMA_FIELDS: Record<string, string[]> = {
  'svc-jenkins': ['typical_event_count', 'auth_failure_ratio', 'off_hours_ratio', 'network_event_rate'],
  'alice': ['typical_event_count', 'auth_failure_ratio', 'off_hours_ratio', 'network_event_rate'],
  'server1': ['typical_process_count', 'typical_user_count', 'typical_network_count', 'typical_auth_count', 'typical_auth_failure_ratio'],
  '185.42.7.70': ['typical_event_count'],
};

describe('Entity detail — real-wire witnesses (plan phases 1-2)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each([
    ['svc-jenkins'], ['alice'],
  ])('user detail (%s) renders typical-IP tags, EWMA rows, no error card', async (id) => {
    await setupMock();
    renderEntities();
    await clickEntity(id);
    const entry = fixtures[id === 'svc-jenkins' ? 'user-machine' : 'user-human'].payload;
    const members = (entry.typical_ips as { members: string[] }).members;
    // positive content: the card section + every real IP tag + every real EWMA row
    await waitFor(() => {
      if (members.length > 0) {
        expect(screen.getByText('TYPICAL SOURCE IPS')).toBeInTheDocument();
        for (const ip of members) {
          // the ip may ALSO be an entity row in the list (e.g. 185.42.7.70),
          // so match-all and require the detail tag on top of any row text
          const alsoAnEntityRow = entitiesPage.entities.some((e) => e.id === ip);
          expect(screen.getAllByText(ip).length).toBeGreaterThanOrEqual(alsoAnEntityRow ? 2 : 1);
        }
      }
    });
    for (const field of EWMA_FIELDS[id]) {
      await waitFor(() => expect(screen.getByText(field)).toBeInTheDocument());
    }
    // honest degradation: no shape-surprise note, no error card
    expect(screen.queryByText('UNEXPECTED DATA SHAPE')).not.toBeInTheDocument();
    expect(screen.queryByText('DETAIL PANE ERROR')).not.toBeInTheDocument();
  });

  it('host detail (server1) renders the five host EWMA rows, no error card', async () => {
    await setupMock();
    renderEntities();
    await clickEntity('server1');
    for (const field of EWMA_FIELDS['server1']) {
      await waitFor(() => expect(screen.getByText(field)).toBeInTheDocument());
    }
    expect(screen.queryByText('TYPICAL SOURCE IPS')).not.toBeInTheDocument();
    expect(screen.queryByText('UNEXPECTED DATA SHAPE')).not.toBeInTheDocument();
    expect(screen.queryByText('DETAIL PANE ERROR')).not.toBeInTheDocument();
  });

  it('ip detail (185.42.7.70) renders its EWMA row, no error card', async () => {
    await setupMock();
    renderEntities();
    await clickEntity('185.42.7.70');
    for (const field of EWMA_FIELDS['185.42.7.70']) {
      await waitFor(() => expect(screen.getByText(field)).toBeInTheDocument());
    }
    expect(screen.queryByText('DETAIL PANE ERROR')).not.toBeInTheDocument();
  });

  async function mockDetailOverride(id: string, typical_ips: unknown) {
    const { apiFetch } = await import('../lib/api');
    (apiFetch as ReturnType<typeof vi.fn>).mockImplementation((url: string) => {
      if (url === `/api/entities/${id}`) {
        const p = { ...(fixtures['user-machine'].payload as Record<string, unknown>), typical_ips };
        return Promise.resolve(p);
      }
      if (url.startsWith('/api/entities?')) return Promise.resolve(entitiesPage);
      if (url.includes('attribution')) {
        return Promise.resolve({ entity_id: 'x', anomalies: [], incidents: [], risk: null, runs_scanned: 0 });
      }
      return Promise.resolve({ events: [], total: 0 });
    });
  }

  it('a bare-array typical_ips renders the loud shape note, not silent tags', async () => {
    await mockDetailOverride('svc-jenkins', ['9.9.9.9']);
    renderEntities();
    await clickEntity('svc-jenkins');
    await waitFor(() => expect(screen.getByText('UNEXPECTED DATA SHAPE')).toBeInTheDocument());
    expect(screen.queryByText('9.9.9.9')).not.toBeInTheDocument();
  });

  it('a members-less typical_ips object renders the loud shape note', async () => {
    await mockDetailOverride('svc-jenkins', { last_seen: {} });
    renderEntities();
    await clickEntity('svc-jenkins');
    await waitFor(() => expect(screen.getByText('UNEXPECTED DATA SHAPE')).toBeInTheDocument());
  });

  it('a missing EWMA field renders the loud per-row shape note (I3)', async () => {
    const { apiFetch } = await import('../lib/api');
    (apiFetch as ReturnType<typeof vi.fn>).mockImplementation((url: string) => {
      if (url === '/api/entities/svc-jenkins') {
        const p = { ...(fixtures['user-machine'].payload as Record<string, unknown>) };
        delete (p as Record<string, unknown>).off_hours_ratio; // one field gone
        return Promise.resolve(p);
      }
      if (url.startsWith('/api/entities?')) return Promise.resolve(entitiesPage);
      if (url.includes('attribution')) {
        return Promise.resolve({ entity_id: 'x', anomalies: [], incidents: [], risk: null, runs_scanned: 0 });
      }
      return Promise.resolve({ events: [], total: 0 });
    });
    renderEntities();
    await clickEntity('svc-jenkins');
    // the malformed row is loud, and the healthy rows still render
    await waitFor(() => expect(screen.getByText('UNEXPECTED DATA SHAPE')).toBeInTheDocument());
    expect(screen.getByText('typical_event_count')).toBeInTheDocument();
    expect(screen.getByText('network_event_rate')).toBeInTheDocument();
  });
});

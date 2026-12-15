/**
 * Full-page smoke test: CryptoDashboardPage with every hook mocked.
 * Guards page assembly — the title, the loading state, and that a fully
 * loaded cluster state renders every section without a render-layer
 * crash — plus the detail tabs: their order on the page, their counts and
 * spinners, and switching between them. Component internals are covered in sections.test.tsx.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { CryptoDashboardState } from '@/models/types';

const clusterState: CryptoDashboardState = {
  components: [],
  certificates: [],
  nodePolicies: [],
  tlsReadiness: 'ready',
  mlKemReadiness: 'ready',
  mlDsaReadiness: 'not-ready',
  loaded: true,
};

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  // Renders nothing (the real component sets the browser tab title) so the
  // page title text appears exactly once in the rendered tree.
  DocumentTitle: () => null,
}));

vi.mock('@/hooks/useClusterCryptoConfig', () => ({
  useClusterCryptoConfig: () => clusterState,
}));

const probeState: { data: unknown; scanning: boolean } = {
  data: null,
  scanning: false,
};

vi.mock('@/hooks/useTlsProbe', () => ({
  useTlsProbe: () => ({
    data: probeState.data,
    scanning: probeState.scanning,
    error: undefined,
    rescan: vi.fn(),
  }),
}));

vi.mock('@/hooks/useFipsStatus', () => ({
  useFipsStatus: () => ({
    source: 'none',
    state: 'unknown',
    totalNodes: 0,
    reportingNodes: 0,
    enabledNodes: 0,
    mismatchedNodes: [],
    nodes: [],
  }),
}));

const rhosoState: { present: boolean; data: unknown } = {
  present: false,
  data: null,
};

vi.mock('@/hooks/useRhoso', () => ({
  useRhoso: () => ({
    data: rhosoState.data,
    present: rhosoState.present,
    scanning: false,
    error: undefined,
    rescan: vi.fn(),
  }),
}));

import CryptoDashboardPage from '../CryptoDashboardPage';

afterEach(cleanup);

describe('CryptoDashboardPage', () => {
  it('renders the title, banner, cards, and every section when loaded', () => {
    clusterState.loaded = true;
    render(<CryptoDashboardPage />);

    expect(screen.getByText('Cluster Cryptography')).toBeTruthy();
    // Posture banner rollup (empty state -> honest unknown)
    expect(screen.getByText('Quantum readiness unknown')).toBeTruthy();
    // Data-source legend line
    expect(screen.getByText(/Data sources: green/)).toBeTruthy();
    // Four status cards
    expect(screen.getByText('Key Exchange')).toBeTruthy();
    expect(screen.getByText('Certificate Signatures')).toBeTruthy();
    expect(screen.getByText('FIPS')).toBeTruthy();
    expect(screen.getByText('Operators')).toBeTruthy();
    // Sections
    expect(screen.getByText('Component Configuration')).toBeTruthy();
    expect(screen.getByText('Node Crypto Policy Distribution')).toBeTruthy();
    expect(
      screen.getByRole('tab', { name: /^Live TLS Liveness Scan/ }),
    ).toBeTruthy();
    expect(
      screen.getByRole('tab', { name: /^Certificate Inventory/ }),
    ).toBeTruthy();
    expect(screen.getByText('Recommendations')).toBeTruthy();
  });

  it('puts the tabs under the node crypto policy and recommendations after them', () => {
    render(<CryptoDashboardPage />);
    const follows = (a: Element, b: Element) =>
      Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

    const policy = screen.getByText('Node Crypto Policy Distribution');
    const tabs = screen.getByRole('tablist');
    const panel = screen.getByRole('tabpanel');
    const recommendations = screen.getByText('Recommendations');
    expect(follows(policy, tabs)).toBe(true);
    expect(follows(tabs, panel)).toBe(true);
    expect(follows(panel, recommendations)).toBe(true);
  });

  it('opens on the live scan and switches to the certificate inventory', () => {
    render(<CryptoDashboardPage />);
    const live = screen.getByRole('tab', { name: /^Live TLS Liveness Scan/ });
    const certs = screen.getByRole('tab', { name: /^Certificate Inventory/ });
    expect(live.getAttribute('aria-selected')).toBe('true');
    // Only the tab title so far; the card mounts on first selection.
    expect(screen.getAllByText('Certificate Inventory').length).toBe(1);

    fireEvent.click(certs);
    expect(certs.getAttribute('aria-selected')).toBe('true');
    expect(live.getAttribute('aria-selected')).toBe('false');
    expect(screen.getAllByText('Certificate Inventory').length).toBe(2);
  });

  it('shows no endpoint count before the first scan answer', () => {
    render(<CryptoDashboardPage />);
    expect(
      screen.getAllByRole('tab').map((t) => (t.textContent ?? '').trim()),
    ).toEqual(['Live TLS Liveness Scan', 'Certificate Inventory 0certificates']);
    expect(screen.queryByLabelText(/scan running/)).toBeNull();
  });

  it('shows the endpoint count, and a spinner while the scan runs', () => {
    probeState.data = {
      status: 'running',
      targetCount: 2,
      openssl: 'OpenSSL 3.5.0',
      results: ['a', 'b'].map((ns) => ({
        id: `service/${ns}/web:443`,
        kind: 'Service',
        namespace: ns,
        name: 'web',
        host: `web.${ns}.svc`,
        port: 443,
        verdict: 'modern-tls13',
        tls12Accepted: false,
        tls13Accepted: true,
      })),
    };
    probeState.scanning = true;
    render(<CryptoDashboardPage />);

    const live = screen.getByRole('tab', { name: /^Live TLS Liveness Scan/ });
    expect((live.textContent ?? '').trim()).toBe(
      'Live TLS Liveness Scan 2endpoints probed',
    );
    expect(
      screen.getByLabelText('Live TLS Liveness Scan: scan running'),
    ).toBeTruthy();
    probeState.data = null;
    probeState.scanning = false;
  });

  it('shows no OpenStack tab on a cluster without RHOSO', () => {
    rhosoState.present = false;
    rhosoState.data = { present: false, detection: 'absent' };
    render(<CryptoDashboardPage />);

    expect(screen.getAllByRole('tab').length).toBe(2);
    expect(screen.queryByText(/OpenStack \(RHOSO\) Cryptography/)).toBeNull();
  });

  it('shows no OpenStack tab while presence is unknown', () => {
    rhosoState.present = false;
    rhosoState.data = null;
    render(<CryptoDashboardPage />);

    expect(screen.queryByText(/OpenStack \(RHOSO\) Cryptography/)).toBeNull();
  });

  it('adds the OpenStack tab, last, when a control plane is present', () => {
    rhosoState.present = true;
    rhosoState.data = {
      present: true,
      detection: 'ok',
      controlPlanes: [],
      nodeSets: [],
      certificates: [],
      certificatesState: 'ok',
      scan: { status: 'idle', targetCount: 0, openssl: 'OpenSSL', results: [] },
    };
    render(<CryptoDashboardPage />);

    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((x) => (x.textContent ?? '').trim())).toEqual([
      'Live TLS Liveness Scan',
      'Certificate Inventory 0certificates',
      'OpenStack (RHOSO) Cryptography',
    ]);
    // The section mounts when its tab is opened.
    expect(screen.queryByText(/No OpenStack scan results yet/)).toBeNull();
    fireEvent.click(tabs[2]);
    expect(screen.getByText(/No OpenStack scan results yet/)).toBeTruthy();
    rhosoState.present = false;
    rhosoState.data = null;
  });

  it('shows the loading state before the cluster data arrives', () => {
    clusterState.loaded = false;
    render(<CryptoDashboardPage />);

    expect(
      screen.getByText('Loading cluster crypto configuration…'),
    ).toBeTruthy();
    // Sections must not render in the loading state
    expect(screen.queryByRole('tablist')).toBeNull();
    clusterState.loaded = true;
  });
});

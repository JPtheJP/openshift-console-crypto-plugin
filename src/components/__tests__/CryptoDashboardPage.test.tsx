/**
 * Full-page smoke test: CryptoDashboardPage with every hook mocked.
 * Guards page assembly — the title, the loading state, and that a fully
 * loaded cluster state renders all five sections without a render-layer
 * crash. Component internals are covered in sections.test.tsx.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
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

vi.mock('@/hooks/useTlsProbe', () => ({
  useTlsProbe: () => ({
    data: null,
    scanning: false,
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
    expect(screen.getByText('Certificate Inventory')).toBeTruthy();
    expect(screen.getByText('Live TLS Liveness Scan')).toBeTruthy();
    expect(screen.getByText('Recommendations')).toBeTruthy();
  });

  it('shows the loading state before the cluster data arrives', () => {
    clusterState.loaded = false;
    render(<CryptoDashboardPage />);

    expect(
      screen.getByText('Loading cluster crypto configuration…'),
    ).toBeTruthy();
    // Sections must not render in the loading state
    expect(screen.queryByText('Live TLS Liveness Scan')).toBeNull();
    clusterState.loaded = true;
  });
});

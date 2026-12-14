/**
 * Hook tests for useFipsStatus — the glue between the three inputs
 * (Node watch, by-name rendered-MachineConfig watches, the sidecar's
 * /probe/nodes) and the pure rollup. The SDK watches and fetch are
 * mocked; summarizeFips runs real.
 */

import type { Mock } from 'vitest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, renderHook, waitFor } from '@testing-library/react';

const CURRENT = 'machineconfiguration.openshift.io/currentConfig';

const store = {
  nodes: [] as unknown[],
  configs: {} as Record<string, unknown>,
  watched: [] as Array<Record<string, { name?: string }>>,
};

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  useK8sWatchResource: vi.fn(() => [store.nodes, true, undefined]),
  useK8sWatchResources: vi.fn((watches: Record<string, { name?: string }>) => {
    store.watched.push(watches);
    return store.configs;
  }),
}));

import { useFipsStatus } from '../useFipsStatus';

const node = (name: string, config?: string) => ({
  metadata: { name, annotations: config ? { [CURRENT]: config } : {} },
});

let fetchMock: Mock;

beforeEach(() => {
  store.nodes = [
    node('master-0', 'rendered-master-a'),
    node('worker-0', 'rendered-worker-b'),
    node('worker-1', 'rendered-worker-b'),
  ];
  store.configs = {
    'rendered-master-a': { data: { spec: { fips: true } }, loaded: true },
    'rendered-worker-b': { data: { spec: { fips: true } }, loaded: true },
  };
  store.watched = [];
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('useFipsStatus', () => {
  it('watches each distinct rendered config once, by name', async () => {
    fetchMock.mockRejectedValue(new Error('down'));
    renderHook(() => useFipsStatus());
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());

    const last = store.watched[store.watched.length - 1];
    expect(Object.keys(last)).toEqual(['rendered-master-a', 'rendered-worker-b']);
    expect(last['rendered-worker-b'].name).toBe('rendered-worker-b');
  });

  it('sidecar unavailable: configured fallback from MachineConfig', async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 404 });
    const { result } = renderHook(() => useFipsStatus());
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());

    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/plugins/crypto-dashboard/probe/nodes',
    );
    expect(result.current).toMatchObject({
      source: 'configured',
      state: 'enabled',
      reportingNodes: 3,
    });
  });

  it('agents reporting: observed headline, mismatch against MachineConfig', async () => {
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: () =>
        Promise.resolve({
          agentsFound: 3,
          collected: 1,
          nodes: [
            { nodeName: 'master-0', fipsEnabled: true, error: null },
            { nodeName: 'worker-0', fipsEnabled: true, error: null },
            { nodeName: 'worker-1', fipsEnabled: false, error: null },
          ],
        }),
    });
    const { result } = renderHook(() => useFipsStatus());
    await waitFor(() => expect(result.current.source).toBe('observed'));

    expect(result.current).toMatchObject({
      state: 'mixed',
      enabledNodes: 2,
      mismatchedNodes: ['worker-1'],
    });
  });

  it('spec.fips omitted means false; unreadable config means unknown', async () => {
    fetchMock.mockRejectedValue(new Error('down'));
    store.configs = {
      'rendered-master-a': { data: { spec: {} }, loaded: true },
      'rendered-worker-b': { data: undefined, loaded: true, loadError: 'forbidden' },
    };
    const { result } = renderHook(() => useFipsStatus());
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());

    expect(result.current).toMatchObject({
      source: 'configured',
      state: 'disabled',
      totalNodes: 3,
      reportingNodes: 1,
    });
  });

  it('transient fetch failure recovers on a later poll, not just at mount', async () => {
    // Sidecar mid-rollout: first poll 502s, the retry answers. Without
    // the retry the card would stay on the configured fallback until a
    // page reload — fetch would have been called exactly once.
    fetchMock
      .mockResolvedValueOnce({ ok: false, status: 502 })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: () =>
          Promise.resolve({
            agentsFound: 1,
            collected: 1,
            nodes: [{ nodeName: 'master-0', fipsEnabled: true, error: null }],
          }),
      });
    const { result } = renderHook(() => useFipsStatus(10));
    await waitFor(() => expect(result.current.source).toBe('observed'), {
      timeout: 2000,
    });
    // Without the retry loop the fetch would have run exactly once and
    // the source would have stayed on 'configured'.
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it('nothing readable: none/unknown, never disabled', async () => {
    fetchMock.mockRejectedValue(new Error('down'));
    store.nodes = [];
    store.configs = {};
    const { result } = renderHook(() => useFipsStatus());
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());

    expect(result.current).toMatchObject({ source: 'none', state: 'unknown' });
  });
});

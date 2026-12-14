/**
 * summarizeFips — the rollup rules behind the FIPS card. The invariants
 * worth pinning: observed beats configured, missing data is "unknown"
 * (never "disabled"), and a kernel/MachineConfig contradiction is
 * surfaced by node name.
 */

import { describe, expect, it } from 'vitest';
import type { NodeFipsStatus } from '@/models/types';
import { summarizeFips } from '../fips';

const nodes = [
  { name: 'master-0', currentConfig: 'rendered-master-a' },
  { name: 'worker-0', currentConfig: 'rendered-worker-b' },
  { name: 'worker-1', currentConfig: 'rendered-worker-b' },
];

const observed = (
  entries: Array<[string | null, boolean | null]>,
): NodeFipsStatus => ({
  agentsFound: entries.length,
  collected: 1,
  nodes: entries.map(([nodeName, fipsEnabled]) => ({
    nodeName,
    fipsEnabled,
    error: fipsEnabled === null ? 'agent unreachable' : null,
  })),
});

describe('summarizeFips', () => {
  it('no signal at all: source none, state unknown (not disabled)', () => {
    const s = summarizeFips(nodes, {}, null);
    expect(s.source).toBe('none');
    expect(s.state).toBe('unknown');
    expect(s.totalNodes).toBe(3);
    expect(s.reportingNodes).toBe(0);
  });

  it('every agent reports enabled: observed/enabled', () => {
    const s = summarizeFips(
      nodes,
      { 'rendered-master-a': true, 'rendered-worker-b': true },
      observed([['master-0', true], ['worker-0', true], ['worker-1', true]]),
    );
    expect(s).toMatchObject({
      source: 'observed',
      state: 'enabled',
      reportingNodes: 3,
      enabledNodes: 3,
      mismatchedNodes: [],
    });
  });

  it('every agent reports disabled: observed/disabled', () => {
    const s = summarizeFips(
      nodes,
      { 'rendered-master-a': false, 'rendered-worker-b': false },
      observed([['master-0', false], ['worker-0', false], ['worker-1', false]]),
    );
    expect(s).toMatchObject({ source: 'observed', state: 'disabled', enabledNodes: 0 });
  });

  it('agents not deployed: falls back to the MachineConfig value', () => {
    const s = summarizeFips(
      nodes,
      { 'rendered-master-a': true, 'rendered-worker-b': true },
      observed([]),
    );
    expect(s).toMatchObject({
      source: 'configured',
      state: 'enabled',
      reportingNodes: 3,
      enabledNodes: 3,
    });
  });

  it('configured fallback covers only nodes whose config was readable', () => {
    const s = summarizeFips(nodes, { 'rendered-master-a': false }, null);
    expect(s).toMatchObject({
      source: 'configured',
      state: 'disabled',
      totalNodes: 3,
      reportingNodes: 1,
    });
  });

  it('silent agents are not counted as disabled', () => {
    const s = summarizeFips(
      nodes,
      {},
      observed([['master-0', true], [null, null], ['worker-1', null]]),
    );
    expect(s).toMatchObject({
      source: 'observed',
      state: 'enabled',
      totalNodes: 3,
      reportingNodes: 1,
      enabledNodes: 1,
    });
  });

  it('mixed kernel flags: state mixed', () => {
    const s = summarizeFips(
      nodes,
      {},
      observed([['master-0', true], ['worker-0', false], ['worker-1', false]]),
    );
    expect(s).toMatchObject({ state: 'mixed', enabledNodes: 1, reportingNodes: 3 });
  });

  it('kernel flag contradicting the MachineConfig is named', () => {
    const s = summarizeFips(
      nodes,
      { 'rendered-master-a': true, 'rendered-worker-b': true },
      observed([['master-0', true], ['worker-0', false], ['worker-1', true]]),
    );
    expect(s.mismatchedNodes).toEqual(['worker-0']);
    expect(s.nodes.find((n) => n.nodeName === 'worker-0')).toEqual({
      nodeName: 'worker-0',
      observed: false,
      configured: true,
    });
  });

  it('a node reported by an agent but not listable still gets a row', () => {
    const s = summarizeFips([], {}, observed([['hosted-worker-0', true]]));
    expect(s).toMatchObject({
      source: 'observed',
      state: 'enabled',
      totalNodes: 1,
      reportingNodes: 1,
    });
    expect(s.nodes).toEqual([{ nodeName: 'hosted-worker-0', observed: true }]);
  });
});

/**
 * FIPS rollup — pure derivation, no React, no fetches.
 *
 * Two independent signals per node:
 *
 *   observed    the node kernel's own FIPS flag, read on the node by the
 *               node agent (ground truth for that node)
 *   configured  spec.fips of the rendered MachineConfig the node is
 *               running (what the cluster was installed to do)
 *
 * Observed wins the headline whenever at least one agent answered;
 * configured is the fallback when the agents are not deployed. A node
 * where the two disagree is surfaced, never averaged away. "Unknown" is
 * a first-class answer: missing data must not read as "not FIPS".
 */

import type { FipsSummary, NodeFipsRow, NodeFipsStatus } from '@/models/types';

/** Annotation the machine-config daemon sets to the node's rendered config. */
export const CURRENT_CONFIG_ANNOTATION =
  'machineconfiguration.openshift.io/currentConfig';

export interface FipsNodeInput {
  name: string;
  /** Rendered MachineConfig the node runs (currentConfig annotation). */
  currentConfig?: string;
}

function headline(enabled: number, total: number): FipsSummary['state'] {
  if (total === 0) return 'unknown';
  if (enabled === total) return 'enabled';
  if (enabled === 0) return 'disabled';
  return 'mixed';
}

export function summarizeFips(
  nodes: FipsNodeInput[],
  /** spec.fips by rendered MachineConfig name (absent = not readable). */
  configFips: Record<string, boolean | undefined>,
  observed: NodeFipsStatus | null,
): FipsSummary {
  const observedByNode = new Map<string, boolean>();
  for (const report of observed?.nodes ?? []) {
    if (report.nodeName && typeof report.fipsEnabled === 'boolean') {
      observedByNode.set(report.nodeName, report.fipsEnabled);
    }
  }

  // Row set: every Node object, plus any node an agent reported that the
  // viewer could not list (hosted control planes, restricted viewers).
  const names = new Set(nodes.map((n) => n.name));
  const rows: NodeFipsRow[] = nodes.map((n) => ({
    nodeName: n.name,
    observed: observedByNode.get(n.name),
    configured: n.currentConfig ? configFips[n.currentConfig] : undefined,
  }));
  for (const [name, value] of observedByNode) {
    if (!names.has(name)) rows.push({ nodeName: name, observed: value });
  }
  rows.sort((a, b) => a.nodeName.localeCompare(b.nodeName));

  const observedRows = rows.filter((r) => r.observed !== undefined);
  const configuredRows = rows.filter((r) => r.configured !== undefined);
  const mismatchedNodes = rows
    .filter(
      (r) =>
        r.observed !== undefined &&
        r.configured !== undefined &&
        r.observed !== r.configured,
    )
    .map((r) => r.nodeName);

  let source: FipsSummary['source'] = 'none';
  let covered: NodeFipsRow[] = [];
  let enabledNodes = 0;
  if (observedRows.length > 0) {
    source = 'observed';
    covered = observedRows;
    enabledNodes = observedRows.filter((r) => r.observed).length;
  } else if (configuredRows.length > 0) {
    source = 'configured';
    covered = configuredRows;
    enabledNodes = configuredRows.filter((r) => r.configured).length;
  }

  return {
    source,
    state: headline(enabledNodes, covered.length),
    totalNodes: rows.length,
    reportingNodes: covered.length,
    enabledNodes,
    mismatchedNodes,
    nodes: rows,
  };
}

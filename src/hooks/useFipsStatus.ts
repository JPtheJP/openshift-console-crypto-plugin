/**
 * Hook: cluster FIPS mode from two independent signals.
 *
 *   observed    GET /api/plugins/crypto-dashboard/probe/nodes — the
 *               sidecar's collection of each node agent's kernel FIPS
 *               flag. Empty when the optional node-agent DaemonSet is
 *               not deployed.
 *   configured  spec.fips of the rendered MachineConfig each node runs,
 *               read with the viewer's own RBAC. Only the rendered
 *               configs nodes actually point at are watched (by name),
 *               not the whole MachineConfig list.
 *
 * Neither signal is required: a failed fetch or a viewer who may not
 * read MachineConfigs degrades to the other signal, and to an honest
 * "unknown" when both are missing. The observed signal is polled (the
 * sidecar caches its answer for 30 s) so a transient failure — the
 * sidecar mid-rollout when the page loads — heals on a later tick
 * instead of pinning the card to the fallback for the page lifetime.
 * Derivation lives in utils/fips.ts.
 */

import { useEffect, useMemo, useState } from 'react';
import {
  useK8sWatchResource,
  useK8sWatchResources,
} from '@openshift-console/dynamic-plugin-sdk';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { FipsSummary, NodeFipsStatus } from '@/models/types';
import { MachineConfigModel, NodeModel } from '@/models/resources';
import { CURRENT_CONFIG_ANNOTATION, summarizeFips } from '@/utils/fips';

const NODES_URL = '/api/plugins/crypto-dashboard/probe/nodes';

/** Matches the sidecar's /nodes cache window. */
export const NODES_POLL_MS = 30_000;

interface MachineConfigResource extends K8sResourceCommon {
  spec?: { fips?: boolean };
}

export function useFipsStatus(pollMs: number = NODES_POLL_MS): FipsSummary {
  const [nodes] = useK8sWatchResource<K8sResourceCommon[]>({
    groupVersionKind: {
      group: undefined, // core API — no group
      version: NodeModel.apiVersion,
      kind: NodeModel.kind,
    },
    isList: true,
  });

  const nodeInputs = useMemo(
    () =>
      (Array.isArray(nodes) ? nodes : []).map((n) => ({
        name: n.metadata?.name ?? 'unknown',
        currentConfig: n.metadata?.annotations?.[CURRENT_CONFIG_ANNOTATION],
      })),
    [nodes],
  );

  // One by-name watch per distinct rendered config (typically one per pool).
  const configNames = useMemo(
    () =>
      Array.from(
        new Set(
          nodeInputs
            .map((n) => n.currentConfig)
            .filter((c): c is string => Boolean(c)),
        ),
      ).sort(),
    [nodeInputs],
  );
  const configWatches = useMemo(
    () =>
      Object.fromEntries(
        configNames.map((name) => [
          name,
          {
            groupVersionKind: {
              group: MachineConfigModel.apiGroup,
              version: MachineConfigModel.apiVersion,
              kind: MachineConfigModel.kind,
            },
            name,
          },
        ]),
      ),
    [configNames],
  );
  const configs = useK8sWatchResources<Record<string, MachineConfigResource>>(
    configWatches,
  );

  const [observed, setObserved] = useState<NodeFipsStatus | null>(null);
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const resp = await fetch(NODES_URL, {
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const json = (await resp.json()) as NodeFipsStatus;
        // A failed later fetch keeps the last good answer; a good answer
        // replaces whatever came before (including an agent rollout).
        if (!cancelled && Array.isArray(json?.nodes)) setObserved(json);
      } catch {
        // Older sidecar image or sidecar still starting: keep the last
        // answer (or none) and try again on the next tick — a transient
        // failure at mount must not pin the card for the page lifetime.
      } finally {
        if (!cancelled) timer = setTimeout(poll, pollMs);
      }
    };
    poll();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [pollMs]);

  return useMemo(() => {
    const configFips: Record<string, boolean | undefined> = {};
    for (const name of configNames) {
      const entry = configs?.[name];
      if (entry?.loaded && !entry.loadError && entry.data) {
        // spec.fips is omitted when false.
        configFips[name] = entry.data.spec?.fips === true;
      }
    }
    return summarizeFips(nodeInputs, configFips, observed);
  }, [nodeInputs, configNames, configs, observed]);
}

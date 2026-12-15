/**
 * Hook: RHOSO (OpenStack on OpenShift) crypto view from the prober sidecar.
 *
 *   GET /api/plugins/crypto-dashboard/probe/rhoso          state (the
 *       sidecar starts its first RHOSO scan by itself)
 *   GET /api/plugins/crypto-dashboard/probe/rhoso/refresh  request a rescan
 *
 * The rescan trigger is a PATH, not a query string: the console's plugin
 * proxy drops query strings on some releases, which would turn a
 * `?refresh=1` button into a no-op.
 *
 * `present` is true only when the sidecar reports an existing
 * OpenStackControlPlane. Anything else — not installed, the sidecar
 * cannot tell, an older sidecar image without the endpoint (404), a
 * failed fetch — leaves it false, so the page simply shows no RHOSO
 * section. The hook keeps polling slowly, so the section appears on its
 * own once a control plane exists.
 */

import { useCallback, useEffect, useState } from 'react';
import type { RhosoStatus } from '@/models/types';

const RHOSO_URL = '/api/plugins/crypto-dashboard/probe/rhoso';
/** While a scan runs. */
export const RHOSO_SCAN_POLL_MS = 2500;
/** Between scans, and while RHOSO is absent. */
export const RHOSO_IDLE_POLL_MS = 60_000;

export interface RhosoHookState {
  data: RhosoStatus | null;
  present: boolean;
  scanning: boolean;
  error?: string;
  rescan: () => void;
}

export function useRhoso(
  scanPollMs: number = RHOSO_SCAN_POLL_MS,
  idlePollMs: number = RHOSO_IDLE_POLL_MS,
): RhosoHookState {
  const [data, setData] = useState<RhosoStatus | null>(null);
  const [error, setError] = useState<string | undefined>();
  const [requested, setRequested] = useState(false);
  const [request, setRequest] = useState<{ tick: number; refresh: boolean }>({
    tick: 0,
    refresh: false,
  });

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;

    const poll = async (refresh: boolean) => {
      let delay = idlePollMs;
      try {
        const resp = await fetch(refresh ? `${RHOSO_URL}/refresh` : RHOSO_URL, {
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const json = (await resp.json()) as RhosoStatus;
        if (cancelled) return;
        setData(json);
        setError(undefined);
        if (json?.scan?.status === 'running') delay = scanPollMs;
      } catch (e) {
        if (cancelled) return;
        // Keep the last good answer: a sidecar restart must not make the
        // section vanish and reappear.
        setError(`OpenStack scanner unavailable (${String(e)})`);
      } finally {
        if (!cancelled) {
          setRequested(false);
          timer = setTimeout(() => poll(false), delay);
        }
      }
    };
    poll(request.refresh);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [request, scanPollMs, idlePollMs]);

  const rescan = useCallback(() => {
    setRequested(true);
    setRequest((r) => ({ tick: r.tick + 1, refresh: true }));
  }, []);

  return {
    data,
    present: data?.present === true,
    scanning: requested || data?.scan?.status === 'running',
    error,
    rescan,
  };
}

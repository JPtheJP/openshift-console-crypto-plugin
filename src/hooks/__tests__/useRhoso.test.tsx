/**
 * Hook tests for useRhoso — presence gating, the path-based rescan
 * trigger, and polling cadence. fetch is mocked.
 */

import type { Mock } from 'vitest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { useRhoso } from '../useRhoso';

const URL = '/api/plugins/crypto-dashboard/probe/rhoso';

const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body });
const scan = (status: string) => ({
  status,
  targetCount: 0,
  openssl: 'OpenSSL',
  results: [],
});
const presentBody = (status = 'complete') => ({
  present: true,
  detection: 'ok',
  controlPlanes: [],
  nodeSets: [],
  certificates: [],
  certificatesState: 'ok',
  scan: scan(status),
});

let fetchMock: Mock;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('useRhoso', () => {
  it('is not present before the sidecar answers', () => {
    fetchMock.mockReturnValue(new Promise(() => undefined));
    const { result } = renderHook(() => useRhoso());
    expect(result.current.present).toBe(false);
    expect(result.current.data).toBeNull();
  });

  it('first request is a plain GET (the sidecar self-starts its scan)', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    renderHook(() => useRhoso());
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(fetchMock.mock.calls[0][0]).toBe(URL);
  });

  it('is present when a control plane is reported', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    const { result } = renderHook(() => useRhoso());
    await waitFor(() => expect(result.current.present).toBe(true));
    expect(result.current.scanning).toBe(false);
  });

  it('is not present when RHOSO is not installed', async () => {
    fetchMock.mockResolvedValue(ok({ present: false, detection: 'absent' }));
    const { result } = renderHook(() => useRhoso());
    await waitFor(() => expect(result.current.data).not.toBeNull());
    expect(result.current.present).toBe(false);
  });

  it('is not present when the sidecar cannot tell (present: null)', async () => {
    fetchMock.mockResolvedValue(ok({ present: null, detection: 'denied' }));
    const { result } = renderHook(() => useRhoso());
    await waitFor(() => expect(result.current.data).not.toBeNull());
    expect(result.current.present).toBe(false);
  });

  it('is not present with an older sidecar that has no /rhoso (404)', async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 404, json: async () => ({}) });
    const { result } = renderHook(() => useRhoso());
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.present).toBe(false);
  });

  it('rescan uses the /refresh path, never a query string', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    const { result } = renderHook(() => useRhoso());
    await waitFor(() => expect(result.current.present).toBe(true));

    fetchMock.mockResolvedValue(ok(presentBody('running')));
    act(() => result.current.rescan());
    await waitFor(() => expect(fetchMock.mock.calls.length).toBe(2));
    expect(fetchMock.mock.calls[1][0]).toBe(`${URL}/refresh`);
    expect(String(fetchMock.mock.calls[1][0])).not.toContain('?');
    await waitFor(() => expect(result.current.scanning).toBe(true));
  });

  it('polls quickly while a scan runs, with plain GETs', async () => {
    fetchMock
      .mockResolvedValueOnce(ok(presentBody('running')))
      .mockResolvedValue(ok(presentBody('complete')));
    const { result } = renderHook(() => useRhoso(10, 60_000));
    await waitFor(() => expect(fetchMock.mock.calls.length).toBe(2));
    expect(fetchMock.mock.calls[1][0]).toBe(URL);
    await waitFor(() => expect(result.current.scanning).toBe(false));
  });

  it('keeps the last good answer when a later poll fails', async () => {
    fetchMock
      .mockResolvedValueOnce(ok(presentBody('running')))
      .mockRejectedValue(new Error('down'));
    const { result } = renderHook(() => useRhoso(10, 60_000));
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.present).toBe(true);
  });

  it('keeps checking while RHOSO is absent, so it appears when installed', async () => {
    fetchMock
      .mockResolvedValueOnce(ok({ present: false, detection: 'absent' }))
      .mockResolvedValue(ok(presentBody()));
    const { result } = renderHook(() => useRhoso(10, 10));
    await waitFor(() => expect(result.current.present).toBe(true));
  });
});

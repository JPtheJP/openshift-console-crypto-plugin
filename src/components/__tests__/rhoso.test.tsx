/**
 * Render tests for the RHOSO section.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { RhosoEndpoint, RhosoStatus } from '@/models/types';
import { RhosoSection } from '../Rhoso/RhosoSection';

afterEach(cleanup);

const NOW = Date.UTC(2026, 11, 15);

const endpoint = (over: Partial<RhosoEndpoint>): RhosoEndpoint => ({
  id: `rhoso/openstack/${over.name}:${over.port}`,
  namespace: 'openstack',
  name: 'svc',
  host: 'svc.openstack.svc',
  port: 1,
  component: 'Keystone',
  role: 'api',
  protocol: 'HTTP API',
  declared: true,
  verdict: 'legacy-tls12',
  unreachableReason: null,
  tls12Accepted: true,
  tls13Accepted: true,
  tls12Cipher: 'ECDHE-RSA-AES256-GCM-SHA384',
  tls13Cipher: 'TLS_AES_256_GCM_SHA384',
  keyExchange: 'X25519',
  negotiatedGroup: null,
  certKey: 'RSA 2048',
  certSignature: 'sha384WithRSAEncryption',
  certNotAfter: Date.UTC(2030, 10, 26) / 1000,
  certIssuer: 'CN=rootca-internal',
  error: null,
  ...over,
});

const data = (results: RhosoEndpoint[], over: Partial<RhosoStatus> = {}): RhosoStatus => ({
  present: true,
  detection: 'ok',
  controlPlanes: [
    {
      namespace: 'openstack',
      name: 'openstack-control-plane',
      ready: true,
      version: '18.0.22',
      ingressTls: true,
      podLevelTls: true,
      enabledServices: ['keystone'],
      certificateAuthorities: [{ name: 'rootca-internal', expires: '2035-11-25T15:38:34Z' }],
    },
  ],
  nodeSets: [
    { namespace: 'openstack', name: 'edpm', ready: true, tlsEnabled: true, nodeCount: 1 },
  ],
  certificates: [
    {
      namespace: 'openstack',
      name: 'keystone-internal-svc',
      issuer: 'rootca-internal',
      isCA: false,
      keyAlgorithm: 'RSA',
      keySize: 2048,
      keyDefaulted: true,
      notAfter: '2030-11-26T15:40:03Z',
      ready: true,
    },
  ],
  certificatesState: 'ok',
  scan: {
    status: 'complete',
    finished: NOW / 1000,
    targetCount: results.length,
    openssl: 'OpenSSL 3.5',
    results,
  },
  ...over,
});

const results = [
  endpoint({ name: 'keystone-internal', port: 5000 }),
  endpoint({
    name: 'openstack-galera',
    port: 4567,
    component: 'Galera',
    role: 'replication',
    protocol: 'Galera replication',
    declared: false,
    tls12Cipher: 'AES128-SHA256',
  }),
  endpoint({
    name: 'memcached',
    port: 11211,
    component: 'Memcached',
    role: 'cache',
    protocol: 'memcached',
    verdict: 'not-tls',
    tls12Accepted: false,
    tls13Accepted: false,
    tls12Cipher: null,
    tls13Cipher: null,
    keyExchange: null,
    certKey: null,
    certSignature: null,
    certIssuer: null,
    certNotAfter: null,
  }),
];

describe('RHOSO section', () => {
  it('shows the control plane settings, summary and every port', () => {
    render(<RhosoSection data={data(results)} scanning={false} rescan={vi.fn()} nowMs={NOW} />);

    expect(screen.getByText(/OpenStack \(RHOSO\) Cryptography/)).toBeTruthy();
    expect(screen.getByText(/openstack\/openstack-control-plane — 18.0.22/)).toBeTruthy();
    expect(screen.getByText(/rootca-internal \(to 2035-11-25\)/)).toBeTruthy();
    expect(
      screen.getByText(/3 ports probed — 2 encrypted, 1 without TLS, 2 accepting TLS 1.2, 0 negotiating ML-KEM, 0 unreachable/),
    ).toBeTruthy();
    expect(screen.getByText('keystone-internal:5000')).toBeTruthy();
    expect(screen.getByText('memcached:11211')).toBeTruthy();
    expect(screen.getByText('No TLS')).toBeTruthy();
    expect(screen.getAllByText('TLS 1.3, accepts 1.2').length).toBe(2);
  });

  it('marks a weak TLS 1.2 cipher and an undeclared port', () => {
    render(<RhosoSection data={data(results)} scanning={false} rescan={vi.fn()} nowMs={NOW} />);

    expect(screen.getByText('no forward secrecy, CBC mode')).toBeTruthy();
    expect(screen.getByText('not declared by the Service')).toBeTruthy();
  });

  it('shows the served certificate with issuer and expiry', () => {
    render(
      <RhosoSection data={data([results[0]])} scanning={false} rescan={vi.fn()} nowMs={NOW} />,
    );

    expect(screen.getByText(/RSA 2048, sha384WithRSAEncryption/)).toBeTruthy();
    expect(screen.getByText(/CN=rootca-internal — expires 2030-11-26 \(1442 d\)/)).toBeTruthy();
  });

  it('lists findings, plaintext service ports first', () => {
    render(<RhosoSection data={data(results)} scanning={false} rescan={vi.fn()} nowMs={NOW} />);

    expect(screen.getByText('1 service port(s) answer without TLS')).toBeTruthy();
    expect(screen.getByText('1 port(s) choose a weak TLS 1.2 cipher')).toBeTruthy();
    expect(
      screen.getByText('No OpenStack port negotiates a post-quantum key exchange'),
    ).toBeTruthy();
    expect(screen.getByText('Dataplane nodes are not probed')).toBeTruthy();
  });

  it('says the dataplane value is configured, not observed', () => {
    render(<RhosoSection data={data(results)} scanning={false} rescan={vi.fn()} nowMs={NOW} />);
    expect(screen.getByText(/configured\s+value, nodes not probed/)).toBeTruthy();
  });

  it('summarizes the cert-manager certificates', () => {
    render(<RhosoSection data={data(results)} scanning={false} rescan={vi.fn()} nowMs={NOW} />);
    expect(
      screen.getByText(/1 cert-manager certificates \(0\s+authorities\): 1 × RSA 2048/),
    ).toBeTruthy();
  });

  it('shows the unreachable reason', () => {
    render(
      <RhosoSection
        data={data([
          endpoint({
            name: 'gone',
            port: 9,
            verdict: 'unreachable',
            unreachableReason: 'filtered',
            tls12Accepted: false,
            tls13Accepted: false,
            tls12Cipher: null,
            tls13Cipher: null,
            certKey: null,
          }),
        ])}
        scanning={false}
        rescan={vi.fn()}
        nowMs={NOW}
      />,
    );
    expect(screen.getByText('Unreachable (filtered)')).toBeTruthy();
  });

  it('rescan button calls back, and is disabled while scanning', () => {
    const rescan = vi.fn();
    const { rerender } = render(
      <RhosoSection data={data(results)} scanning={false} rescan={rescan} nowMs={NOW} />,
    );
    fireEvent.click(screen.getByText('Rescan OpenStack'));
    expect(rescan).toHaveBeenCalledTimes(1);

    rerender(<RhosoSection data={data(results)} scanning rescan={rescan} nowMs={NOW} />);
    expect(screen.getByText('Scanning…').closest('button')?.disabled).toBe(true);
  });

  it('shows a spinner during the first scan and a hint when there is none', () => {
    const empty = data([], {
      scan: { status: 'running', targetCount: 49, openssl: 'x', results: [] },
    });
    const { rerender } = render(
      <RhosoSection data={empty} scanning rescan={vi.fn()} nowMs={NOW} />,
    );
    expect(screen.getByText(/Scanning 49 OpenStack ports…/)).toBeTruthy();

    rerender(
      <RhosoSection
        data={data([], { scan: { status: 'idle', targetCount: 0, openssl: 'x', results: [] } })}
        scanning={false}
        rescan={vi.fn()}
        nowMs={NOW}
      />,
    );
    expect(screen.getByText(/No OpenStack scan results yet/)).toBeTruthy();
  });

  it('says when certificate objects could not be listed', () => {
    render(
      <RhosoSection
        data={data(results, { certificates: [], certificatesState: 'denied' })}
        scanning={false}
        rescan={vi.fn()}
        nowMs={NOW}
      />,
    );
    expect(screen.getByText(/Certificate objects could not be listed \(denied\)/)).toBeTruthy();
  });
});

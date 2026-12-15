/**
 * Pure derivations of the RHOSO section: cipher weaknesses, rollups,
 * certificate summary and findings.
 */

import { describe, expect, it } from 'vitest';
import type { RhosoCertificate, RhosoEndpoint, RhosoStatus } from '@/models/types';
import {
  deriveRhosoFindings,
  orderRhosoEndpoints,
  rollupByComponent,
  summarizeRhoso,
  summarizeRhosoCertificates,
  tls12CipherWeaknesses,
} from '../rhoso';

const NOW = Date.UTC(2026, 11, 15);

export const endpoint = (over: Partial<RhosoEndpoint>): RhosoEndpoint => ({
  id: `rhoso/openstack/${over.name ?? 'svc'}:${over.port ?? 1}`,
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
  certNotAfter: null,
  certIssuer: 'CN=rootca-internal',
  error: null,
  ...over,
});

const plain = (over: Partial<RhosoEndpoint>): RhosoEndpoint =>
  endpoint({
    verdict: 'not-tls',
    tls12Accepted: false,
    tls13Accepted: false,
    tls12Cipher: null,
    tls13Cipher: null,
    keyExchange: null,
    certKey: null,
    certSignature: null,
    certIssuer: null,
    ...over,
  });

const cert = (over: Partial<RhosoCertificate>): RhosoCertificate => ({
  namespace: 'openstack',
  name: 'c',
  issuer: 'rootca-internal',
  isCA: false,
  keyAlgorithm: 'RSA',
  keySize: 2048,
  keyDefaulted: true,
  duration: '43800h0m0s',
  notAfter: '2030-11-26T15:40:03Z',
  ready: true,
  ...over,
});

const status = (over: Partial<RhosoStatus>): RhosoStatus => ({
  present: true,
  detection: 'ok',
  controlPlanes: [],
  nodeSets: [],
  certificates: [],
  certificatesState: 'ok',
  scan: { status: 'complete', targetCount: 0, openssl: 'OpenSSL 3.5', results: [] },
  ...over,
});

const withResults = (results: RhosoEndpoint[], over: Partial<RhosoStatus> = {}) =>
  status({
    scan: { status: 'complete', targetCount: results.length, openssl: 'x', results },
    ...over,
  });

describe('tls12CipherWeaknesses', () => {
  it('accepts an ECDHE AEAD suite', () => {
    expect(tls12CipherWeaknesses('ECDHE-RSA-AES256-GCM-SHA384')).toEqual([]);
    expect(tls12CipherWeaknesses('ECDHE-RSA-CHACHA20-POLY1305')).toEqual([]);
  });

  it('flags static RSA key exchange and CBC', () => {
    expect(tls12CipherWeaknesses('AES128-SHA256')).toEqual([
      'no forward secrecy',
      'CBC mode',
    ]);
    expect(tls12CipherWeaknesses('AES256-GCM-SHA384')).toEqual(['no forward secrecy']);
    expect(tls12CipherWeaknesses('ECDHE-RSA-AES128-SHA256')).toEqual(['CBC mode']);
  });

  it('has nothing to say without a cipher', () => {
    expect(tls12CipherWeaknesses(null)).toEqual([]);
  });
});

describe('summaries', () => {
  const results = [
    endpoint({ name: 'keystone-internal', port: 5000 }),
    endpoint({
      name: 'nova-novncproxy',
      port: 6080,
      component: 'Nova',
      verdict: 'modern-tls13',
      tls12Accepted: false,
      tls12Cipher: null,
    }),
    endpoint({
      name: 'future',
      port: 1,
      component: 'Nova',
      verdict: 'pq-ready',
      tls12Accepted: false,
      tls12Cipher: null,
      negotiatedGroup: 'X25519MLKEM768',
    }),
    plain({ name: 'memcached', port: 11211, component: 'Memcached', role: 'cache' }),
    endpoint({
      name: 'gone',
      port: 9,
      component: 'Memcached',
      verdict: 'unreachable',
      unreachableReason: 'refused',
      tls12Accepted: false,
      tls13Accepted: false,
      tls12Cipher: null,
      tls13Cipher: null,
    }),
    endpoint({
      name: 'openstack-galera',
      port: 4567,
      component: 'Galera',
      tls12Cipher: 'AES128-SHA256',
    }),
  ];

  it('counts each state once', () => {
    expect(summarizeRhoso(results)).toEqual({
      total: 6,
      encrypted: 4,
      plaintext: 1,
      acceptsTls12: 2,
      tls13Only: 2,
      pqReady: 1,
      unreachable: 1,
      weakTls12Cipher: 1,
    });
  });

  it('rolls up per component, alphabetically', () => {
    const rollup = rollupByComponent(results);
    expect(rollup.map((r) => r.component)).toEqual([
      'Galera',
      'Keystone',
      'Memcached',
      'Nova',
    ]);
    expect(rollup.find((r) => r.component === 'Nova')).toMatchObject({
      endpoints: 2,
      encrypted: 2,
      acceptsTls12: 0,
      pqReady: 1,
    });
    expect(rollup.find((r) => r.component === 'Memcached')).toMatchObject({
      endpoints: 2,
      plaintext: 1,
      unreachable: 1,
    });
  });

  it('orders by component, then plaintext first', () => {
    const ordered = orderRhosoEndpoints(results);
    expect(ordered.map((e) => e.name)).toEqual([
      'openstack-galera',
      'keystone-internal',
      'memcached',
      'gone',
      'nova-novncproxy',
      'future',
    ]);
  });
});

describe('summarizeRhosoCertificates', () => {
  it('summarizes keys, authorities, defaults and the nearest expiry', () => {
    const summary = summarizeRhosoCertificates(
      [
        cert({ name: 'a' }),
        cert({ name: 'b', notAfter: '2027-01-14T00:00:00Z' }),
        cert({ name: 'ca', isCA: true, keySize: 3072, keyDefaulted: false }),
        cert({ name: 'nodate', notAfter: null }),
      ],
      NOW,
    );
    expect(summary.total).toBe(4);
    expect(summary.authorities).toBe(1);
    expect(summary.byKey).toEqual([
      { key: 'RSA 2048', count: 3 },
      { key: 'RSA 3072', count: 1 },
    ]);
    expect(summary.defaultedLeafKeys).toBe(3);
    expect(summary.postQuantum).toBe(0);
    expect(summary.soonest).toEqual({ name: 'b', daysRemaining: 30 });
  });

  it('has no nearest expiry without dates', () => {
    expect(summarizeRhosoCertificates([], NOW).soonest).toBeUndefined();
  });
});

describe('deriveRhosoFindings', () => {
  const ids = (s: RhosoStatus) => deriveRhosoFindings(s, NOW).map((f) => f.id);

  it('reports nothing for an empty answer', () => {
    expect(ids(status({}))).toEqual([]);
  });

  it('separates plaintext service ports from plaintext metrics ports', () => {
    const findings = deriveRhosoFindings(
      withResults([
        plain({ name: 'memcached', port: 11211, role: 'cache' }),
        plain({ name: 'ovn-northd-0', port: 1981, role: 'metrics' }),
      ]),
      NOW,
    );
    expect(findings.map((f) => [f.id, f.severity])).toEqual([
      ['plaintext-data', 'danger'],
      ['plaintext-other', 'warning'],
    ]);
    expect(findings[0].detail).toContain('memcached:11211');
    expect(findings[1].detail).toContain('ovn-northd-0:1981');
  });

  it('reports TLS 1.2 acceptance, missing ML-KEM and weak ciphers', () => {
    const findings = deriveRhosoFindings(
      withResults([
        endpoint({ name: 'keystone-internal', port: 5000 }),
        endpoint({ name: 'openstack-galera', port: 4567, tls12Cipher: 'AES128-SHA256' }),
      ]),
      NOW,
    );
    expect(findings.map((f) => f.id)).toEqual([
      'weak-tls12-cipher',
      'tls12-accepted',
      'no-ml-kem',
    ]);
    expect(findings[0].detail).toContain('openstack-galera:4567');
    expect(findings[0].detail).toContain('no forward secrecy, CBC mode');
    expect(findings[1].title).toBe('2 of 2 encrypted ports still accept TLS 1.2');
    expect(findings[2].title).toBe(
      'No OpenStack port negotiates a post-quantum key exchange',
    );
  });

  it('stays quiet about key exchange when every port is post-quantum', () => {
    expect(
      ids(
        withResults([
          endpoint({
            verdict: 'pq-ready',
            tls12Accepted: false,
            tls12Cipher: null,
            negotiatedGroup: 'X25519MLKEM768',
          }),
        ]),
      ),
    ).toEqual([]);
  });

  it('reports disabled TLS settings first, and only explicit false', () => {
    const cp = {
      namespace: 'openstack',
      name: 'cp',
      ready: true,
      enabledServices: [],
      certificateAuthorities: [],
    };
    expect(
      ids(
        status({
          controlPlanes: [{ ...cp, ingressTls: false, podLevelTls: false }],
          nodeSets: [
            { namespace: 'openstack', name: 'edpm', ready: true, tlsEnabled: false, nodeCount: 2 },
          ],
        }),
      ),
    ).toEqual([
      'pod-tls-openstack-cp',
      'ingress-tls-openstack-cp',
      'dataplane-tls-openstack-edpm',
      'dataplane-not-probed',
    ]);
    expect(
      ids(status({ controlPlanes: [{ ...cp, ingressTls: null, podLevelTls: true }] })),
    ).toEqual([]);
  });

  it('reports certificate facts and a near expiry', () => {
    const findings = deriveRhosoFindings(
      status({ certificates: [cert({ name: 'soon', notAfter: '2026-12-25T00:00:00Z' })] }),
      NOW,
    );
    expect(findings.map((f) => [f.id, f.severity])).toEqual([
      ['cert-expiry', 'danger'],
      ['default-leaf-key', 'info'],
      ['classical-signatures', 'info'],
    ]);
    expect(findings[0].title).toBe('Certificate soon expires in 10 day(s)');
  });

  it('does not warn about a far expiry', () => {
    expect(ids(status({ certificates: [cert({ keyDefaulted: false })] }))).toEqual([
      'classical-signatures',
    ]);
  });
});

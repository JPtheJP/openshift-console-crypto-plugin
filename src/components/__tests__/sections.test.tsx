/**
 * Component render tests — the largest previously-untested surface.
 * These assert the HUMAN-VISIBLE outputs: badge text, banner titles,
 * count sentences, and reasoning notes. Wire-level data is already
 * pinned by the hook tests; what these guard against is the silent
 * render-layer break (renamed prop, badge mapping drift, count computed
 * from the wrong field) that typechecking cannot catch.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type {
  CertificateInfo,
  ComponentCryptoStatus,
  FipsSummary,
  NodeCryptoPolicy,
  TlsProbeStatus,
  TlsProbeTarget,
} from '@/models/types';
import { DATA_SOURCE_PALETTE, DataSourceTag } from '../DataSourceTag';
import { PostureBanner } from '../PostureBanner';
import { KeyExchangeCard } from '../StatusCards/KeyExchangeCard';
import { SignatureCard } from '../StatusCards/SignatureCard';
import { FipsCard } from '../StatusCards/FipsCard';
import { OperatorsCard } from '../StatusCards/OperatorsCard';
import { ComponentTable } from '../ComponentTable/ComponentTable';
import { CryptoPolicySection } from '../CryptoPolicy/CryptoPolicySection';
import { CertificateInventory } from '../Certificates/CertificateInventory';
import { LiveProbeSection } from '../LiveProbe/LiveProbeSection';
import { Recommendations } from '../Recommendations/Recommendations';
import type { Recommendation } from '@/utils/recommendations';

const DAY = 24 * 60 * 60 * 1000;
// The component snapshots Date.now() again a few milliseconds after
// fixture creation; the +0.5-day cushion keeps the whole-day floor
// stable — without it, "10d left" flips to "9d left" whenever a
// millisecond elapses between the two Date.now() calls (observed
// flake: passed 4 runs, failed the 5th).
const at = (days: number) => new Date(Date.now() + (days + 0.5) * DAY).toISOString();

const component = (over: Partial<ComponentCryptoStatus> = {}): ComponentCryptoStatus => ({
  name: 'x',
  component: 'apiserver',
  tlsMinVersion: 'TLS1.3',
  tlsMaxVersion: 'TLS1.3',
  cipherSuites: [],
  mlKemAvailable: false,
  mlKemEnabled: false,
  mlDsaAvailable: false,
  mlDsaEnabled: false,
  pqReadiness: 'unknown',
  ...over,
});

const fipsSummary = (over: Partial<FipsSummary> = {}): FipsSummary => ({
  source: 'none',
  state: 'unknown',
  totalNodes: 0,
  reportingNodes: 0,
  enabledNodes: 0,
  mismatchedNodes: [],
  nodes: [],
  ...over,
});

const certificate = (over: Partial<CertificateInfo> = {}): CertificateInfo => ({
  secretRef: { namespace: 'openshift-config', name: 's' },
  subject: 'CN=fresh',
  issuer: 'CN=ca',
  signatureAlgorithm: 'ECDSA',
  signatureAlgorithmOid: '',
  publicKeyAlgorithm: 'ECDSA',
  notBefore: at(-100),
  notAfter: at(400),
  isPqSignature: false,
  isPqKeyAlgorithm: false,
  ...over,
});

const nodePolicy = (over: Partial<NodeCryptoPolicy> = {}): NodeCryptoPolicy => ({
  nodeName: 'node-1',
  policyLevel: 'DEFAULT (assumed)',
  roles: ['master', 'worker'],
  pqKemStatus: 'yes',
  pqKemReason: 'RHCOS 9.8 ships OpenSSL 3.5+; DEFAULT policy enables ML-KEM hybrid TLS 1.3 groups',
  pqEnabled: true,
  ...over,
});

afterEach(cleanup);

describe('data source tag palette', () => {
  it('renders the four palette entries with their meanings', () => {
    for (const kind of Object.keys(DATA_SOURCE_PALETTE) as Array<keyof typeof DATA_SOURCE_PALETTE>) {
      const { unmount } = render(<DataSourceTag kind={kind} />);
      expect(screen.getByText(DATA_SOURCE_PALETTE[kind].text)).toBeTruthy();
      unmount();
    }
  });
});

describe('posture banner', () => {
  it('shows the partially-quantum-safe rollup with both sentences and the edit link', () => {
    render(
      <PostureBanner
        summary={{
          variant: 'info',
          title: 'Partially quantum-safe',
          keyExchangeSentence:
            'Key exchange (data in transit): ML-KEM hybrid in use on 91 of 105 observed endpoints.',
          signatureSentence:
            'Certificates (authentication): 0 of 30 use ML-DSA signatures; the rest are classical.',
          configuredView: false,
        }}
      />,
    );
    expect(screen.getByText('Partially quantum-safe')).toBeTruthy();
    expect(screen.getByText(/ML-KEM hybrid in use on 91 of 105/)).toBeTruthy();
    expect(screen.getByText(/0 of 30 use ML-DSA signatures/)).toBeTruthy();
    expect(
      screen.getByRole('link', { name: 'Edit TLS profiles' }),
    ).toBeTruthy();
  });

  it('configured view adds the liveness-scan honesty note', () => {
    render(
      <PostureBanner
        summary={{
          variant: 'info',
          title: 'Partially quantum-safe',
          keyExchangeSentence: 'configured view: Key exchange (data in transit): x.',
          signatureSentence: 'Certificates (authentication): y.',
          configuredView: true,
        }}
      />,
    );
    expect(screen.getByText(/after the first liveness scan/)).toBeTruthy();
  });
});

describe('status cards', () => {
  it('KeyExchangeCard prefers observed counts', () => {
    render(
      <KeyExchangeCard
        probeSummary={{ total: 105, pqReady: 91, modernTls13: 0, legacyTls12: 12, unreachable: 2, hasLegacy: true }}
        configEnabledCount={3}
        configTotal={3}
      />,
    );
    expect(screen.getByText('91 of 105 observed endpoints negotiate the hybrid group')).toBeTruthy();
    expect(screen.getByText('Available today')).toBeTruthy();
    // Config fallback line must not appear with probe data present
    expect(screen.queryByText(/configured view/)).toBeNull();
  });

  it('KeyExchangeCard falls back to the configured view without a scan', () => {
    render(
      <KeyExchangeCard
        probeSummary={null}
        configEnabledCount={2}
        configTotal={3}
      />,
    );
    expect(screen.getByText(/configured view: 2 of 3 components/)).toBeTruthy();
    expect(screen.getByText(/after the first scan/)).toBeTruthy();
  });

  it('SignatureCard splits classical vs ML-DSA and derives the migration gap', () => {
    render(
      <SignatureCard
        certificates={[certificate(), certificate({ isPqSignature: true })]}
      />,
    );
    expect(screen.getByText('Classical: 1')).toBeTruthy();
    expect(screen.getByText('ML-DSA: 1')).toBeTruthy();
    expect(screen.getByText('Derivable')).toBeTruthy();
    expect(screen.getByText(/1 of 2 quantum-safe/)).toBeTruthy();
  });

  it('FipsCard with no signal is honest: not detected, never "disabled"', () => {
    render(<FipsCard summary={fipsSummary()} />);
    expect(screen.getByText('FIPS mode: not detected')).toBeTruthy();
    expect(screen.getByText(/SecP256r1MLKEM768 \/ SecP384r1MLKEM1024/)).toBeTruthy();
    expect(screen.getByText(/No signal: node agent not deployed/)).toBeTruthy();
    expect(screen.queryByText(/disabled/)).toBeNull();
  });

  it('FipsCard observed on every node: enabled, tagged as observed live', () => {
    render(
      <FipsCard
        summary={fipsSummary({
          source: 'observed',
          state: 'enabled',
          totalNodes: 3,
          reportingNodes: 3,
          enabledNodes: 3,
        })}
      />,
    );
    expect(screen.getByText('FIPS mode: enabled')).toBeTruthy();
    expect(screen.getByText(/Kernel FIPS flag on in 3 of 3 nodes/)).toBeTruthy();
    expect(screen.getByText('Available today')).toBeTruthy();
    expect(screen.queryByText(/not reporting/)).toBeNull();
  });

  it('FipsCard observed disabled counts the nodes that did not report', () => {
    render(
      <FipsCard
        summary={fipsSummary({
          source: 'observed',
          state: 'disabled',
          totalNodes: 3,
          reportingNodes: 2,
          enabledNodes: 0,
        })}
      />,
    );
    expect(screen.getByText('FIPS mode: disabled')).toBeTruthy();
    expect(screen.getByText(/on in 0 of 2 nodes .* 1 node not reporting/)).toBeTruthy();
  });

  it('FipsCard configured fallback says so and is tagged derivable', () => {
    render(
      <FipsCard
        summary={fipsSummary({
          source: 'configured',
          state: 'enabled',
          totalNodes: 3,
          reportingNodes: 3,
          enabledNodes: 3,
        })}
      />,
    );
    expect(screen.getByText('FIPS mode: enabled (configured)')).toBeTruthy();
    expect(screen.getByText(/Configured value only/)).toBeTruthy();
    expect(screen.getByText('Derivable')).toBeTruthy();
  });

  it('FipsCard configured from a minority of nodes counts the unreadable ones out loud', () => {
    render(
      <FipsCard
        summary={fipsSummary({
          source: 'configured',
          state: 'disabled',
          totalNodes: 3,
          reportingNodes: 1,
          enabledNodes: 0,
        })}
      />,
    );
    expect(screen.getByText('FIPS mode: disabled (configured)')).toBeTruthy();
    expect(screen.getByText(/config not readable on 2 nodes/)).toBeTruthy();
  });

  it('FipsCard names nodes whose kernel flag contradicts MachineConfig', () => {
    render(
      <FipsCard
        summary={fipsSummary({
          source: 'observed',
          state: 'mixed',
          totalNodes: 3,
          reportingNodes: 3,
          enabledNodes: 2,
          mismatchedNodes: ['worker-1'],
        })}
      />,
    );
    expect(screen.getByText('FIPS mode: mixed')).toBeTruthy();
    expect(screen.getByText(/contradicts MachineConfig on 1 node/)).toBeTruthy();
    expect(screen.getByText('worker-1')).toBeTruthy();
  });

  it('OperatorsCard renders the self-report shell with observed namespaces', () => {
    render(<OperatorsCard observedNamespaces={7} />);
    expect(screen.getByText('Self-reported: none')).toBeTruthy();
    expect(screen.getByText('7 namespaces observed via liveness scan; 0 operators self-reported.')).toBeTruthy();
  });

  it('OperatorsCard without a scan explains what will appear', () => {
    render(<OperatorsCard observedNamespaces={null} />);
    expect(screen.getByText(/after the first scan/)).toBeTruthy();
  });
});

describe('component table', () => {
  it('maps readiness states to visible badges', () => {
    render(
      <ComponentTable
        components={[
          component({ name: 'API Server', pqReadiness: 'ready', mlKemEnabled: true }),
          component({ name: 'Ingress: default', pqReadiness: 'partial' }),
          component({ name: 'etcd', pqReadiness: 'not-ready' }),
          component({ name: 'weird', pqReadiness: 'unknown' }),
        ]}
      />,
    );
    expect(screen.getAllByText('Ready').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Partial').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Not Ready').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Unknown').length).toBeGreaterThanOrEqual(1);
    // Badge columns: ML-KEM 'Enabled' once; 'No' covers the remaining 3
    // ML-KEM plus all 4 ML-DSA badges (7 total).
    expect(screen.getAllByText('Enabled').length).toBe(1);
    expect(screen.getAllByText('No').length).toBe(7);
  });

  it('profile column shows inherited / Custom / platform default provenance', () => {
    render(
      <ComponentTable
        components={[
          component({ name: 'API Server', tlsProfile: 'Modern' }),
          component({ name: 'Custom Ing', component: 'ingress', tlsProfile: 'Custom' }),
          component({ name: 'Unset Ing', component: 'ingress' }),
        ]}
      />,
    );
    expect(screen.getByText('inherited')).toBeTruthy();
    expect(screen.getByText('Custom')).toBeTruthy();
    expect(screen.getByText('platform default')).toBeTruthy();
  });

  it('Configured on column deep-links to the CR YAML per component kind', () => {
    render(
      <ComponentTable
        components={[
          component({
            name: 'API Server',
            resourceRef: { kind: 'APIServer', name: 'cluster', apiVersion: 'config.openshift.io/v1' },
          }),
          component({
            name: 'Ingress: default',
            component: 'ingress',
            resourceRef: {
              kind: 'IngressController',
              namespace: 'openshift-ingress-operator',
              name: 'default',
              apiVersion: 'operator.openshift.io/v1',
            },
          }),
        ]}
      />,
    );
    // Both rows render a "view YAML" link; assert on the collected hrefs
    // (getByRole cannot filter by href and would see two links here).
    const hrefs = screen
      .getAllByRole('link')
      .map((link) => link.getAttribute('href'));
    expect(hrefs).toContain(
      '/k8s/cluster/apiservers.config.openshift.io/cluster/yaml',
    );
    expect(hrefs).toContain(
      '/k8s/ns/openshift-ingress-operator/ingresscontrollers.operator.openshift.io/default/yaml',
    );
  });
});

describe('node crypto policy section', () => {
  it('groups nodes and surfaces the OS-inference reason', () => {
    render(<CryptoPolicySection nodePolicies={[nodePolicy()]} />);
    expect(screen.getByText('DEFAULT (assumed)')).toBeTruthy();
    expect(screen.getByText('ML-KEM available')).toBeTruthy();
    expect(
      screen.getByText(/RHCOS 9.8 ships OpenSSL 3.5+/),
    ).toBeTruthy();
  });
});

describe('certificate inventory', () => {
  it('renders the by-algorithm distribution strip', () => {
    render(
      <CertificateInventory
        certificates={[
          certificate(),
          certificate({ signatureAlgorithm: 'RSASSA-PKCS1-v1_5' }),
          certificate({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
        ]}
      />,
    );
    expect(screen.getByText('ECDSA: 1')).toBeTruthy();
    expect(screen.getByText('RSA: 1')).toBeTruthy();
    expect(screen.getByText('ML-DSA: 1')).toBeTruthy();
  });

  it('flags expiring certificates and sorts them first', () => {
    const { container } = render(
      <CertificateInventory
        certificates={[
          certificate({ secretRef: { namespace: 'ns', name: 'future' } }),
          certificate({ secretRef: { namespace: 'ns', name: 'urgent' }, notAfter: nextDateString(10) }),
        ]}
      />,
    );
    expect(screen.getByText('expiring')).toBeTruthy();
    expect(screen.getByText('10d left')).toBeTruthy();
    // urgent row must precede the far-future row
    const html = container.innerHTML;
    expect(html.indexOf('urgent')).toBeLessThan(html.indexOf('future'));
  });

  it('labels PQ vs classical certificates', () => {
    render(
      <CertificateInventory
        certificates={[
          certificate({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
          certificate(),
        ]}
      />,
    );
    expect(screen.getByText('ML-DSA-65')).toBeTruthy();
    expect(screen.getByText('ML-DSA')).toBeTruthy();
    expect(screen.getByText('Classical')).toBeTruthy();
  });

  it('explains itself when empty', () => {
    render(<CertificateInventory certificates={[]} />);
    expect(
      screen.getByText(/No TLS certificates found or insufficient permissions/),
    ).toBeTruthy();
  });
});

/** notAfter N whole days from render time (see the at() cushion note). */
function nextDateString(days: number): string {
  return at(days);
}

describe('live TLS liveness scan section', () => {
  const payload = (over: Partial<TlsProbeStatus>): TlsProbeStatus => ({
    status: 'complete',
    targetCount: 3,
    openssl: 'OpenSSL 3.5.9',
    routesSkipped: false,
    pendingRerun: false,
    results: [
      {
        id: 'route/re/ns:443',
        kind: 'Route',
        namespace: 'ns',
        name: 're-route',
        host: 're.apps.example.com',
        port: 443,
        verdict: 'legacy-tls12',
        tls12Accepted: true,
        tls13Accepted: true,
        negotiatedGroup: null,
        termination: 'reencrypt',
      },
      {
        id: 'route/ps/ns:443',
        kind: 'Route',
        namespace: 'ns',
        name: 'ps-route',
        host: 'ps.apps.example.com',
        port: 443,
        verdict: 'pq-ready',
        tls12Accepted: false,
        tls13Accepted: true,
        negotiatedGroup: 'X25519MLKEM768',
        termination: 'passthrough',
      },
      {
        id: 'route/edge/ns:443',
        kind: 'Route',
        namespace: 'ns',
        name: 'edge-route',
        host: 'edge.apps.example.com',
        port: 443,
        verdict: 'modern-tls13',
        tls12Accepted: false,
        tls13Accepted: true,
        negotiatedGroup: null,
        termination: 'edge',
      },
    ],
    ...over,
  });

  it('banners legacy endpoints, orders worst-first, and negotiates ML-KEM', () => {
    const { container } = render(
      <LiveProbeSection data={payload({})} scanning={false} rescan={() => {}} />,
    );

    expect(screen.getByText('1 endpoint(s) still accept TLS 1.2')).toBeTruthy();
    expect(screen.getAllByText('Accepts TLS 1.2').length).toBe(1);
    expect(screen.getByText('TLS 1.3 + ML-KEM')).toBeTruthy();
    expect(screen.getByText('X25519MLKEM768')).toBeTruthy();
    expect(screen.getByRole('button', { name: /Rescan/ })).toBeTruthy();
    const html = container.innerHTML;
    expect(html.indexOf('Accepts TLS 1.2')).toBeLessThan(html.indexOf('TLS 1.3 + ML-KEM'));
  });

  it('labels route termination honestly per type', () => {
    render(
      <LiveProbeSection data={payload({})} scanning={false} rescan={() => {}} />,
    );
    expect(screen.getByText('router side only')).toBeTruthy();
    expect(screen.getByText('backends: not visible')).toBeTruthy();
    expect(screen.getByText('end-to-end workload TLS')).toBeTruthy();
    expect(screen.getByText('router TLS')).toBeTruthy();
  });

  it('carries the ACS boundary footer with the future tag', () => {
    const { container } = render(
      <LiveProbeSection data={payload({})} scanning={false} rescan={() => {}} />,
    );
    expect(
      screen.getByText(/Advanced Cluster Security \(ACS\)/),
    ).toBeTruthy();
    expect(container.textContent).toContain('Future: ACS');
  });

  it('shows the services-only notice when route enumeration failed', () => {
    render(
      <LiveProbeSection
        data={payload({ routesSkipped: true })}
        scanning={false}
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Services-only scan')).toBeTruthy();
  });

  /** A no-answer endpoint, optionally with a prober-classified reason. */
  const unreachableResult = (
    over: Partial<TlsProbeTarget> = {},
  ): TlsProbeTarget => ({
    id: 'svc/down:443',
    kind: 'Service',
    namespace: 'ns',
    name: 'down',
    host: 'down.ns.svc',
    port: 443,
    verdict: 'unreachable',
    tls12Accepted: false,
    tls13Accepted: false,
    negotiatedGroup: null,
    // no unreachableReason unless a test sets one (older prober payloads)
    ...over,
  });

  it('explains refused targets with a no-listener label and vantage note', () => {
    render(
      <LiveProbeSection
        data={payload({ results: [unreachableResult({ unreachableReason: 'refused' })] })}
        scanning={false}
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Unreachable')).toBeTruthy();
    expect(screen.getByText('no listener')).toBeTruthy();
    // The JSX note renders "scan's" with a plain apostrophe in the DOM.
    expect(
      screen.getByText(/nothing answered on that port from the scan's vantage/),
    ).toBeTruthy();
  });

  it('explains filtered targets with a NetworkPolicy note', () => {
    render(
      <LiveProbeSection
        data={payload({ results: [unreachableResult({ unreachableReason: 'filtered' })] })}
        scanning={false}
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Unreachable')).toBeTruthy();
    expect(screen.getByText('filtered')).toBeTruthy();
    expect(screen.getByText(/NetworkPolicy/)).toBeTruthy();
  });

  it('renders the plain Unreachable label for older payloads with no reason', () => {
    render(
      <LiveProbeSection
        data={payload({ results: [unreachableResult()] })}
        scanning={false}
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Unreachable')).toBeTruthy();
    expect(screen.queryByText('no listener')).toBeNull();
    expect(screen.queryByText('filtered')).toBeNull();
    expect(screen.queryByText('name not resolved')).toBeNull();
  });

  it('labels dns failures as name not resolved, without a note', () => {
    render(
      <LiveProbeSection
        data={payload({ results: [unreachableResult({ unreachableReason: 'dns' })] })}
        scanning={false}
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Unreachable')).toBeTruthy();
    expect(screen.getByText('name not resolved')).toBeTruthy();
    // dns carries a label only: both note texts must stay absent.
    expect(screen.queryByText(/nothing answered/)).toBeNull();
    expect(screen.queryByText(/NetworkPolicy/)).toBeNull();
  });

  it('surfaces a scanner error instead of silence', () => {
    render(
      <LiveProbeSection
        data={null}
        scanning={false}
        error="TLS scanner unavailable (HTTP 500)"
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Scanner error')).toBeTruthy();
    expect(screen.getByText(/TLS scanner unavailable/)).toBeTruthy();
  });
});

describe('recommendations section', () => {
  const items: Recommendation[] = [
    {
      severity: 'warning',
      title: '12 endpoint(s) still accept TLS 1.2',
      body:
        'Raise the TLS floor ... Edit TLS profile to apply.',
    },
    {
      severity: 'info',
      title: 'ML-DSA migration: 0 of 9 certificates',
      body: 'ML-DSA PKI is Tech Preview (OCPSTRAT-3881).',
    },
  ];

  it('renders titles and turns the Edit TLS profile phrase into a deep link', () => {
    render(<Recommendations items={items} />);
    expect(screen.getByText('12 endpoint(s) still accept TLS 1.2')).toBeTruthy();
    expect(
      screen.getByRole('link', { name: 'Edit TLS profile' }),
    ).toBeTruthy();
    expect(screen.getByText('Available today')).toBeTruthy();
  });

  it('has an honest empty state', () => {
    render(<Recommendations items={[]} />);
    expect(screen.getByText(/No outstanding recommendations/)).toBeTruthy();
  });
});

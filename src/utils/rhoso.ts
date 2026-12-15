/**
 * Pure helpers for the RHOSO (OpenStack on OpenShift) section.
 *
 * The sidecar answers with raw per-port observations and configuration
 * facts; everything derived from them — rollups, cipher weaknesses,
 * findings — lives here without any I/O, so it is testable. `nowMs` is a
 * parameter wherever time matters.
 */

import type {
  RhosoCertificate,
  RhosoEndpoint,
  RhosoStatus,
  TlsProbeVerdict,
} from '@/models/types';

const DAY_MS = 24 * 60 * 60 * 1000;

/** Roles where a plaintext port carries service data, not just metrics. */
const DATA_ROLES = new Set([
  'api',
  'database',
  'messaging',
  'replication',
  'clustering',
  'cache',
  'management',
  'dashboard',
  'console',
]);

export interface RhosoSummary {
  total: number;
  /** Ports that completed a TLS handshake. */
  encrypted: number;
  /** Ports that answered and did not complete any TLS handshake. */
  plaintext: number;
  acceptsTls12: number;
  /** TLS 1.3 accepted and TLS 1.2 refused. */
  tls13Only: number;
  pqReady: number;
  unreachable: number;
  /** Encrypted ports whose TLS 1.2 cipher has a known weakness. */
  weakTls12Cipher: number;
}

export interface RhosoComponentRollup {
  component: string;
  endpoints: number;
  encrypted: number;
  plaintext: number;
  acceptsTls12: number;
  pqReady: number;
  unreachable: number;
}

export interface RhosoCertSummary {
  total: number;
  authorities: number;
  /** "RSA 2048" -> count, most common first. */
  byKey: Array<{ key: string; count: number }>;
  /** Leaf certificates on cert-manager's default key (not set in the CR). */
  defaultedLeafKeys: number;
  /** None of today's cert-manager key types is post-quantum. */
  postQuantum: number;
  soonest?: { name: string; daysRemaining: number };
}

export type RhosoFindingSeverity = 'danger' | 'warning' | 'info';

export interface RhosoFinding {
  id: string;
  severity: RhosoFindingSeverity;
  title: string;
  detail: string;
}

/**
 * Weaknesses of a TLS 1.2 cipher suite name, as OpenSSL prints it.
 * TLS 1.3 suites are all AEAD with ephemeral key exchange — none apply.
 */
export function tls12CipherWeaknesses(cipher: string | null | undefined): string[] {
  if (!cipher) return [];
  const weaknesses: string[] = [];
  if (!/^(ECDHE|DHE)-/.test(cipher)) weaknesses.push('no forward secrecy');
  if (!/(GCM|CHACHA20|CCM)/.test(cipher)) weaknesses.push('CBC mode');
  return weaknesses;
}

export function isEncrypted(e: RhosoEndpoint): boolean {
  return e.tls12Accepted || e.tls13Accepted;
}

export function summarizeRhoso(results: RhosoEndpoint[]): RhosoSummary {
  return {
    total: results.length,
    encrypted: results.filter(isEncrypted).length,
    plaintext: results.filter((r) => r.verdict === 'not-tls').length,
    acceptsTls12: results.filter((r) => r.tls12Accepted).length,
    tls13Only: results.filter((r) => r.tls13Accepted && !r.tls12Accepted).length,
    pqReady: results.filter((r) => Boolean(r.negotiatedGroup)).length,
    unreachable: results.filter((r) => r.verdict === 'unreachable').length,
    weakTls12Cipher: results.filter(
      (r) => tls12CipherWeaknesses(r.tls12Cipher).length > 0,
    ).length,
  };
}

export function rollupByComponent(results: RhosoEndpoint[]): RhosoComponentRollup[] {
  const byName = new Map<string, RhosoComponentRollup>();
  for (const r of results) {
    const row =
      byName.get(r.component) ??
      {
        component: r.component,
        endpoints: 0,
        encrypted: 0,
        plaintext: 0,
        acceptsTls12: 0,
        pqReady: 0,
        unreachable: 0,
      };
    row.endpoints += 1;
    if (isEncrypted(r)) row.encrypted += 1;
    if (r.verdict === 'not-tls') row.plaintext += 1;
    if (r.tls12Accepted) row.acceptsTls12 += 1;
    if (r.negotiatedGroup) row.pqReady += 1;
    if (r.verdict === 'unreachable') row.unreachable += 1;
    byName.set(r.component, row);
  }
  return [...byName.values()].sort((a, b) => a.component.localeCompare(b.component));
}

/** Display order: findings first, healthy endpoints last. */
const VERDICT_RANK: Record<TlsProbeVerdict, number> = {
  'not-tls': 0,
  'tls12-only': 1,
  'legacy-tls12': 2,
  unreachable: 3,
  'modern-tls13': 4,
  'pq-ready': 5,
};

/** Grouped by component, worst finding first inside each component. */
export function orderRhosoEndpoints(results: RhosoEndpoint[]): RhosoEndpoint[] {
  return [...results].sort(
    (a, b) =>
      a.component.localeCompare(b.component) ||
      (VERDICT_RANK[a.verdict] ?? 99) - (VERDICT_RANK[b.verdict] ?? 99) ||
      a.id.localeCompare(b.id),
  );
}

export function summarizeRhosoCertificates(
  certs: RhosoCertificate[],
  nowMs: number,
): RhosoCertSummary {
  const counts = new Map<string, number>();
  let soonest: RhosoCertSummary['soonest'];
  for (const c of certs) {
    const key = `${c.keyAlgorithm}${c.keySize ? ` ${c.keySize}` : ''}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
    const expiry = c.notAfter ? new Date(c.notAfter).getTime() : NaN;
    if (!Number.isNaN(expiry)) {
      const daysRemaining = Math.floor((expiry - nowMs) / DAY_MS);
      if (!soonest || daysRemaining < soonest.daysRemaining) {
        soonest = { name: c.name, daysRemaining };
      }
    }
  }
  return {
    total: certs.length,
    authorities: certs.filter((c) => c.isCA).length,
    byKey: [...counts.entries()]
      .map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)),
    defaultedLeafKeys: certs.filter((c) => !c.isCA && c.keyDefaulted).length,
    postQuantum: certs.filter((c) => /^ML-DSA|^SLH-DSA/i.test(c.keyAlgorithm)).length,
    soonest,
  };
}

const list = (names: string[], max = 6): string =>
  names.length <= max
    ? names.join(', ')
    : `${names.slice(0, max).join(', ')} and ${names.length - max} more`;

const SEVERITY_RANK: Record<RhosoFindingSeverity, number> = {
  danger: 0,
  warning: 1,
  info: 2,
};

/** Findings derived from one RHOSO answer, most severe first. */
export function deriveRhosoFindings(status: RhosoStatus, nowMs: number): RhosoFinding[] {
  const findings: RhosoFinding[] = [];
  const results = status.scan?.results ?? [];
  const label = (e: RhosoEndpoint) => `${e.name}:${e.port}`;

  for (const cp of status.controlPlanes ?? []) {
    if (cp.podLevelTls === false) {
      findings.push({
        id: `pod-tls-${cp.namespace}-${cp.name}`,
        severity: 'danger',
        title: 'Pod-level TLS is disabled',
        detail: `Control plane ${cp.name} sets tls.podLevel.enabled to false: traffic between OpenStack services is not encrypted.`,
      });
    }
    if (cp.ingressTls === false) {
      findings.push({
        id: `ingress-tls-${cp.namespace}-${cp.name}`,
        severity: 'danger',
        title: 'Ingress TLS is disabled',
        detail: `Control plane ${cp.name} sets tls.ingress.enabled to false: the public API endpoints are served without TLS.`,
      });
    }
  }
  for (const ns of status.nodeSets ?? []) {
    if (ns.tlsEnabled === false) {
      findings.push({
        id: `dataplane-tls-${ns.namespace}-${ns.name}`,
        severity: 'danger',
        title: 'Dataplane TLS is disabled',
        detail: `Node set ${ns.name} (${ns.nodeCount} node(s)) sets tlsEnabled to false.`,
      });
    }
  }

  const plainData = results.filter((r) => r.verdict === 'not-tls' && DATA_ROLES.has(r.role));
  if (plainData.length) {
    findings.push({
      id: 'plaintext-data',
      severity: 'danger',
      title: `${plainData.length} service port(s) answer without TLS`,
      detail: `Open and not speaking TLS: ${list(plainData.map(label))}.`,
    });
  }
  const plainOther = results.filter((r) => r.verdict === 'not-tls' && !DATA_ROLES.has(r.role));
  if (plainOther.length) {
    findings.push({
      id: 'plaintext-other',
      severity: 'warning',
      title: `${plainOther.length} metrics or DNS port(s) answer without TLS`,
      detail: `Open and not speaking TLS: ${list(plainOther.map(label))}.`,
    });
  }

  const weak = results.filter((r) => tls12CipherWeaknesses(r.tls12Cipher).length > 0);
  if (weak.length) {
    const ciphers = [...new Set(weak.map((r) => r.tls12Cipher as string))];
    findings.push({
      id: 'weak-tls12-cipher',
      severity: 'warning',
      title: `${weak.length} port(s) choose a weak TLS 1.2 cipher`,
      detail: `${list(weak.map(label))} negotiate ${list(ciphers)} (${[
        ...new Set(weak.flatMap((r) => tls12CipherWeaknesses(r.tls12Cipher))),
      ].join(', ')}).`,
    });
  }

  const encrypted = results.filter(isEncrypted);
  const legacy = encrypted.filter((r) => r.tls12Accepted);
  if (legacy.length) {
    findings.push({
      id: 'tls12-accepted',
      severity: 'warning',
      title: `${legacy.length} of ${encrypted.length} encrypted ports still accept TLS 1.2`,
      detail:
        'TLS 1.2 cannot carry a post-quantum key exchange; a client that offers it is not protected against harvest-now-decrypt-later.',
    });
  }
  const pq = encrypted.filter((r) => Boolean(r.negotiatedGroup));
  if (encrypted.length && pq.length < encrypted.length) {
    findings.push({
      id: 'no-ml-kem',
      severity: 'warning',
      title:
        pq.length === 0
          ? 'No OpenStack port negotiates a post-quantum key exchange'
          : `${encrypted.length - pq.length} of ${encrypted.length} encrypted ports do not negotiate ML-KEM`,
      detail:
        'The hybrid group X25519MLKEM768 was offered on every TLS 1.3 port; the ports counted here fell back to a classical group.',
    });
  }

  const certs = status.certificates ?? [];
  if (certs.length) {
    const summary = summarizeRhosoCertificates(certs, nowMs);
    if (summary.soonest && summary.soonest.daysRemaining <= 90) {
      findings.push({
        id: 'cert-expiry',
        severity: summary.soonest.daysRemaining <= 30 ? 'danger' : 'warning',
        title:
          summary.soonest.daysRemaining < 0
            ? `Certificate ${summary.soonest.name} has expired`
            : `Certificate ${summary.soonest.name} expires in ${summary.soonest.daysRemaining} day(s)`,
        detail: 'Nearest expiry among the cert-manager Certificates of the control plane namespace.',
      });
    }
    if (summary.defaultedLeafKeys) {
      findings.push({
        id: 'default-leaf-key',
        severity: 'info',
        title: `${summary.defaultedLeafKeys} service certificate(s) use the cert-manager default key`,
        detail:
          'No key algorithm or size is set on these Certificates, so cert-manager issues RSA 2048.',
      });
    }
    if (summary.postQuantum === 0) {
      findings.push({
        id: 'classical-signatures',
        severity: 'info',
        title: 'All OpenStack certificates use classical signatures',
        detail: `${summary.total} certificate(s): ${summary.byKey
          .map((k) => `${k.count} × ${k.key}`)
          .join(', ')}. None is ML-DSA.`,
      });
    }
  }

  if ((status.nodeSets ?? []).some((ns) => ns.nodeCount > 0)) {
    findings.push({
      id: 'dataplane-not-probed',
      severity: 'info',
      title: 'Dataplane nodes are not probed',
      detail:
        'Compute nodes sit on OpenStack networks this scan has no route to; only their configured TLS setting is shown.',
    });
  }

  return findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

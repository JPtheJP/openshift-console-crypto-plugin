/**
 * Core type definitions for the Crypto Dashboard plugin.
 */

/** TLS protocol versions relevant to our dashboard. */
export type TlsVersion = 'TLS1.0' | 'TLS1.1' | 'TLS1.2' | 'TLS1.3' | 'Unknown';

/** Named TLS security profiles from OpenShift API. */
export type TlsProfileType = 'Old' | 'Intermediate' | 'Modern' | 'Custom';

/** Overall readiness status for a crypto dimension. */
export type ReadinessStatus = 'ready' | 'partial' | 'not-ready' | 'unknown';

/** The cluster components we track crypto posture for. */
export type ClusterComponent =
  | 'apiserver'
  | 'ingress'
  | 'etcd'
  | 'kubelet'
  | 'node'
  | 'route'
  | 'certificate';

// ---------------------------------------------------------------------------
// TLS Security Profile (as it appears on OpenShift CRs)
// ---------------------------------------------------------------------------

export interface TlsSecurityProfile {
  type: TlsProfileType;
  custom?: {
    ciphers?: string[];
    minTLSVersion?: string;
    maxTLSVersion?: string;
  };
}

// ---------------------------------------------------------------------------
// Per-component crypto status
// ---------------------------------------------------------------------------

export interface ComponentCryptoStatus {
  /** Human-readable component name (e.g. "API Server", "Ingress: default"). */
  name: string;
  /** Component category. */
  component: ClusterComponent;
  /** Kubernetes resource reference (kind/namespace/name). */
  resourceRef?: {
    kind: string;
    namespace?: string;
    name: string;
    apiVersion: string;
  };
  /** Minimum TLS version configured or detected. */
  tlsMinVersion: TlsVersion;
  /** Maximum TLS version configured or detected. */
  tlsMaxVersion: TlsVersion;
  /** Named TLS profile, if applicable. */
  tlsProfile?: TlsProfileType;
  /** Cipher suites configured (may be empty if using a named profile). */
  cipherSuites: string[];
  /** Whether any configured cipher suite / key-exchange group supports ML-KEM. */
  mlKemAvailable: boolean;
  /** Whether ML-KEM is actively enabled (not just available). */
  mlKemEnabled: boolean;
  /** Whether any certificate in the chain uses ML-DSA signatures. */
  mlDsaAvailable: boolean;
  /** Whether ML-DSA is actively enabled (not just available). */
  mlDsaEnabled: boolean;
  /** Overall post-quantum readiness. */
  pqReadiness: ReadinessStatus;
  /** Free-form notes (e.g. "Using profile Intermediate; PQ requires Custom"). */
  notes?: string;
}

// ---------------------------------------------------------------------------
// Certificate metadata
// ---------------------------------------------------------------------------

export interface CertificateInfo {
  /** Secret namespace/name the cert was read from. */
  secretRef: {
    namespace: string;
    name: string;
  };
  /** Certificate subject CN. */
  subject: string;
  /** Certificate issuer CN. */
  issuer: string;
  /** Signature algorithm name (e.g. "SHA256withRSA", "ML-DSA-65"). */
  signatureAlgorithm: string;
  /** Signature algorithm OID. */
  signatureAlgorithmOid: string;
  /** Public key algorithm (e.g. "RSA", "ECDSA", "ML-DSA"). */
  publicKeyAlgorithm: string;
  /** Key size in bits (e.g. 2048, 256, 1312 for ML-KEM-768). */
  keySize?: number;
  /** Certificate not-before date. */
  notBefore: string;
  /** Certificate not-after date. */
  notAfter: string;
  /** Whether this cert uses a post-quantum signature algorithm. */
  isPqSignature: boolean;
  /** Whether this cert uses a post-quantum public key algorithm. */
  isPqKeyAlgorithm: boolean;
}

// ---------------------------------------------------------------------------
// Node crypto policy
// ---------------------------------------------------------------------------

export interface NodeCryptoPolicy {
  /** Node name. */
  nodeName: string;
  /** Effective crypto policy level (e.g. "DEFAULT", "FUTURE", "FIPS"). */
  policyLevel: string;
  /** Sub-policy modifier if any (e.g. ":+PQ"). */
  subPolicy?: string;
  /** Node role suffixes from node-role.kubernetes.io/* labels. */
  roles: string[];
  /** OS image string from status.nodeInfo.osImage. */
  osImage?: string;
  /** Inferred ML-KEM hybrid TLS support of this node. */
  pqKemStatus: 'yes' | 'no' | 'unknown';
  /** Human-readable reason for pqKemStatus. */
  pqKemReason: string;
  /** Whether the policy enables post-quantum algorithms. */
  pqEnabled: boolean;
}

// ---------------------------------------------------------------------------
// Live TLS probe (tls-prober sidecar)
// ---------------------------------------------------------------------------

/** Verdict of a live TLS handshake probe against one endpoint. */
export type TlsProbeVerdict =
  | 'pq-ready' // TLS 1.3 + ML-KEM hybrid group negotiated
  | 'modern-tls13' // TLS 1.2 rejected, TLS 1.3 accepted, no ML-KEM
  | 'legacy-tls12' // still accepts TLS 1.2 (component ships its own stack)
  | 'tls12-only' // accepts TLS 1.2 but not 1.3 (severely outdated)
  | 'not-tls' // endpoint answered but is not speaking TLS
  | 'unreachable'; // no TLS answer (see unreachableReason for the perceived why)

/** One probed endpoint. */
export interface TlsProbeTarget {
  id: string;
  kind: string;
  namespace: string;
  name: string;
  host: string;
  port: number;
  verdict: TlsProbeVerdict;
  tls12Accepted: boolean;
  tls13Accepted: boolean;
  negotiatedGroup?: string | null;
  /**
   * Perceived reason the endpoint was unreachable — a fact about the
   * probe's vantage point, not about the target's health:
   *   refused  = an RST came back (nothing listening on that port)
   *   filtered = silence (traffic dropped: NetworkPolicy/firewall, or
   *              the host/network never answered)
   *   dns      = the host name did not resolve
   * Null when the endpoint was reachable.
   */
  unreachableReason?: 'refused' | 'filtered' | 'dns' | null;
  /** Route TLS termination: edge | passthrough | reencrypt (Routes only). */
  termination?: 'edge' | 'passthrough' | 'reencrypt' | '';
  error?: string;
}

/** Sidecar scan state (GET /probe/results). */
export interface TlsProbeStatus {
  status: 'idle' | 'running' | 'complete';
  started?: number;
  finished?: number;
  error?: string | null;
  targetCount: number;
  /** True when the routes listing failed (e.g. RBAC) — services-only scan. */
  routesSkipped?: boolean;
  /** True when a re-scan was requested during a running scan (chained). */
  pendingRerun?: boolean;
  openssl: string;
  results: TlsProbeTarget[];
}

// ---------------------------------------------------------------------------
// Node FIPS mode (node agents via the tls-prober sidecar, + MachineConfig)
// ---------------------------------------------------------------------------

/** One node agent's answer, relayed by the sidecar. */
export interface NodeFipsReport {
  /** Node the agent runs on; null when the agent could not be reached. */
  nodeName: string | null;
  /**
   * The node kernel's FIPS flag (/proc/sys/crypto/fips_enabled).
   * Null = unknown (agent unreachable or flag unreadable) — never "off".
   */
  fipsEnabled: boolean | null;
  error: string | null;
}

/** Sidecar answer for GET /probe/nodes. */
export interface NodeFipsStatus {
  /** Agent pods found behind the node-agent Service (0 = not deployed). */
  agentsFound: number;
  /** Collection time (epoch seconds). */
  collected: number;
  nodes: NodeFipsReport[];
}

/** FIPS facts for one node, both signals side by side. */
export interface NodeFipsRow {
  nodeName: string;
  /** Observed on the node by its agent; undefined when no agent answered. */
  observed?: boolean;
  /** spec.fips of the node's rendered MachineConfig; undefined if unreadable. */
  configured?: boolean;
}

/** Cluster-level FIPS rollup shown by the FIPS card. */
export interface FipsSummary {
  /**
   * Which signal the headline is based on: 'observed' (node agents),
   * 'configured' (MachineConfig only — agents not deployed or silent),
   * or 'none'.
   */
  source: 'observed' | 'configured' | 'none';
  /** Headline over the nodes covered by `source`. */
  state: 'enabled' | 'disabled' | 'mixed' | 'unknown';
  totalNodes: number;
  /** Nodes covered by `source`. */
  reportingNodes: number;
  /** Nodes with FIPS on, per `source`. */
  enabledNodes: number;
  /** Nodes where the kernel flag contradicts the MachineConfig. */
  mismatchedNodes: string[];
  nodes: NodeFipsRow[];
}

// ---------------------------------------------------------------------------
// Aggregate dashboard state
// ---------------------------------------------------------------------------

export interface CryptoDashboardState {
  /** Per-component statuses. */
  components: ComponentCryptoStatus[];
  /** Certificate inventory. */
  certificates: CertificateInfo[];
  /** Node crypto policy map. */
  nodePolicies: NodeCryptoPolicy[];
  /** Aggregate TLS readiness. */
  tlsReadiness: ReadinessStatus;
  /** Aggregate ML-KEM readiness. */
  mlKemReadiness: ReadinessStatus;
  /** Aggregate ML-DSA readiness. */
  mlDsaReadiness: ReadinessStatus;
  /** Whether all data has loaded. */
  loaded: boolean;
  /** Any error encountered. */
  error?: string;
}

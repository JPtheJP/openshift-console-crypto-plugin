# OpenShift Console Crypto Dashboard — Design Document

## Overview

A **dynamic console plugin** for OpenShift that gives cluster administrators a
single-pane-of-glass view of the cryptographic posture of their cluster. The
dashboard answers three questions at a glance:

1. **Which TLS versions** are negotiated / enforced across cluster components?
2. **Where is ML-KEM** (post-quantum key encapsulation, FIPS 203) available and
   enabled — and where is it not?
3. **Where is ML-DSA** (post-quantum digital signatures, FIPS 204) available and
   enabled — and where is it not?

---

## Terminology

| Term | Meaning |
|------|---------|
| **TLS 1.2 / 1.3** | Transport Layer Security protocol versions. TLS 1.3 is required for post-quantum hybrid key exchange. |
| **ML-KEM** | Module-Lattice-Based Key-Encapsulation Mechanism (NIST FIPS 203). Post-quantum replacement for ECDH / RSA key exchange. In TLS 1.3 this appears as hybrid key exchange groups (e.g. `X25519MLKEM768`). |
| **ML-DSA** | Module-Lattice-Based Digital Signature Algorithm (NIST FIPS 204). Post-quantum replacement for ECDSA / RSA signatures. Appears in certificates and TLS authentication. |
| **Crypto policy** | Node-level system-wide cryptographic policy managed by `update-crypto-policies` on RHEL/CoreOS. Controls which algorithms and protocol versions every application on the node may use. |
| **TLS security profile** | OpenShift API object (`spec.tlsSecurityProfile`) on `APIServer`, `IngressController`, and `KubeletConfig` CRs that selects a named profile (`Old`, `Intermediate`, `Modern`, `Custom`). **Platform default when unset:** OCP 4.x → Intermediate (TLS 1.2 min); OCP ≥ 5.0 → Modern (TLS 1.3 min) — validated live on 5.0.3: router haproxy shows `ssl-min-ver TLSv1.3` with unset profile, and apiserver / etcd / kubelet listeners all reject TLS 1.2 while negotiating `X25519MLKEM768`. The plugin resolves unset profiles against the cluster's `ClusterVersion`. |

---

## Data Sources

The plugin reads **only from the Kubernetes / OpenShift API**; it makes no
direct connections to cluster nodes.

### 1. Cluster-wide TLS configuration

| Resource | API Group | What it tells us |
|----------|-----------|-----------------|
| `APIServer` (cluster singleton) | `config.openshift.io/v1` | API server TLS profile, min/max TLS version, cipher suites |
| `IngressController` (per-controller) | `operator.openshift.io/v1` | Ingress TLS profile, TLS version, cipher suites |
| `KubeletConfig` (per-pool) | `machineconfiguration.openshift.io/v1` | Kubelet serving TLS profile |
| `etcd` (cluster singleton) | `operator.openshift.io/v1` | etcd peer & client TLS ciphers |

### 2. Node-level crypto policy

| Resource | API Group | What it tells us |
|----------|-----------|-----------------|
| `Node` | `v1` | Node labels / annotations reporting active crypto policy level |
| `MachineConfig` | `machineconfiguration.openshift.io/v1` | Rendered MC files under `/etc/crypto-policies/` reveal the effective policy (e.g. `DEFAULT`, `FUTURE`, `FIPS`, or a custom sub-policy enabling PQ algorithms) |

#### FIPS mode

Two independent signals, shown side by side and never merged silently:

| Signal | Source | What it tells us |
|--------|--------|-----------------|
| **Observed** | `/proc/sys/crypto/fips_enabled` on each node, via the node FIPS agent | The node kernel's own answer. `crypto/fips_enabled` is not namespaced, so an unprivileged pod reads its host's value from its own `/proc` — no host mount, privilege or SCC grant. |
| **Configured** | `spec.fips` of the rendered `MachineConfig` named by the node's `machineconfiguration.openshift.io/currentConfig` annotation | What the cluster was installed to do. Read in the browser with the viewer's RBAC; only the rendered configs nodes point at are watched, by name. |

Nothing in the cluster API reports the observed state (no Node label or
annotation, nothing in `MachineConfigNode` status), which is why a node
agent exists at all.

Collection path: the agent is the prober image run as a DaemonSet with
`--node-agent`. The sidecar resolves the agents' **headless Service** to
pod IPs — plain DNS, so the prober's ClusterRole is unchanged and it still
lists no pods or nodes — and asks each agent over TLS 1.3. It connects to
the pod IP but verifies the certificate against the Service name (the
service-CA serving cert's SAN), then relays only validated fields
(`nodeName`, `fipsEnabled`, `error`) at `GET /probe/nodes`, cached 30 s.

Display rules (`src/utils/fips.ts`):

- Observed wins the headline when at least one agent answered; otherwise
  the configured value is shown and labelled "(configured)".
- Unknown is a first-class state. An unreachable agent, an unreadable flag
  or an unreadable MachineConfig never counts as "disabled"; silent nodes
  are counted as "not reporting".
- A node whose kernel flag contradicts its MachineConfig is listed by name.

Limits:

- Hosted control planes have no MachineConfig in the guest cluster: only
  the observed signal exists there.
- The live scan still offers only `X25519MLKEM768`. On a FIPS cluster the
  approved hybrids are `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`, so PQ
  verdicts there are likely pessimistic until the prober offers those
  groups when FIPS is detected (follow-up; not validated on a FIPS
  cluster).
- The effective crypto policy name (`/etc/crypto-policies/state/current`)
  is still inferred, not read: that needs a hostPath mount and therefore a
  custom SCC, deliberately left out of the agent.

### 3. Certificates in use

| Resource | API Group | What it tells us |
|----------|-----------|-----------------|
| `Secret` (type `kubernetes.io/tls`) | `v1` | Parse the `tls.crt` PEM to extract signature algorithm (RSA, ECDSA, ML-DSA), key type, and key size |
| `CertificateSigningRequest` | `certificates.k8s.io/v1` | Pending / approved CSRs with their requested signature algorithms |
| `Route` | `route.openshift.io/v1` | Inline or referenced certificates on routes; termination type determines where TLS is handled |

### 4. Post-quantum readiness signals

ML-KEM and ML-DSA support depends on:

- **OS release on each node**: RHCOS/RHEL ≥ 9.8 / 10 ships OpenSSL ≥ 3.5,
  whose **DEFAULT** crypto policy enables ML-KEM hybrid TLS 1.3 groups
  (validated live: an OpenShift 5.0.3 / RHCOS 9.8 cluster negotiates
  `X25519MLKEM768` on both the API server and the router with a stock
  `openssl s_client`).
- **TLS 1.3 being offered** by the component (ML-KEM hybrid key exchange is
  TLS-1.3-only). TLS 1.3 minimum → PQ *enforced*; lower minimum (e.g.
  Intermediate profile) → PQ *offered* but legacy clients can still
  negotiate classical-only TLS 1.2.
- **Certificate chains** signed with ML-DSA (or hybrid schemes).

**Important detection limitation (validated):** ML-KEM hybrid groups are
TLS 1.3 *named groups* — they do **not** appear in cipher-suite lists, and
the OpenShift `tlsSecurityProfile` API exposes only cipher suites (Custom
profiles only). A cipher-list scan can therefore never confirm PQ key
exchange. The plugin instead *infers* ML-KEM from node OS facts
(`status.nodeInfo.osImage`, mapped by component role via
`node-role.kubernetes.io/*` labels) combined with the component's TLS
version range. The cipher scan is retained only as a secondary positive
signal. An optional annotation (`crypto-dashboard.openshift.io/policy`)
lets an admin declare an explicit policy override per node.

ML-DSA detection remains direct: certificates are parsed in-browser and
their signature algorithm OIDs checked against FIPS 204.

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                   OpenShift Console                  │
│                                                      │
│  ┌────────────────────────────────────────────────┐  │
│  │         Crypto Dashboard Plugin (SPA)          │  │
│  │                                                │  │
│  │  ┌──────────┐ ┌──────────┐ ┌───────────────┐  │  │
│  │  │  TLS     │ │  ML-KEM  │ │   ML-DSA      │  │  │
│  │  │  Status  │ │  Status  │ │   Status      │  │  │
│  │  │  Panel   │ │  Panel   │ │   Panel       │  │  │
│  │  └──────────┘ └──────────┘ └───────────────┘  │  │
│  │                                                │  │
│  │  ┌──────────────────────────────────────────┐  │  │
│  │  │         Component Detail Table           │  │  │
│  │  │  (API server, ingress, etcd, kubelet,    │  │  │
│  │  │   routes, nodes, certificates)           │  │  │
│  │  └──────────────────────────────────────────┘  │  │
│  └────────────────────────────────────────────────┘  │
│                        │                             │
│         Console proxy  │  (k8s API calls)            │
│                        ▼                             │
│            Kubernetes / OpenShift API                 │
└─────────────────────────────────────────────────────┘
```

The plugin's **configuration and certificate views run entirely in the
browser** — they use the console's built-in `consoleFetch` /
`useK8sWatchResource` hooks to query the cluster API through the console's
authenticated proxy.

One capability deliberately lives server-side: the **TLS liveness prober**
sidecar. Some OpenShift components and layered operators ship their *own*
TLS stacks (static Go binaries, bundled HAProxy, custom runtimes) whose
negotiation behavior cannot be read from any API object — a TLS-1.2-only
operand with no configuration knob is indistinguishable from a modern one
by inspection, and browsers cannot perform raw TLS handshakes. The prober
therefore runs in-cluster, enumerates TLS-bearing Services and Routes from
the API, and answers with real handshake results:

```
browser plugin ── console proxy ── plugin nginx :9443
                                      └─ /probe/ → tls-prober sidecar :8080
                                                      ├─ lists Services + Routes (its own SA)
                                                      └─ openssl s_client probes
                                                           (TLS 1.2 / TLS 1.3 / X25519MLKEM768)
```

Target selection is derived exclusively from the Kubernetes API — the
prober never accepts hostnames from requests, so it cannot be used as an
SSRF relay. Scans are GET-triggered, throttled (10 concurrent probes,
150-target cap), and cached; scans are readable/triggerable only by
signed-in console users (the console session guards the proxy path).

---

## UI Design

### Navigation

The plugin contributes a nav item **inside the built-in Administration
section** — **Administration → Cryptography**, positioned directly
after **Cluster Settings** (matching where the API server TLS profile is
edited). It does *not* create its own nav section. Nav items join
sections purely by ID string match; the built-in section IDs (`administration`,
its neighbors like `clustersettings`, etc.) come from the console's own
static `console-extensions.json` (verified against `release-5.0`).

### Dashboard Page Layout

#### Summary Cards (top row)

Three status cards, one per crypto dimension:

| Card | Green | Yellow | Red |
|------|-------|--------|-----|
| **TLS Versions** | All components on TLS 1.3 | Mix of TLS 1.2 and 1.3 | Any component below TLS 1.2 or TLS unconfigured |
| **ML-KEM** | All eligible components have ML-KEM–capable config | Some components ready, others not | No PQ key exchange anywhere |
| **ML-DSA** | All certificates use ML-DSA (or hybrid) signatures | Some certs use ML-DSA, others classical | No PQ signatures anywhere |

Each card shows:
- A traffic-light icon (green / yellow / red)
- A count: "N of M components"
- A one-line summary

#### Component Table (main area)

A PatternFly `Table` with one row per cluster component:

| Component | TLS Min | TLS Max | Key Exchange | Signature Algo | PQ Ready | Details |
|-----------|---------|---------|-------------|----------------|----------|---------|
| API Server | 1.2 | 1.3 | X25519 | ECDSA-P256 | ⚠ Partial | → |
| Ingress (default) | 1.2 | 1.3 | X25519MLKEM768 | ECDSA-P256 | ⚠ Partial | → |
| etcd | 1.2 | 1.3 | X25519 | ECDSA-P256 | ✗ No | → |
| Kubelet (worker) | 1.2 | 1.3 | X25519 | ECDSA-P256 | ✗ No | → |
| Node: worker-0 | — | — | — | — | ✓ Policy: FUTURE:+PQ | → |
| Route: my-app | 1.2 | 1.3 | (edge) | RSA-2048 | ✗ No | → |

The **Details** link opens a side panel or detail page showing the full
configuration, raw resource YAML, and remediation hints.

#### Node Crypto Policy Section

A grouped view of nodes by their effective crypto policy:

```
┌─────────────────────────────────────────┐
│  Crypto Policy Distribution             │
│                                         │
│  DEFAULT          ████████░░  3 nodes   │
│  FUTURE:+PQ       ██░░░░░░░░  1 node    │
│  FIPS             ░░░░░░░░░░  0 nodes   │
│                                         │
└─────────────────────────────────────────┘
```

#### Detail tabs

The two long detail views — the live scan and the certificate inventory —
are tabs placed directly under the crypto policy distribution, with the
recommendations after them. Stacked, the two tables pushed the
recommendations a long scroll down on any cluster of real size. Each tab
title carries a count (endpoints probed, certificates) and the live-scan
tab a spinner while a scan runs, so progress is visible from the other
tab. Panels mount on first selection and stay mounted; the hooks live in
the page, so polling does not depend on which tab is open.

On a cluster that hosts an OpenStack (RHOSO) control plane a third tab,
**OpenStack (RHOSO) Cryptography**, is added after the two; it is absent
— not greyed out — everywhere else, and while presence is unknown.

#### Certificate Inventory

Lists TLS secrets with parsed certificate metadata:

- Subject / issuer
- Signature algorithm (RSA-SHA256, ECDSA-SHA384, ML-DSA-65, etc.)
- Key type and size
- Expiry
- PQ status badge

**Async parsing contract** (`useCertificates`): parsing is async (first run
also fetches the `@peculiar/x509` bundle chunk), so the dedup fingerprint
must only be recorded **after** a parse completes without cancellation.
The SDK's watches re-emit new array identities on every websocket event
even when content is unchanged, so early effect runs are routinely
cancelled mid-parse; a cancelled run must leave the fingerprint stale so
the next run re-parses. Recording it up front produced a cold-load bug
where the inventory stayed empty until the page was revisited (remount).

#### Live TLS Liveness Scan

A table of *actual* handshake results from the prober sidecar, one row per
TLS-bearing Service port and TLS-terminated Route:

- Verdict label per endpoint: **TLS 1.3 + ML-KEM** (green), **TLS 1.3**
  (green), **Accepts TLS 1.2** / **TLS 1.2 only** (red — the finding that
  config-based views cannot surface), Not TLS / Unreachable (grey)
- Negotiated key-exchange group when PQ (X25519MLKEM768)
- Summary line with counts + prober OpenSSL version + last-scan timestamp
- Rescan button; results worst-first. A red banner appears when any
  endpoint still accepts TLS 1.2.

This is the ground-truth check for "components shipping their own TLS
code": such endpoints may accept TLS 1.2 even on a TLS 1.3-default
cluster, and no configuration view can tell you that.

Scan semantics under the prober's `DEFAULT:PQ` policy: the prober image
sets its system crypto policy to `DEFAULT:PQ` (`prober/Containerfile`)
so the node agent's Python TLS listener offers the ML-KEM hybrid group —
Python `ssl` follows the system policy. The scan probes run in the same
image, and the generic TLS 1.3 checks invoke `s_client` without a
`-groups` flag, so on RHEL's OpenSSL they offer the hybrid groups
implicitly too: a server that negotiates `X25519MLKEM768` during the
plain TLS 1.3 probe shows the group on its row, and a server that only
completes handshakes with a hybrid group passes the generic check
instead of failing it. This is deliberate — the scan reports what a
current, PQ-capable client actually negotiates — but verdicts can differ
from a prober image without the PQ policy.

---

#### OpenStack (RHOSO) Cryptography

Shown only when the prober finds an `OpenStackControlPlane`. The generic
scan selects ports that *look* like TLS (443, 8443, names containing
"https"/"tls"). OpenStack services do not follow that convention —
Keystone is 5000, AMQPS 5671, Galera 3306 behind STARTTLS, the OVN
databases 6641/6642 — so on a cluster hosting RHOSO almost none of the
control plane is graded. The tab is a second, RHOSO-only scan:

- **Presence is tri-state.** Control planes listed → present; the CRD
  does not exist (404) → not present; the listing was denied or failed →
  unknown, which is never rendered as "not installed" — the tab is simply
  absent. Without `deploy/rhoso-rbac.yaml` the listing is denied, so the
  feature is opt-in and costs a default install one denied list call a
  minute while the page is open.
- **Every TCP port of every Service** in the control plane's namespace is
  a target, so plaintext ports are *reported* (verdict "No TLS") instead
  of skipped. MySQL ports are probed through STARTTLS. Galera's
  replication port (4567) is not declared by its Service and is added
  explicitly, marked "not declared by the Service".
- **Per port:** TLS 1.2 / TLS 1.3 acceptance, the negotiated cipher and
  key-exchange group, and the served leaf certificate's key, signature,
  issuer and expiry — parsed from `openssl s_client` output; no
  certificate contents leave the prober.
- **Configured, next to observed:** the control plane's public-endpoint
  and service-to-service TLS switches and its certificate authorities,
  the dataplane node sets' TLS switch (configured value only — compute
  nodes are not probed), and a summary of the cert-manager Certificates.
- **Findings** are derived in the browser (`src/utils/rhoso.ts`): a TLS
  switch that is off in a custom resource, plaintext service ports
  (metrics and DNS ports separately), weak TLS 1.2 ciphers, TLS 1.2
  acceptance, no ML-KEM anywhere, certificates near expiry, classical
  signatures, and a standing note that dataplane nodes are not probed.

Service names are mapped to components (Identity, Compute, Messaging …)
by name prefix, and ports to a purpose by number; both tables are in
`prober/prober.py` and reflect RHOSO 18.0. An unknown Service lands in
"Other" and is still probed.

The scan uses the generic scan's limits: same concurrency, per-probe
timeout and rescan cooldown, at most 300 targets, one scan at a time. A
refresh during a scan chains one rescan behind it; one inside the
cooldown starts nothing.
The rescan trigger is a path (`/rhoso/refresh`), not a query string.

## Component Breakdown

```
src/
├── index.ts                        # Plugin entry — registers extensions
├── components/
│   ├── CryptoDashboardPage.tsx      # Main dashboard page component
│   ├── CryptoDashboardPage.css      # Page-level styles
│   ├── SummaryCards/
│   │   ├── StatusCard.tsx           # Reusable traffic-light status card
│   │   ├── TlsStatusCard.tsx        # TLS version summary card
│   │   ├── MlKemStatusCard.tsx      # ML-KEM readiness card
│   │   └── MlDsaStatusCard.tsx      # ML-DSA readiness card
│   ├── ComponentTable/
│   │   └── ComponentTable.tsx       # Main component table
│   │   # Planned: ComponentDetailPanel.tsx (slide-out detail — Phase 4)
│   ├── CryptoPolicy/
│   │   └── CryptoPolicySection.tsx  # Node crypto policy distribution view
│   └── Certificates/
│       └── CertificateInventory.tsx # Cert listing with PQ badges
│       # Planned: CertificateDetail.tsx (single cert view — Phase 4)
├── hooks/
│   ├── useClusterCryptoConfig.ts    # Aggregates all crypto data (top-level)
│   ├── useTlsProfiles.ts           # Watches APIServer, Ingress, Kubelet, Etcd TLS
│   ├── useCryptoPolicy.ts          # Derives node PQ facts from OS image + role labels
│   └── useCertificates.ts          # Watches TLS secrets (5 namespaces), parses certs
├── utils/
│   ├── certParser.ts               # PEM parsing and algorithm extraction
│   ├── tlsProfiles.ts              # Named profile → concrete cipher list
│   ├── pqDetection.ts              # ML-KEM / ML-DSA detection logic
│   ├── pqReadiness.ts              # Pure function: aggregate PQ readiness computation
│   └── constants.ts                # Cipher suite names, algorithm OIDs, etc.
├── models/
│   ├── types.ts                    # TypeScript interfaces
│   └── resources.ts                # K8s resource model references
```

> **Note:** `computePqReadiness` (in `utils/pqReadiness.ts`) is a pure
> function, not a React hook. The caller (`useClusterCryptoConfig`)
> wraps it in `useMemo` to avoid redundant recalculation.

---

## Technology Stack

| Layer | Choice | Rationale |
|-------|--------|-----------|
| Framework | React 18 + TypeScript | Console SDK requirement |
| UI library | PatternFly 6 | Console 4.23 standard; components are shared with the console host at runtime via Module Federation |
| Console integration | `@openshift-console/dynamic-plugin-sdk` 4.23.x | Required for dynamic plugins; targets the current stable console |
| Build | Webpack 5 + `@openshift-console/dynamic-plugin-sdk-webpack` | Standard console plugin build chain |
| Certificate parsing | `@peculiar/x509` (or `asn1js` + `pkijs`) | Client-side X.509 parsing for signature algorithm extraction |
| Container | `nginx` serving static assets | Standard console plugin deployment pattern |

---

## Testing

`npm test` runs every suite; each is also invocable on its own. Check
counts are deliberately NOT duplicated here — every run prints live
per-suite totals, and hand-maintained numbers in docs drifted three
times before we stopped writing them down. What this section pins is
WHAT each suite covers:

`npm run test:detection` compiles the `src/utils` pipeline to plain
CommonJS (tsconfig.test.json) and runs `scripts/test-cert-detection.cjs`
across seven areas:

1. **Certificate parsing** — real fixture certificates (including an
   OpenSSL 3.5–generated ML-DSA-65 cert) run through the actual parser:
   OID → friendly-name mapping, key sizes (RSA / P-256 / P-384), chain
   bundles, malformed-base64 and non-PEM rejection, and the 20-cert
   bundle cap (DoS guard).
2. **Node OS PQ inference** — RHCOS 9.8/9.4, RHEL 10, and
   missing/unparseable OS images.
3. **ML-KEM inference** — role-to-node mapping, unlabelled-node
   fallback, unknown-tier handling, enabled/enforced vs. offered
   (partials), TLS 1.3 gating.
4. **TLS profile matrix** — Old/Intermediate/Modern/Custom profiles,
   `VersionTLSxx` parsing, OCP version → platform default (4.x
   Intermediate, ≥5.0 Modern).
5. **Integration scenarios** — the full pure pipeline
   (resolve → components → inference → aggregates) against two whole
   clusters: the live-verified OpenShift 5.0.3 validation cluster
   (TLS 1.3 minimum + ML-KEM everywhere, classical certificates), and
   an OCP 4.19 / RHCOS 9.4 cluster guarding against 4.x behavior
   regressions.
6. **Secret fingerprint** — the watch-churn dedup contract behind the
   inventory fix: stable across identity churn/reordering, changes on
   resourceVersion or membership changes.
7. **Live-probe summarization** — verdict counting (`legacy` headline),
   worst-first display ordering.

`npm run test:hooks` (vitest, jsdom, React Testing Library) runs
**hook and component tests** — added after round two of review,
prompted by two production bugs shipped through exactly this layer:
the `useTlsProbe` fetch-mode state machine (regression: the v0.2.4
trigger that never sent `?refresh=1`), the `useCertificates` parse
lifecycle including the cancel-then-skip-mid-churn race, and the
`useTlsProfiles` component construction across cluster versions
(including the unreadable-ClusterVersion -> Unknown fix). Component
tests assert human-visible outputs — badges, banners, counts, notes —
and a full-page smoke test guards page assembly. The watches and
parser are mocked with controllable data, so the interleavings are
deterministic.

`npm run test:manifests` runs **manifest and configuration
consistency checks**: the nginx config exists in three copies (baked
image, runtime ConfigMap, and docs) and drift broke the manifest once —
the test asserts the inline ConfigMap is byte-identical to
`deploy/nginx.conf` and pins the TLS 1.3 / ML-KEM / loopback-proxy
properties (it caught real drift on its first run). The same script is
a **security-posture gate**: the prober ClusterRole must remain exactly
`services`+`routes` get/list, pod/container securityContext blocks and
pinned quay image references are required — widening any of it fails
CI.

`npm run test:probe` runs the **prober sidecar tests**: the pure
`--selftest` (TLS-port selection from Service ports, verdict mapping,
`s_client` output parsing, and the group-extraction that drives ML-KEM
detection) plus state-machine tests that drive the REAL HTTP handler
on an in-process ephemeral server with faked collaborators —
self-start, rescan cooldown, rerun chaining, error classification, and
the JSON payload contract pinned to the TypeScript `TlsProbeStatus`
interface (cross-language drift guard).

**`npm run smoke:cluster`** is the live-cluster release ritual,
scripted (NOT part of `npm test` or CI — it needs a real cluster and an
authenticated `oc`): deployment health, image-tag and served-manifest
version consistency against the release, prober health, the
server-authoritative scan trigger, the plugin's OWN pq-ready +
X25519MLKEM768 posture (dogfooding the very checks the dashboard
sells), TLS 1.2 rejection, and loopback-only enforcement of the prober
listener proven from a second pod.

**Not covered** by these harnesses (documented honestly): the real
`useK8sWatchResource` wiring against a live cluster API, PatternFly
rendering, and browser E2E behavior — the hook tests mock the SDK
watches, so they pin orchestration logic, not connectivity (the smoke
script covers the deployed reality end to end instead).

Fixtures are throwaway certs with no real material; only public
certificates (never private keys) are committed under `tests/fixtures/`.

---

## Deployment

The plugin is deployed as a standard OpenShift dynamic console plugin:

1. **Build** the plugin into static JS/CSS assets.
2. **Containerize** with an nginx image that serves the assets.
3. **Deploy** via a `Deployment` + `Service` in the cluster.
4. **Register** via a `ConsolePlugin` CR that tells the console where to load
   the plugin from.

```yaml
apiVersion: console.openshift.io/v1
kind: ConsolePlugin
metadata:
  name: crypto-dashboard
spec:
  displayName: "Cryptography"
  backend:
    type: Service
    service:
      name: crypto-dashboard
      namespace: crypto-dashboard
      port: 9443
      basePath: /
```

---

## Phased Delivery

### Phase 1 — TLS Profile Dashboard (MVP)
- Scaffold the plugin (build, deploy, register).
- Read `APIServer`, `IngressController`, `KubeletConfig` TLS profiles.
- Render summary cards and component table with TLS version info.
- Basic "PQ Ready" column (always "No" until Phase 2 data is available).

### Phase 2 — Post-Quantum Readiness
- Parse TLS secrets for certificate signature algorithms.
- Detect ML-KEM–capable cipher suites / key exchange groups in TLS config.
- Detect ML-DSA certificate signatures.
- Light up the ML-KEM and ML-DSA summary cards with real data.

### Phase 3 — Node Crypto Policy
- Read `MachineConfig` for `/etc/crypto-policies/` state.
- Display per-node crypto policy level.
- Show policy distribution bar chart.

### Phase 4 — Remediation Guidance
- For each "not ready" component, suggest the specific configuration change.
- Link to OpenShift documentation.
- Optional: "Apply" button to patch resources (requires RBAC).

---

## RBAC Requirements

The plugin runs with the **logged-in user's credentials**. It needs no
cluster-admin privileges itself; it simply cannot show data the user lacks
permission to read. For full functionality the user needs:

| Resource | Verbs | Scope | Why |
|----------|-------|-------|-----|
| `apiservers.config.openshift.io` | `get` | cluster | Read API server TLS config |
| `ingresscontrollers.operator.openshift.io` | `list`, `get` | `openshift-ingress-operator` | Read ingress TLS config |
| `kubeletconfigs.machineconfiguration.openshift.io` | `list`, `get` | cluster | Read kubelet TLS config |
| `etcds.operator.openshift.io` | `get` | cluster | Read etcd TLS config |
| `nodes` | `list` | cluster | Read node metadata / crypto policy annotations |
| `machineconfigs.machineconfiguration.openshift.io` | `list`, `get` | cluster | Read crypto policy files |
| `secrets` | `list`, `get` | see below | Read TLS certificates (**namespace-scoped**) |
| `routes.route.openshift.io` | `list` | all namespaces | Read route TLS config |

### Secret access — namespace-scoped only

The plugin watches Secrets in exactly **five** namespaces:

1. `openshift-config`
2. `openshift-ingress`
3. `openshift-etcd`
4. `openshift-kube-apiserver`
5. `openshift-apiserver`

RBAC bindings **must** grant `secrets` read only in these namespaces — never
cluster-wide. This limits exposure: only TLS serving certificates in
well-known operator namespaces are read, not application secrets.

Additional safeguards enforced in code:

- **Private key exclusion.** Only `data["tls.crt"]` (the public cert chain)
  is read and stored in React state. The `tls.key` field is never accessed.
  The TypeScript `TlsSecretResource` interface intentionally excludes it.
- **Type filtering.** Only Secrets of type `kubernetes.io/tls` are processed;
  all other Secret types are discarded before parsing.
- **Parse limits.** Certificate bundles are capped at 20 PEM blocks per
  Secret to prevent CPU exhaustion from abnormally large chains.

### Access control guidance

This dashboard aggregates the full cryptographic configuration of the
cluster (TLS profiles, cipher suites, certificate algorithms, node crypto
policies). While each piece is already available to anyone who can read the
underlying resources, the aggregated view is a valuable reconnaissance
target. **Restrict dashboard access to `cluster-admin` or dedicated
`security-auditor` roles.** The plugin degrades gracefully when the user
lacks permissions — components simply show as "Unknown."

### Node FIPS agent

The optional agent DaemonSet (`deploy/node-agent.yaml`) has **no RBAC at
all**: its ServiceAccount exists only so the pods do not run as `default`,
and token automount is off. It runs under the restricted-v2 SCC with no
host mounts or namespaces. Collecting from it adds nothing to the prober's
ClusterRole either (agents are found through DNS). Viewers need `get` on
`machineconfigs` for the configured fallback; without it the card relies
on the agents alone.

### OpenStack (RHOSO) reader

The optional `deploy/rhoso-rbac.yaml` binds a second read-only ClusterRole
to the prober's ServiceAccount: `get`/`list` on `openstackcontrolplanes`,
`openstackdataplanenodesets` and cert-manager `certificates`. No Secrets,
no core-group resources; the Services of the control plane namespace are
already covered by the prober's own role. Viewers need nothing extra —
the browser reads the tab from the prober, not from the API.

### Prober service account

Unlike the browser views, the TLS liveness prober authenticates as its own
ServiceAccount (`crypto-dashboard-prober`, `deploy/rbac.yaml`), with a
read-only ClusterRole: `get`/`list` on `services` (cluster-scoped, to find
TLS ports) and `routes` (route hosts + termination). No secrets, no pods,
no writes. Scope note: cluster-wide Service *names* are visible to the SA —
acceptable for a read-only enumerator; tighten to per-namespace roles only
if your threat model disagrees.

---

## Architectural Review Findings (addressed)

The following issues were found during architectural review and have been
fixed in the codebase:

### Critical (fixed)

1. **Nav section mismatch** — `console-extensions.json` href pointed to
   `"section": "admin"` instead of `"crypto-dashboard-section"`. The link
   would render under the wrong nav section. **Fixed:** corrected to match
   the section extension ID.

2. **Certificate hook watched only 2 of 5 namespaces** — `useCertificates`
   declared 5 namespaces in `WATCHED_NAMESPACES` but only created
   `useK8sWatchResource` calls for `openshift-config` and
   `openshift-ingress`. Certificates in `openshift-etcd`,
   `openshift-kube-apiserver`, and `openshift-apiserver` were silently
   missed. **Fixed:** added all 5 namespace watchers.

3. **`usePqReadiness` was not a hook** — Named `use*` but was a pure
   function taking arguments and using no React primitives. This caused
   unnecessary recalculation on every render. **Fixed:** renamed to
   `computePqReadiness` in `utils/pqReadiness.ts`, wrapped in `useMemo`
   in the calling hook.

### Important (fixed)

4. **Route hook missing** — The design lists Routes as a data source and
   `'route'` exists in the `ClusterComponent` type, but no hook watches
   Routes. **Status:** documented as Phase 2 work; the type is ready, the
   hook will be added when Route TLS inspection is implemented.

5. **useEffect dependency instability** — `configSecrets` / `ingressSecrets`
   are new array references on every watch update, causing continuous async
   parse storms. **Fixed:** added `useMemo` over the merged list and a
   `resourceVersion`-based fingerprint to skip redundant parses; added
   cleanup via cancellation flag.

6. **`plugin-metadata.ts` was not the SDK metadata source** — The console
   SDK webpack plugin reads plugin metadata from a `consolePlugin` key in
   `package.json`, not from a separate file. **Fixed:** metadata moved to
   `package.json` (`consolePlugin` key, matching the upstream
   `dynamic-demo-plugin` template); `plugin-metadata.ts` removed.

7. **Node `group` ambiguity** — `NodeModel.apiGroup || undefined` obscured
   intent for core API resources. **Fixed:** explicit `group: undefined`.

8. **Containerfile `npm ci` without lockfile** — `package-lock.json` was in
   `.gitignore`, so `npm ci` would fail in the container build. **Fixed:**
   removed `package-lock.json` from `.gitignore`; Containerfile now falls
   back to `npm install` when no lockfile is present.

### Minor (fixed)

9. **Missing Phase 4 components** — `ComponentDetailPanel` and
    `CertificateDetail` referenced in design but not scaffolded. **Status:**
    noted as planned Phase 4 work in the component breakdown above.

10. **`react`/`react-dom` in `dependencies`** — Console provides these at
    runtime; bundling them doubles the size. **Fixed:** moved to
    `peerDependencies` along with PatternFly packages.

11. **PF5 CSS token names** — Some `--pf-t--` tokens may not exist verbatim.
    **Status:** will verify against PF5 token docs at build time; fallback
    is safe (browser uses inherited value).

12. **`Old` profile deprecation** — `Old` profile maps to TLS 1.0 min,
    which is correct per OCP API, but `Old` is deprecated since OCP 4.14.
    **Status:** documented; detection logic correctly handles it.

---

## Security Review Findings (addressed)

See [SECURITY-REVIEW.md](SECURITY-REVIEW.md) for the full security review.
Key findings that have been addressed:

1. **Secret data exposure** — TLS private keys (`tls.key`) are present in
   the Secret resources we watch. The code only reads `tls.crt` (the public
   certificate chain) and never accesses `tls.key`. This is enforced by the
   `SecretResource` interface shape, but we have added a defensive note.

2. **RBAC boundary** — The plugin uses the logged-in user's credentials via
   the console proxy. It cannot see resources the user lacks access to. No
   service account or elevated privileges are used. This is by design.

3. **Certificate parsing trust boundary** — `@peculiar/x509` parses
   untrusted ASN.1 data from cluster secrets. Each certificate parse is
   wrapped in try/catch to prevent a malformed cert from crashing the
   dashboard. The library runs in the browser sandbox.

4. **No outbound network calls** — The plugin makes no calls outside the
   cluster API. All data flows through the console's authenticated proxy.

---

## Open Questions

1. **Certificate parsing in-browser** — *Resolved (Phase 2).* `@peculiar/x509`
   is used and verified: it parses cert chains from base64 PEM correctly and
   degrades gracefully on malformed input. It adds ~210 KiB to the plugin
   bundle (an isolated vendor chunk).

2. **ML-KEM / ML-DSA OIDs** — *Resolved (Phase 2).* `@peculiar/x509` (1.12)
   does **not** recognize FIPS 203/204 algorithm OIDs: for such certificates
   it returns the raw OID dotted string (e.g. `2.16.840.1.101.3.4.3.18`) in
   `algorithm.name`. The hardcoded OID constants in
   `src/utils/constants.ts` are therefore required and correct; detection
   maps OIDs to friendly names (ML-DSA-44/65/87, ML-KEM-512/768/1024) and is
   verified empirically against an OpenSSL 3.5–generated ML-DSA-65
   certificate (`npm run test:detection`).

3. **Scalability**: Clusters with thousands of routes or secrets need
   pagination / lazy loading in the certificate inventory.

4. **MachineConfig readability**: The rendered MachineConfig embeds file
   contents as base64-encoded Ignition payloads. Extracting
   `/etc/crypto-policies/` state requires decoding Ignition JSON.

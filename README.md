# OpenShift Console Cryptography Plugin

A dynamic console plugin for OpenShift that gives cluster administrators a
holistic view of their cluster's cryptographic posture: **which TLS protocol
versions are actually served, where post-quantum key exchange (ML-KEM) is in
use, and where certificates still rely on classical signatures (vs ML-DSA)**.

Built and validated against OpenShift 5.0 (console plugin SDK 4.23.x,
PatternFly 6, React 18). Apache-2.0 licensed.

## Why

Post-quantum migration guidance (NIST FIPS 203/204, CNSA 2.0, NSA's
immediate-transition advisory) makes the cluster's cryptographic stance an
audit question, not a curiosity. But stance is fragmented across config
objects — and *provably invisible there*: components and layered operators
that ship their own TLS stacks (static Go binaries, bundled servers) may
still accept TLS 1.2 with no configuration surface to reveal it. On a fully
current OpenShift 5.0 cluster, live scanning found 12 such endpoints,
including platform operators. Configuration inspection cannot find them;
actual handshakes can.

The corresponding product request is filed as
[RFE-10263](https://issues.redhat.com/browse/RFE-10263).

## What the dashboard shows

- **Cluster Cryptography** page under **Administration → Cryptography**
- **Three summary cards** — TLS protocol readiness, ML-KEM key exchange,
  ML-DSA signatures
- **Component table** — API server, ingress controllers, kubelet configs,
  etcd: resolved TLS minimums (per profile and, when unset, per platform
  default *for the cluster's OCP version* — 5.x defaults to Modern/TLS 1.3),
  ML-KEM capability inferred from node OS facts, with reasoning shown
- **Node policy** — per-node PQ inference (RHCOS ≥ 9.8 / RHEL ≥ 10 ship
  OpenSSL 3.5, whose DEFAULT policy enables ML-KEM hybrid TLS 1.3 groups)
- **FIPS mode** — the kernel FIPS flag of every node, read on the node by
  an optional unprivileged node agent (observed), with the rendered
  MachineConfig's `spec.fips` as the fallback (configured); a node where
  the two disagree is named. Missing data reads as *not detected*, never
  as *disabled*
- **Certificate inventory** — certificates from TLS secrets parsed
  in-browser; signature algorithms mapped from OIDs (FIPS 204 OIDs surface
  as raw dotted strings in most X.509 libraries — handled explicitly)
- **Live TLS liveness scan** — ground truth from an in-cluster prober
  sidecar: per-endpoint handshakes (TLS 1.2 / TLS 1.3 / X25519MLKEM768),
  verdicts like *Accepts TLS 1.2*, worst-first ordering, on-demand rescan
- **OpenStack (RHOSO) cryptography** — only on clusters that host Red Hat
  OpenStack Services on OpenShift, and only with the optional reader role:
  every TCP port of every Service in the control plane namespace is probed
  (API, AMQPS, Galera behind STARTTLS, OVN — ports the cluster-wide scan
  does not select), with the negotiated cipher, key-exchange group and
  served certificate, plaintext ports reported as such, next to the TLS
  settings of the control plane and its cert-manager certificates

For design rationale, detection limits, and the validation history, see
[docs/DESIGN.md](docs/DESIGN.md) and
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## Architecture

- **Browser side** (the plugin bundle — static assets served from the plugin
  pod) — reads
  cluster config and certificates through the console's authenticated proxy
  (`useK8sWatchResource` / `consoleFetch`). No backend needed for the
  configuration and certificate views.
- **TLS prober sidecar** — a stdlib-only Python HTTP service in the plugin
  pod that enumerates TLS-bearing Services and Routes from the Kubernetes
  API and performs real OpenSSL handshakes. The browser reaches it only
  through the console's `/api/plugins/crypto-dashboard/probe/` proxy path
  (console-session gated). Probe targets come exclusively from the API —
  request parameters never influence them — so the prober cannot be used as
  an SSRF relay. Scans are bounded (150 targets, 10 concurrent, 5s timeouts,
  one scan at a time, cached). Triggering is server-authoritative: the
  prober starts a scan by itself if none has ever run, so a stuck client
  cannot leave the view empty; `?refresh=1` requests a forced re-scan.

- **Node FIPS agent** (optional DaemonSet, `deploy/node-agent.yaml`) — the
  prober image started with `--node-agent`, one pod per node, reporting
  only that node's `/proc/sys/crypto/fips_enabled`. The flag is not
  namespaced, so the pod needs no privilege, host mount, host namespace or
  API token (restricted-v2 SCC). The sidecar finds the agents by resolving
  their headless Service (no extra RBAC) and asks each over TLS 1.3,
  verified against the service CA; a NetworkPolicy admits only the
  dashboard pod. The browser reads the result at
  `/api/plugins/crypto-dashboard/probe/nodes`.

```
console browser ── console proxy ── plugin nginx :9443
                                      └─ /probe/ → tls-prober sidecar :8080
                                                      ├─ lists Services + Routes (own SA: read-only)
                                                      ├─ openssl s_client probes (TLS1.2 / TLS1.3 / ML-KEM)
                                                      └─ /nodes → node agents :8444 (TLS 1.3, service CA)
                                                                    └─ kernel FIPS flag of each node
```

## Repository layout

```
src/        Plugin source (React hooks/components, pure utils, models)
prober/     TLS liveness prober (Python sidecar + Containerfile)
deploy/     Namespace, Deployment (2 containers), Service, ConfigMap,
            ConsolePlugin CR, prober RBAC, optional node FIPS agent,
            optional RHOSO reader role
docs/       DESIGN.md, SECURITY-REVIEW.md
scripts/    Detection test driver (runs the real compiled utils)
tests/      Fixture certificates (throwaway, public .crt files only)
```

## Build & test

Requires Node.js ≥ 20.11.

```sh
npm ci             # or npm install (package-lock.json is committed)
npm run build      # production webpack build into dist/
npm run typecheck  # strict TypeScript
npm run lint
```

Tests exercise the *compiled* utility pipeline — the same code the plugin
runs — not a reimplementation:

```sh
npm test                 # everything below in one command; live per-suite
                         # check totals print on every run
npm run test:detection   # cert parsing (incl. a real ML-DSA-65 fixture
                         # generated with OpenSSL 3.5), node OS PQ
                         # inference, ML-KEM component inference, TLS profile
                         # matrix, OCP-version platform defaults, watch-churn
                         # fingerprint, live-probe summarization, and two
                         # whole-cluster integration scenarios
npm run test:hooks       # React hooks AND component rendering (vitest) —
                         # probe fetch-mode state machine, cert parse
                         # lifecycle under mid-parse churn, component
                         # construction across cluster versions, badge/banner
                         # mapping, and a full-page smoke test
npm run test:manifests   # nginx three-copy identity + a security posture
                         # gate — the prober ClusterRole must remain exactly
                         # services+routes get/list, securityContext blocks
                         # and pinned image refs required
npm run test:probe       # the prober's pure logic (port selection, verdict
                         # mapping, s_client parsing), state-machine tests
                         # over a real in-process HTTP server — self-start,
                         # rescan cooldown, rerun chaining, error
                         # classification, the JSON payload contract shared
                         # with the TypeScript TlsProbeStatus interface —
                         # plus integration tests driving REAL openssl
                         # handshakes against in-process TLS servers
                         # (legacy-1.2, modern-1.3, plaintext, closed-port,
                         # and ML-KEM group negotiation where the local
                         # OpenSSL supports it)
```

**Cluster smoke test** (NOT part of `npm test` or CI — needs a live
cluster and an authenticated `oc`): `npm run smoke:cluster` scripts the
full release-verification ritual — deployment health, image/manifest
version consistency, prober health and server-authoritative scan
triggering, the plugin's OWN PQ posture (dogfood: pq-ready +
X25519MLKEM768), TLS 1.2 rejection, and loopback-only enforcement of
the prober listener verified from a second pod. `--apply` applies the
manifests and waits for rollout first; the expected version defaults
to `consolePlugin.version` in package.json.

CI (GitHub Actions) runs lint, typecheck, the production build, and all
suites on every push and pull request.

Fixture certificates are throwaway test material generated for this project;
private keys are never committed.

## Deploy

Requires an OpenShift cluster (built for a 5.x console).

### Quick start — prebuilt images

Prebuilt images are published on Quay — release-tagged (see [releases](https://github.com/xsgordon/openshift-console-crypto-plugin/releases)) plus `latest`:

- `quay.io/xsgordon/openshift-console-crypto-plugin` — frontend
- `quay.io/xsgordon/openshift-console-crypto-plugin-tls-prober` — sidecar

The manifests reference them directly, so deployment is three commands —
RBAC first (the prober's ServiceAccount), then the pod, then the plugin:

```sh
oc apply -f deploy/rbac.yaml
oc apply -f deploy/deployment.yaml
oc apply -f deploy/consoleplugin.yaml
```

Optionally, to read FIPS mode from each node rather than from
MachineConfig only (needs a prober image that includes `--node-agent`,
i.e. v0.2.11 or later; older images start the scan server instead and
every agent stays NotReady):

```sh
oc apply -f deploy/node-agent.yaml
```

Optionally, on a cluster that hosts an OpenStack (RHOSO) control plane,
to get the OpenStack tab (read access to the OpenStack control plane and
node set resources and to cert-manager Certificates — no Secrets):

```sh
oc apply -f deploy/rhoso-rbac.yaml
```

### Build from source

```sh
podman build -t crypto-dashboard:vX.Y.Z .
podman build -t tls-prober:vX.Y.Z -f prober/Containerfile

# Push to a registry your cluster can reach, then update the two image
# references in deploy/deployment.yaml (and the prober reference in
# deploy/node-agent.yaml, if used) to match. Example with the
# cluster's integrated registry:
oc registry login
REG=$(oc get route default-route -n openshift-image-registry -o jsonpath='{.spec.host}')
podman tag crypto-dashboard:vX.Y.Z $REG/crypto-dashboard/crypto-dashboard:vX.Y.Z
podman tag tls-prober:vX.Y.Z    $REG/crypto-dashboard/tls-prober:vX.Y.Z
podman push $REG/crypto-dashboard/crypto-dashboard:vX.Y.Z
podman push $REG/crypto-dashboard/tls-prober:vX.Y.Z
```

Notes:

- OpenShift 5.x auto-loads existing `ConsolePlugin` CRs (no 4.x-style
  `spec.plugins` allowlist).
- The custom CA from a registry default-route may need to be trusted for
  an integrated-registry push (see `containers/certs.d`).
- The plugin pod runs two containers: nginx serving the plugin assets with
  TLS 1.3-only and an explicit `X25519MLKEM768` curve list, and the prober.
- RBAC for the *browser* views is simply the logged-in user's own
  permissions — the plugin degrades gracefully without them. The prober's
  ServiceAccount gets a read-only ClusterRole (list Services and Routes).

## Security notes

Highlights (full analysis in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md)):

- Private key material (`tls.key`) is never read, stored, or rendered;
  only `tls.crt` (public chains) is parsed
- Certificate parsing is fail-safe: base64/PEM validation, 20-cert bundle
  cap, per-cert try/catch — a malformed secret cannot crash the dashboard
- The prober cannot be aimed at arbitrary hosts; every scan target is
  derived from the Kubernetes API
- Prober output carries endpoint names, ports, and verdicts — no
  certificate contents or handshake transcripts
- The OpenStack tab needs an optional, separate, read-only role (three
  custom-resource types, no Secrets); its scan targets come from the
  Kubernetes API like every other target, and the default install's
  rights do not change
- The node FIPS agent is unprivileged (no host mounts or namespaces, no
  API token, read-only root filesystem), serves one boolean per node over
  TLS 1.3, and is reachable only from the dashboard pod; the sidecar
  accepts an answer only from a pod holding the agents' service-CA
  certificate and relays only validated fields

## Related

- [RFE-10263](https://issues.redhat.com/browse/RFE-10263) — the product
  request this prototype validates
- [docs/DESIGN.md](docs/DESIGN.md) — architecture, detection model, known
  limitations, phased history

## License

Apache-2.0 — see [LICENSE](LICENSE).

# Security Review — Crypto Dashboard Plugin

Review performed on the initial scaffold. This document records findings,
mitigations applied, and residual risks.

## Threat Model

The plugin's configuration and certificate views are **browser-only**.
As of v0.2.0 there is additionally one deliberately-scoped backend
component, the **TLS liveness prober sidecar** (see finding #7). It has:

- **No outbound network calls from the browser plugin** — all data flows
  through the console's authenticated API proxy.
- **No persistent storage** — no database, no localStorage of sensitive data.
- **No user input that reaches the API** — the dashboard is read-only.

The attack surface is:

1. The plugin's JavaScript running in the console's browser context.
2. Data read from the cluster API and rendered in the UI.
3. Third-party dependencies bundled into the plugin.
4. The prober sidecar (new in v0.2.0) — analyzed below.

---

## Findings

### 1. Secret Data Handling — MEDIUM RISK (mitigated)

**Finding:** The `useCertificates` hook watches `Secret` resources of type
`kubernetes.io/tls`. These secrets contain both `tls.crt` (public
certificate chain) and `tls.key` (private key). The private key data is
transmitted to the browser as part of the watch response.

**Mitigation:**
- The code **never reads `tls.key`** — only `tls.crt` is accessed.
- The `TlsSecretResource` TypeScript interface **intentionally excludes
  `tls.key`** from its type definition, so accessing it would be a
  compile-time error.
- Only Secrets of type `kubernetes.io/tls` are processed; all others are
  discarded before parsing.
- The private key data is present in the API response but is not stored,
  displayed, logged, or transmitted anywhere by the plugin code.

**Residual risk:** The browser's JavaScript heap contains the full Secret
object including `tls.key` while the watch is active. This is inherent to
any console plugin that watches Secrets — the console's own certificate
views have the same exposure. The user must already have RBAC access to
read these secrets.

**Recommendation:** In Phase 2, consider whether a backend proxy component
that strips `tls.key` before sending data to the browser would be
worthwhile for defense-in-depth. For the MVP, the current approach matches
what the console itself does.

### 2. Certificate Parsing of Untrusted Data — LOW RISK (mitigated)

**Finding:** The `@peculiar/x509` library parses ASN.1/DER data from
cluster secrets. While these secrets are managed by the cluster (not user
input), a compromised or malformed certificate could contain crafted ASN.1
payloads.

**Mitigation:**
- Each certificate parse is wrapped in `try/catch` with a `console.warn`.
- A malformed certificate is skipped; it does not crash the dashboard or
  prevent other certificates from being displayed.
- The library runs in the browser sandbox with no access to system
  resources.
- The parsed data (subject, issuer, algorithm names) is rendered as text
  in PatternFly components, which handle HTML escaping.

**Residual risk:** A specially crafted certificate could potentially trigger
a DoS via CPU-intensive ASN.1 parsing. This is mitigated by:
- The browser's execution model (the tab becomes unresponsive, not the
  cluster).
- A hard cap of 20 PEM blocks per Secret (`MAX_PEM_BLOCKS` in
  `certParser.ts`), preventing abnormally large bundles from stalling
  the UI.
- A defensive `try/catch` around the `atob()` base64 decode, so
  invalid base64 is logged and skipped rather than throwing.

### 3. Cross-Site Scripting (XSS) — LOW RISK (mitigated)

**Finding:** Certificate subjects, issuers, and algorithm names from the
cluster API are rendered in the UI. These could theoretically contain
HTML/script payloads if a certificate were maliciously crafted.

**Mitigation:**
- React's JSX rendering escapes all string values by default.
- PatternFly components (`Label`, `Td`, etc.) do not use
  `dangerouslySetInnerHTML`.
- No `innerHTML` or equivalent is used anywhere in the codebase.

**Residual risk:** None for the current implementation. Future changes must
maintain this discipline.

### 4. Dependency Supply Chain — LOW RISK (accepted)

**Finding:** The plugin depends on:
- `@peculiar/x509` — well-maintained X.509 library
- `@openshift-console/dynamic-plugin-sdk` — Red Hat maintained
- `@patternfly/*` — Red Hat maintained
- Standard build tooling (webpack, typescript, eslint)

**Mitigation:**
- All runtime dependencies are from known publishers.
- `@peculiar/x509` is the only non-Red-Hat runtime dependency; it has no
  native modules and runs entirely in JavaScript.
- Dependencies are pinned in `package.json` with caret ranges.
- `npm audit` should be run as part of CI.

**Recommendation:** Add `npm audit` to the CI pipeline. Consider
vendoring `@peculiar/x509` if supply chain policy requires it.

### 5. RBAC — Design Consideration (no code issue)

**Finding:** The plugin documentation lists the RBAC requirements correctly.
The plugin runs with the logged-in user's credentials and cannot access
resources the user cannot see.

**Note:** A user who can read Secrets in `openshift-config`,
`openshift-ingress`, etc. can already see the private keys through the
console's built-in Secret viewer. This plugin does not expand the user's
access surface.

### 6. Serving Infrastructure — LOW RISK (hardened)

**Finding:** The plugin is served via nginx with TLS using OpenShift's
service serving certificates. The initial nginx config relied on default
protocol/cipher selection — inadequate for a crypto-focused dashboard.

**Mitigation (hardened):**
- TLS is mandatory (port 9443, SSL only).
- **Explicit TLS hardening:** `ssl_protocols TLSv1.2 TLSv1.3` with a
  curated AEAD-only cipher list; `ssl_prefer_server_ciphers on`;
  session tickets disabled.
- **Security headers:** `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`,
  `Content-Security-Policy` restricting scripts and styles to `'self'`.
- **Dotfile blocking:** `location ~ /\.` returns 404.
- The serving certificate is auto-generated by OpenShift's service CA.
- The nginx config does not enable directory listing or server tokens.
- The container runs as non-root (UID 1001).

---

### 7. TLS Liveness Prober Backend — MEDIUM RISK (mitigated by design)

**Finding (added in v0.2.0):** The prober sidecar actively opens network
connections to in-cluster endpoints and is reachable through the console
proxy by any authenticated console user. A naive implementation would be
an SSRF relay and a scan amplifier.

**Mitigations (baked into the design):**
- **No user-supplied targets.** Probe targets are derived exclusively from
  the Kubernetes API (Services with TLS ports, TLS-terminated Routes).
  Request parameters cannot inject hostnames — the endpoint shape is
  `GET /results[?refresh=1]` only, so the prober cannot be aimed at
  arbitrary hosts or cloud metadata services.
- **Loopback-only listener (corrected in v0.2.5).** Round two of review
  found the sidecar bound `0.0.0.0:8080` — pod-network reachable, so the
  claim below only held for the *path*, not the *listener*: any in-cluster
  workload could have reached it directly without a console session. The
  listener now binds `127.0.0.1` only. The full intended posture: the
  sidecar is not exposed via a Service or route, only the plugin's own
  nginx (sidecar localhost:8080) talks to it, and that path is only
  reachable through the console's authenticated proxy
  (`/api/plugins/crypto-dashboard/…`), gated by the browser console
  session.
- **Scan amplification bounded (strengthened in v0.2.5).** Max 150 targets
  per scan, 10 concurrent probes, 5s per-probe timeout; one scan at a time
  in a background thread; results cached. Refresh requests landing while a
  scan runs are chained (not silently dropped), and a 45s minimum-rescan
  cooldown bounds *sequential* scan hammering — the original wording only
  covered concurrent stacking.
- **Read-only, narrow RBAC.** The prober ServiceAccount may list Services
  and Routes only — no secrets, no pods, no write verbs.
- **Stdlib-only, non-root.** Python stdlib plus the OpenSSL CLI, no pip
  dependencies; images run as UID 1001 with `runAsNonRoot`,
  `RuntimeDefault` seccomp, no privilege escalation, and all capabilities
  dropped at the pod level (v0.2.5). Base images use pinned date-stamped
  tags, not `:latest`.
- **Output minimization.** Results carry endpoint names/ports/verdicts —
  no certificate contents, no raw handshake transcripts. Scan failures
  are shipped to the UI as short error classes ("kubernetes api error
  (HTTP 403)"), not raw exception text, which could otherwise embed
  internal endpoints; detail stays in pod logs (v0.2.5).

**Residual risk:** any signed-in console user can trigger scans and read
the endpoint/verdict inventory. If your threat model requires admin-only
visibility of cluster service names, add an authorization check in front
of the sidecar before enabling the scan feature (documented as a future
hardening option in DESIGN.md).

---

### 8. OpenStack (RHOSO) Scan — LOW RISK (opt-in, same controls as #7)

**Finding:** On clusters hosting an OpenStack control plane the prober
runs a second scan that widens what #7 touches in two ways: it reads
three more resource types, and it probes ports the generic scan would
never select — every TCP port of every Service in the control plane's
namespace, including plaintext ones.

**Mitigations:**
- **Opt-in rights.** The extra read access is a separate manifest
  (`deploy/rhoso-rbac.yaml`); a default install keeps services + routes
  only, and the manifest test suite pins both roles. The role is
  `get`/`list` on OpenStack control planes, dataplane node sets and
  cert-manager Certificates — no Secrets, no core-group resources, no
  write verbs.
- **Still no user-supplied targets.** Namespaces come from the control
  plane objects, hosts and ports from the Services in them; the request
  is `GET /rhoso` or `GET /rhoso/refresh` with no parameters.
- **Same budget as #7.** Shared concurrency, per-probe timeout and
  rescan cooldown; at most 300 targets; one scan at a time; a refresh
  during a scan chains one rescan behind it, and one inside the cooldown
  starts nothing.
- **Probing plaintext ports is a TLS ClientHello, nothing more.** A
  non-TLS listener (memcached, DNS over TCP, a metrics port) receives a
  few hundred bytes it does not understand and closes or ignores them;
  no application protocol is spoken except the MySQL STARTTLS preamble
  `openssl s_client` implements. Such ports are reported as "No TLS".
- **Output minimization.** Per port: name, port, verdict, cipher and
  group names, and the leaf certificate's key type, signature algorithm,
  issuer and expiry. No certificate bodies, no handshake transcripts.

**Residual risk:** as in #7, any signed-in console user can read the
result — here an inventory of the OpenStack control plane's Services,
which ports are unencrypted, and certificate expiry dates. The same
admin-only option applies.

---

## Summary

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | Secret `tls.key` in browser heap | Medium | Mitigated — never read; matches console pattern |
| 2 | ASN.1 parsing of untrusted certs | Low | Mitigated — try/catch, browser sandbox |
| 3 | XSS via cert metadata | Low | Mitigated — React auto-escaping |
| 4 | Dependency supply chain | Low | Accepted — known publishers, audit recommended |
| 5 | RBAC scope | Info | By design — no elevation |
| 6 | Serving infrastructure | Low | Hardened — TLS 1.3-only (tightened after the prober flagged our own nginx accepting TLS 1.2), CSP headers |
| 7 | TLS prober backend | Medium | Mitigated — enumerated targets only, session-gated, bounded; loopback bind enforced + scan cooldown in v0.2.5 (round-two review) |
| 8 | OpenStack (RHOSO) scan | Low | Opt-in — separate read-only role, API-enumerated targets, shares the prober's scan budget |

**Overall assessment:** The plugin's security posture is appropriate for an
MVP console plugin. The views are read-only and configured-data-driven,
limiting the browser-side attack surface; the main residual risk there
(Secret data in browser heap) is inherent to the console plugin model and
matches the console's own behavior. The one backend component — the TLS
prober — is tightly scoped: API-enumerated targets only (no SSRF),
session-gated through the console proxy, bounded scan budgets, and a
read-only two-resource ServiceAccount.

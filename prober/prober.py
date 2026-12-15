#!/usr/bin/env python3
"""
TLS liveness prober for the crypto-dashboard plugin.

An intentionally small, stdlib-only sidecar that enumerates TLS-bearing
targets from the Kubernetes API (Services with TLS-ish ports, TLS-terminated
Routes) and probes them with real OpenSSL handshakes:

  - TLS 1.2 acceptance  (the "config can't tell you this" test: a component
    with its own TLS stack may still accept 1.2 even on a TLS 1.3 cluster)
  - TLS 1.3 acceptance
  - X25519MLKEM768 (ML-KEM hybrid) group negotiation, when the container's
    OpenSSL is >= 3.5

Targets are ONLY ever derived from the Kubernetes API — never from request
parameters — so the prober cannot be used as an SSRF relay. Scan results are
cached; clients poll GET /results.

Endpoints (behind the plugin's nginx at /probe/):
  GET /healthz        liveness
  GET /results        current scan status + results (JSON)
  GET /results?refresh=1  start a fresh scan if none is running
  GET /nodes          per-node FIPS mode, collected from the node agents
  GET /rhoso          RHOSO (OpenStack on OpenShift) crypto view; reports
                      present=false when no OpenStackControlPlane exists
  GET /rhoso/refresh  same, and start a fresh RHOSO scan (path form: the
                      console plugin proxy of some releases drops queries)

Node-agent mode (python3 prober.py --node-agent) is the same file run as a
DaemonSet: it reports the kernel FIPS flag of the node it runs on and
nothing else. See the "Node FIPS" sections below.

Self-test (no network):  python3 prober.py --selftest
"""

import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

PROBE_TIMEOUT_S = 5
# TCP preflight budget for unreachable-reason classification. Well under
# the double openssl timeout it replaces; three seconds of silence is a
# dropped SYN (NetworkPolicy/firewall) on any cluster network.
TCP_PREFLIGHT_TIMEOUT_S = 3
MAX_TARGETS = 150
SCAN_CONCURRENCY = 10
# Minimum seconds between rescans; refresh=1 inside this window is ignored
# so a client cannot drive sequential back-to-back scan hammering.
MIN_RESCAN_COOLDOWN_S = 45
TLS_PORTS = {443, 4433, 6443, 8443, 9443}
PORT_NAME_HINTS = ("https", "tls", "webhook")
ML_KEM_GROUP = "X25519MLKEM768"

# Node FIPS collection. The kernel flag is not namespaced, so an
# unprivileged container reads its HOST's value from its own /proc.
FIPS_FLAG_PATH = "/proc/sys/crypto/fips_enabled"
NODE_AGENT_PORT = 8444
NODE_AGENT_TIMEOUT_S = 3
NODE_AGENT_MAX_BODY = 4096
NODE_AGENT_CONCURRENCY = 16
# Hard cap, same reasoning as MAX_TARGETS.
MAX_NODE_AGENTS = 2000
# Seconds a collected /nodes answer is reused. FIPS mode only changes at
# install time; the cache just bounds fan-out per dashboard load.
NODES_CACHE_S = 30
NODE_AGENT_CERT = "/var/serving-cert/tls.crt"
NODE_AGENT_KEY = "/var/serving-cert/tls.key"

# ---------------------------------------------------------------------------
# Pure helpers (unit-tested via --selftest)
# ---------------------------------------------------------------------------


def tls_ports_for_service(ports):
    """Return ports of a Service that plausibly speak TLS."""
    selected = []
    for p in ports or []:
        port = p.get("port")
        name = (p.get("name") or "").lower()
        if port in TLS_PORTS or any(h in name for h in PORT_NAME_HINTS):
            selected.append(port)
    return sorted(set(selected))


def probe_verdict(tls12_accepted, tls13_accepted, pq_group, error=None):
    """Map probe booleans to a display verdict (pure)."""
    if tls12_accepted and tls13_accepted:
        return "legacy-tls12"
    if tls12_accepted and not tls13_accepted:
        # Bizarre but seen in the wild: accepts 1.2 only.
        return "tls12-only"
    if pq_group:
        return "pq-ready"
    if tls13_accepted:
        return "modern-tls13"
    if error and (
        "wrong version number" in error
        or "unexpected message" in error
        or "record layer failure" in error
    ):
        # "wrong version number" / "record layer failure" are the two
        # build-dependent signatures of the same condition observed in the
        # wild: the endpoint replied with non-TLS bytes. Which one appears
        # depends on the OpenSSL build's record-header validation path
        # (tlsany_meth.c on one build, rec_layer_s3.c on the CI runner's).
        # Pinned by selftest cases for both strings.
        return "not-tls"
    return "unreachable"


def parse_negotiated_group(output):
    """Extract the negotiated TLS 1.3 group name from s_client output (pure)."""
    if not output:
        return None
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Negotiated TLS1.3 group:"):
            return line.split(":", 1)[1].strip()
    return None


def group_from_output(output):
    """The negotiated group ONLY when the forced-group handshake actually
    succeeded (pure).

    s_client prints 'Negotiated TLS1.3 group: <NULL>' even on FAILED
    handshakes (e.g. the server lacks the group), and a bare <NULL> must
    never count as post-quantum evidence.
    """
    if not output:
        return None
    if "Cipher is (NONE)" in output:
        return None
    group = parse_negotiated_group(output)
    if not group or group == "<NULL>":
        return None
    return group


def s_client_accepted(output):
    """Did the s_client handshake actually complete? (pure)

    Success evidence, either brief mode ('CONNECTION ESTABLISHED' plus a
    negotiated 'Ciphersuite:' line) or full mode ('Cipher is <suite>'
    without the failure marker).
    """
    if not output:
        return False
    if b"Cipher is (NONE)" in output:
        return False  # no handshake at all
    if b"tlsv1 alert protocol version" in output:
        return False  # server rejected the offered version
    if b"Cipher is" in output and b"(NONE)" not in output:
        return True  # full mode success
    if b"CONNECTION ESTABLISHED" in output:
        return True  # brief mode success
    return False


def parse_fips_flag(text):
    """Map the content of /proc/sys/crypto/fips_enabled to a tri-state (pure).

    True / False for the kernel's "1" / "0"; None for anything else, so an
    unreadable or surprising value is reported as unknown — never as
    "not FIPS".
    """
    value = (text or "").strip()
    if value == "1":
        return True
    if value == "0":
        return False
    return None


def node_fips_report(node_name, flag_text, error=None):
    """The node agent's JSON answer (pure)."""
    return {
        "nodeName": node_name or None,
        "fipsEnabled": parse_fips_flag(flag_text),
        "error": error,
    }


def validated_agent_report(payload):
    """Reduce an agent answer to the known fields with the known types
    (pure). Anything else is dropped: the collector relays this into the
    browser payload and must not forward arbitrary agent-supplied data.
    Returns None when the answer is not a usable report.
    """
    if not isinstance(payload, dict):
        return None
    name = payload.get("nodeName")
    fips = payload.get("fipsEnabled")
    error = payload.get("error")
    if not isinstance(name, str) or not name or len(name) > 253:
        return None
    if fips is not None and not isinstance(fips, bool):
        return None
    return {
        "nodeName": name,
        "fipsEnabled": fips,
        "error": error[:200] if isinstance(error, str) and error else None,
    }


def http_response_body(raw):
    """Body of a raw HTTP/1.x 200 response, or None (pure)."""
    head, sep, body = (raw or b"").partition(b"\r\n\r\n")
    if not sep:
        return None
    status = head.split(b"\r\n", 1)[0].split()
    if len(status) < 2 or status[1] != b"200":
        return None
    return body


# ---------------------------------------------------------------------------
# Kubernetes API access (in-cluster ServiceAccount)
# ---------------------------------------------------------------------------

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def k8s_get(path):
    """GET a cluster API path with the pod's ServiceAccount credentials."""
    host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    token = open(os.path.join(SA_DIR, "token")).read().strip()
    ca = os.path.join(SA_DIR, "ca.crt")

    ctx = ssl.create_default_context(cafile=ca)
    req = urllib.request.Request(
        f"https://{host}:{port}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return json.loads(resp.read().decode())


def build_targets():
    """Enumerate probe targets: TLS ports of Services + TLS-terminated Routes.

    Targets are in-cluster DNS names (name.ns.svc:port) and route hosts
    (*.apps domain, resolved through the router). Never accepts external
    input.

    Returns (targets, routes_skipped): routes_skipped is True when the
    routes listing failed (e.g. RBAC denial) so clients can tell a
    services-only scan from a complete one.
    """
    targets = []
    routes_skipped = False

    services = k8s_get("/api/v1/services")
    for svc in services.get("items", []):
        ns = svc["metadata"].get("namespace", "")
        name = svc["metadata"].get("name", "")
        if not name:
            continue
        dns = f"{name}.{ns}.svc"
        for port in tls_ports_for_service(svc.get("spec", {}).get("ports", [])):
            targets.append(
                {
                    "id": f"service/{ns}/{name}:{port}",
                    "kind": "Service",
                    "namespace": ns,
                    "name": name,
                    "host": dns,
                    "sni": dns,
                    "port": port,
                }
            )

    try:
        routes = k8s_get("/apis/route.openshift.io/v1/routes")
    except Exception as exc:  # noqa: BLE001 — probe what is readable
        routes = {"items": []}
        routes_skipped = True
        sys.stderr.write(f"[prober] route enumeration failed: {type(exc).__name__}: {exc}\n")
    for route in routes.get("items", []):
        ns = route["metadata"].get("namespace", "")
        name = route["metadata"].get("name", "")
        host = (route.get("spec") or {}).get("host")
        route_tls = (route.get("spec") or {}).get("tls") or {}
        has_tls = bool(route_tls)
        if host and has_tls:
            targets.append(
                {
                    "id": f"route/{ns}/{name}",
                    "kind": "Route",
                    "namespace": ns,
                    "name": name,
                    "host": host,
                    "sni": host,
                    "port": 443,
                    # Route TLS termination type: edge | passthrough |
                    # reencrypt. The UI distinguishes what an observation
                    # covers: edge -> router's TLS; passthrough -> the
                    # workload's own TLS end-to-end; reencrypt -> router
                    # side only (the backend leg is re-encrypted and not
                    # visible from the route - ACS territory).
                    "termination": route_tls.get("termination", ""),
                }
            )

    # Stable order, hard cap so a huge cluster cannot stall the pod.
    targets.sort(key=lambda t: t["id"])
    return targets[:MAX_TARGETS], routes_skipped


# ---------------------------------------------------------------------------
# OpenSSL probing
# ---------------------------------------------------------------------------

_OPENSSL_HAS_ML_KEM = None
_OPENSSL_HAS_ML_KEM_LOCK = threading.Lock()


def openssl_has_ml_kem():
    """Check (once, thread-safely) whether the container's OpenSSL knows
    the ML-KEM group. Probed against a connect-refused target: an OpenSSL
    that does not know the group name fails with an 'unknown group' error
    before any network I/O, while one that knows it fails with a
    connection error instead."""
    global _OPENSSL_HAS_ML_KEM
    with _OPENSSL_HAS_ML_KEM_LOCK:
        if _OPENSSL_HAS_ML_KEM is None:
            out = _run_s_client("127.0.0.1", 1, "127.0.0.1", ["-groups", ML_KEM_GROUP], brief=False, is_ip=True)
            _OPENSSL_HAS_ML_KEM = "unknown group" not in (out.decode(errors="replace") if out else "")
    return _OPENSSL_HAS_ML_KEM


def _run_s_client(host, port, sni, extra, brief=True, is_ip=False):
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"]
    if sni and not is_ip:
        cmd += ["-servername", sni]
    if brief:
        cmd += ["-brief"]
    cmd += extra
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PROBE_TIMEOUT_S,
        )
        return proc.stdout + proc.stderr
    except (subprocess.TimeoutExpired, OSError):
        return None


# Perceived unreachable reasons (from THIS prober's vantage point — a
# reason is a fact about the observation, not about the target).
UNREACHABLE_REASONS = ("refused", "filtered", "dns")


def unreachable_error(reason):
    """Human-readable context for a perceived unreachable reason (pure)."""
    return {
        "refused": "connection refused: nothing answered on that port "
        "from the scan's vantage",
        "filtered": "no answer: traffic likely dropped by NetworkPolicy or "
        "a firewall (reachability is measured from this namespace)",
        "dns": "name resolution failed from the scan's vantage",
    }.get(reason, "")


def tcp_unreachable_reason(host, port, timeout_s=TCP_PREFLIGHT_TIMEOUT_S):
    """Cheap stdlib TCP preflight: classify no-answer targets before
    spending two openssl handshakes on them.

    Returns None when a TCP connection succeeds (the openssl verdict
    flow proceeds unchanged). Otherwise:

      'refused'  an RST came back — nothing is listening on that port
                 (or something actively rejected us)
      'filtered' silence — the SYN was dropped: NetworkPolicy, a
                 firewall, or a host that never answered. Also the
                 result for network-level errors (host/node down),
                 which are indistinguishable from a drop from here.
      'dns'      the host name did not resolve

    Net overhead is negative: reachable targets pay one extra
    SYN/SYN-ACK (~ms); no-answer targets replace two subprocess
    spawns and up to 2x PROBE_TIMEOUT_S with a single fast connect.
    """
    try:
        socket.create_connection((host, port), timeout=timeout_s).close()
        return None
    except ConnectionRefusedError:
        return "refused"
    except socket.gaierror:
        return "dns"
    except OSError:
        # Timeouts, unreachable networks, dropped packets: all read the
        # same from the prober's socket — nothing answered.
        return "filtered"


def probe_target(target):
    """Probe one target for TLS 1.2 / 1.3 / ML-KEM group acceptance."""
    result = dict(target)  # keep id/kind/ns/name/host/port
    host, port, sni = target["host"], target["port"], target["sni"]

    # Preflight: one stdlib TCP connect classifies no-answer targets
    # and lets us skip the two openssl handshakes entirely.
    result["unreachableReason"] = tcp_unreachable_reason(host, port)
    if result["unreachableReason"]:
        result["verdict"] = "unreachable"
        result["tls12Accepted"] = False
        result["tls13Accepted"] = False
        result["negotiatedGroup"] = None
        result["error"] = unreachable_error(result["unreachableReason"])
        return result

    out12 = _run_s_client(host, port, sni, ["-tls1_2"])
    out13 = _run_s_client(host, port, sni, ["-tls1_3"])

    err = (out12 or b"").decode(errors="replace")
    last_error = None
    if b"error" in (out12 or b""):
        # keep the last error line for verdict context
        err_lines = [l for l in err.splitlines() if "error" in l.lower()]
        last_error = err_lines[-1] if err_lines else err.strip()[:200]

    t12 = s_client_accepted(out12)
    t13 = s_client_accepted(out13)

    pq_group = None
    if t13 and openssl_has_ml_kem():
        outg = _run_s_client(host, port, sni, ["-groups", ML_KEM_GROUP], brief=False)
        pq_group = group_from_output((outg or b"").decode(errors="replace"))

    result["verdict"] = probe_verdict(t12, t13, pq_group is not None, last_error)
    result["tls12Accepted"] = t12
    result["tls13Accepted"] = t13
    result["negotiatedGroup"] = pq_group
    if last_error:
        result["error"] = last_error[:200]
    return result


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------


class ScanState:
    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.rerun_requested = False
        self.routes_skipped = False
        self.targets = []
        self.results = []
        self.error = None
        self.started = None
        self.finished = None
        with os.popen("openssl version") as pop:
            self.openssl = pop.read().strip() or "openssl"


STATE = ScanState()


def classify_scan_error(exc):
    """Map a scan exception to a short, non-leaking error class (pure).

    Raw exception strings can embed API hostnames and paths; the UI gets
    only the class, the pod logs keep the detail.
    """
    import urllib.error

    if isinstance(exc, urllib.error.HTTPError):
        return f"kubernetes api error (HTTP {exc.code})"
    if isinstance(exc, urllib.error.URLError):
        return "kubernetes api unreachable"
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "scan timed out"
    return f"scan failed ({type(exc).__name__})"


def run_scan():
    with STATE.lock:
        if STATE.running:
            return
        STATE.running = True
        STATE.error = None
        STATE.results = []
        STATE.started = time.time()
        STATE.finished = None

    rerun = False
    try:
        targets, routes_skipped = build_targets()
        with STATE.lock:
            STATE.targets = targets
            STATE.routes_skipped = routes_skipped
        with ThreadPoolExecutor(max_workers=SCAN_CONCURRENCY) as pool:
            results = list(pool.map(probe_target, targets))
        with STATE.lock:
            STATE.results = results
            STATE.finished = time.time()
    except Exception as exc:  # noqa: BLE001 — report any scan failure to clients
        sys.stderr.write(f"[prober] scan failed: {type(exc).__name__}: {exc}\n")
        with STATE.lock:
            STATE.error = classify_scan_error(exc)
            STATE.finished = time.time()
    finally:
        rerun = False
        with STATE.lock:
            STATE.running = False
            if STATE.rerun_requested:
                # A rescan arrived while this scan was running. Chain it so
                # the client polling on our published 'running' status sees
                # the re-scan happen instead of silently swallowing it.
                STATE.rerun_requested = False
                rerun = True
        if rerun:
            threading.Thread(target=run_scan, daemon=True).start()


def results_payload():
    with STATE.lock:
        return {
            "status": "running" if STATE.running else ("complete" if STATE.finished else "idle"),
            "started": STATE.started,
            "finished": STATE.finished,
            "error": STATE.error,
            "targetCount": len(STATE.targets),
            "routesSkipped": STATE.routes_skipped,
            "pendingRerun": STATE.rerun_requested,
            "openssl": STATE.openssl,
            "results": STATE.results,
        }


# ---------------------------------------------------------------------------
# RHOSO (Red Hat OpenStack Services on OpenShift)
# ---------------------------------------------------------------------------
#
# The generic scan above selects ports that LOOK like TLS (443, 8443, names
# containing "https"/"tls"). OpenStack services do not follow that
# convention: Keystone is 5000, AMQPS 5671, Galera 3306 behind STARTTLS,
# the OVN databases 6641/6642 ... so on a cluster hosting RHOSO almost none
# of the control plane is graded. This section is a second, RHOSO-only
# scan:
#
#   - present only when an OpenStackControlPlane exists (the page hides the
#     whole section otherwise; a cluster without the CRD answers 404 and
#     that is "not present", not an error)
#   - probes EVERY TCP port of EVERY Service in the control plane's
#     namespace, so plaintext ports are reported instead of skipped
#   - records what was negotiated (cipher, key-exchange group) and the
#     served leaf certificate (key, signature, issuer, expiry)
#   - reads the TLS-everywhere settings from the control plane and
#     dataplane CRs and the cert-manager Certificate objects
#
# Targets still come only from the Kubernetes API. No Secret is read.

RHOSO_CP_PATH = "/apis/core.openstack.org/v1beta1/openstackcontrolplanes"
RHOSO_NODESET_PATH = "/apis/dataplane.openstack.org/v1beta1/openstackdataplanenodesets"
MAX_RHOSO_TARGETS = 300
MAX_RHOSO_CERTIFICATES = 500
# Seconds the presence/config answer is reused between dashboard polls.
RHOSO_INVENTORY_CACHE_S = 60

# Service-name prefix -> component, first match wins (longest first where
# prefixes overlap). Galera's Services are literally named "openstack" /
# "openstack-<cell>", so that prefix is the fallback for the namespace.
RHOSO_COMPONENTS = (
    ("keystone", "Keystone"),
    ("nova", "Nova"),
    ("neutron", "Neutron"),
    ("cinder", "Cinder"),
    ("glance", "Glance"),
    ("placement", "Placement"),
    ("barbican", "Barbican"),
    ("horizon", "Horizon"),
    ("swift", "Swift"),
    ("heat", "Heat"),
    ("ironic", "Ironic"),
    ("octavia", "Octavia"),
    ("designate", "Designate"),
    ("manila", "Manila"),
    ("aodh", "Telemetry"),
    ("ceilometer", "Telemetry"),
    ("kube-state-metrics", "Telemetry"),
    ("metric-storage", "Telemetry"),
    ("prometheus", "Telemetry"),
    ("alertmanager", "Telemetry"),
    ("rabbitmq", "RabbitMQ"),
    ("ovsdbserver", "OVN"),
    ("ovn", "OVN"),
    ("memcached", "Memcached"),
    ("dnsmasq", "DNS"),
    ("openstack", "Galera"),
)

# Port -> (role, protocol label, openssl -starttls mode or None).
RHOSO_PORT_ROLES = {
    3306: ("database", "MySQL", "mysql"),
    4567: ("replication", "Galera replication", None),
    5671: ("messaging", "AMQPS", None),
    5672: ("messaging", "AMQP", None),
    15671: ("management", "RabbitMQ management", None),
    15691: ("metrics", "RabbitMQ metrics", None),
    4369: ("clustering", "Erlang port mapper", None),
    25672: ("clustering", "Erlang distribution", None),
    6641: ("database", "OVN northbound DB", None),
    6642: ("database", "OVN southbound DB", None),
    6643: ("replication", "OVN northbound raft", None),
    6644: ("replication", "OVN southbound raft", None),
    11211: ("cache", "memcached", None),
    11212: ("cache", "memcached TLS", None),
    1981: ("metrics", "metrics", None),
    3000: ("metrics", "Ceilometer exporter", None),
    53: ("dns", "DNS over TCP", None),
    443: ("dashboard", "HTTPS", None),
    6080: ("console", "noVNC proxy", None),
}

# Ports a component listens on that its Service does not declare, keyed by
# Service-name suffix. Galera's group replication runs pod-to-pod on 4567.
RHOSO_EXTRA_PORTS = (("-galera", 4567),)


def rhoso_component(service_name):
    """Component a Service belongs to, from its name (pure)."""
    name = (service_name or "").lower()
    for prefix, component in RHOSO_COMPONENTS:
        if name.startswith(prefix):
            return component
    return "Other"


def rhoso_port_role(port, port_name=""):
    """(role, protocol label, starttls mode) for a Service port (pure)."""
    if port in RHOSO_PORT_ROLES:
        return RHOSO_PORT_ROLES[port]
    name = (port_name or "").lower()
    if "metrics" in name or "telemetry" in name:
        return ("metrics", "metrics", None)
    return ("api", "HTTP API", None)


def rhoso_service_targets(services, namespace):
    """Probe targets for the Services of one RHOSO namespace (pure).

    Every TCP port is a target — the point of this scan is to observe the
    plaintext ports too, not to guess which ones speak TLS.
    """
    targets = []
    for svc in services or []:
        name = (svc.get("metadata") or {}).get("name", "")
        if not name:
            continue
        dns = f"{name}.{namespace}.svc"
        ports = []
        for p in (svc.get("spec") or {}).get("ports") or []:
            if (p.get("protocol") or "TCP") != "TCP":
                continue
            if isinstance(p.get("port"), int):
                ports.append((p["port"], p.get("name") or "", True))
        declared = {p[0] for p in ports}
        for suffix, extra in RHOSO_EXTRA_PORTS:
            if name.endswith(suffix) and extra not in declared:
                ports.append((extra, "", False))
        for port, port_name, in_service in sorted(set(ports)):
            role, protocol, starttls = rhoso_port_role(port, port_name)
            targets.append(
                {
                    "id": f"rhoso/{namespace}/{name}:{port}",
                    "namespace": namespace,
                    "name": name,
                    "host": dns,
                    "sni": dns,
                    "port": port,
                    "component": rhoso_component(name),
                    "role": role,
                    "protocol": protocol,
                    "starttls": starttls,
                    "declared": in_service,
                }
            )
    targets.sort(key=lambda t: (t["component"], t["id"]))
    return targets


_RE_CIPHER = re.compile(r"^New, (TLSv[0-9.]+), Cipher is (\S+)", re.M)
_RE_TEMP_KEY = re.compile(r"^(?:Peer|Server) Temp Key: (.+)$", re.M)
_RE_SIG_TYPE = re.compile(r"^Peer signature type: (\S+)", re.M)
_RE_PKEY = re.compile(r"^\s*a:PKEY: ([^;]+); sigalg: (\S+)", re.M)
_RE_VALIDITY = re.compile(r"^\s*v:NotBefore: [^;]+; NotAfter: (.+)$", re.M)
_RE_ISSUER = re.compile(r"^issuer=(.*)$", re.M)


def parse_handshake_details(output):
    """What a COMPLETED full-mode s_client handshake negotiated, and the
    leaf certificate the server presented (pure).

    s_client prints the chain leaf-first, so the first PKEY / validity
    line is the leaf's. Every field is None when absent; nothing here is
    evidence of success on its own — callers gate on s_client_accepted.
    """
    text = output or ""
    details = {
        "cipher": None,
        "keyExchange": None,
        "signatureType": None,
        "certKey": None,
        "certSignature": None,
        "certNotAfter": None,
        "certIssuer": None,
    }
    m = _RE_CIPHER.search(text)
    if m and m.group(2) != "(NONE)":
        details["cipher"] = m.group(2)
    group = parse_negotiated_group(text)
    m = _RE_TEMP_KEY.search(text)
    if group and group != "<NULL>":
        details["keyExchange"] = group
    elif m:
        details["keyExchange"] = m.group(1).split(",")[0].strip()
    m = _RE_SIG_TYPE.search(text)
    if m:
        details["signatureType"] = m.group(1)
    m = _RE_PKEY.search(text)
    if m:
        details["certKey"] = (
            m.group(1).replace("(bit)", "").replace(",", "").strip()
        )
        details["certSignature"] = m.group(2)
    m = _RE_VALIDITY.search(text)
    if m:
        try:
            details["certNotAfter"] = ssl.cert_time_to_seconds(m.group(1).strip())
        except ValueError:
            pass
    m = _RE_ISSUER.search(text)
    if m and m.group(1).strip():
        details["certIssuer"] = m.group(1).strip()[:200]
    return details


def rhoso_verdict(tls12_accepted, tls13_accepted, pq_group):
    """Verdict for a target whose TCP port ANSWERED (pure).

    Same vocabulary as the generic scan, except that an open port which
    completes no TLS handshake is 'not-tls' whatever the failure looked
    like: here every port is probed, so 'the port is open and does not
    speak TLS' is the finding, not a parsing edge case.
    """
    if not tls12_accepted and not tls13_accepted:
        return "not-tls"
    return probe_verdict(tls12_accepted, tls13_accepted, pq_group)


def rhoso_probe_target(target):
    """Probe one RHOSO target: versions, negotiated parameters, leaf cert."""
    result = {k: v for k, v in target.items() if k not in ("sni", "starttls")}
    result.update(
        {
            "verdict": "unreachable",
            "unreachableReason": None,
            "tls12Accepted": False,
            "tls13Accepted": False,
            "tls12Cipher": None,
            "tls13Cipher": None,
            "keyExchange": None,
            "negotiatedGroup": None,
            "certKey": None,
            "certSignature": None,
            "certNotAfter": None,
            "certIssuer": None,
            "error": None,
        }
    )
    host, port, sni = target["host"], target["port"], target["sni"]

    result["unreachableReason"] = tcp_unreachable_reason(host, port)
    if result["unreachableReason"]:
        result["error"] = unreachable_error(result["unreachableReason"])
        return result

    starttls = ["-starttls", target["starttls"]] if target.get("starttls") else []
    out12 = _run_s_client(host, port, sni, ["-tls1_2"] + starttls, brief=False)
    out13 = _run_s_client(host, port, sni, ["-tls1_3"] + starttls, brief=False)
    t12 = s_client_accepted(out12)
    t13 = s_client_accepted(out13)
    d12 = parse_handshake_details((out12 or b"").decode(errors="replace")) if t12 else {}
    d13 = parse_handshake_details((out13 or b"").decode(errors="replace")) if t13 else {}

    pq_group = None
    if t13 and openssl_has_ml_kem():
        outg = _run_s_client(
            host, port, sni, ["-groups", ML_KEM_GROUP] + starttls, brief=False
        )
        pq_group = group_from_output((outg or b"").decode(errors="replace"))

    best = d13 or d12
    result["verdict"] = rhoso_verdict(t12, t13, pq_group is not None)
    result["tls12Accepted"] = t12
    result["tls13Accepted"] = t13
    result["tls12Cipher"] = d12.get("cipher")
    result["tls13Cipher"] = d13.get("cipher")
    result["keyExchange"] = best.get("keyExchange")
    result["negotiatedGroup"] = pq_group
    for key in ("certKey", "certSignature", "certNotAfter", "certIssuer"):
        result[key] = best.get(key)
    return result


def _condition_true(obj, cond_type="Ready"):
    for cond in (obj.get("status") or {}).get("conditions") or []:
        if cond.get("type") == cond_type:
            return cond.get("status") == "True"
    return None


def rhoso_control_plane_summary(cp):
    """TLS-everywhere facts of one OpenStackControlPlane (pure)."""
    meta = cp.get("metadata") or {}
    spec = cp.get("spec") or {}
    status = cp.get("status") or {}
    tls = spec.get("tls") or {}
    ingress = tls.get("ingress") or {}
    pod_level = tls.get("podLevel") or {}
    services = sorted(
        key
        for key, value in spec.items()
        if isinstance(value, dict) and value.get("enabled") is True
    )
    cas = []
    for ca in ((status.get("tls") or {}).get("caList") or [])[:20]:
        if isinstance(ca, dict) and isinstance(ca.get("name"), str):
            cas.append({"name": ca["name"][:253], "expires": ca.get("expires")})
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "ready": _condition_true(cp),
        "version": status.get("deployedVersion"),
        # Both default to enabled in the operator when the block is absent
        # from the CR; only an explicit value is reported, None otherwise.
        "ingressTls": ingress.get("enabled"),
        "podLevelTls": pod_level.get("enabled"),
        "enabledServices": services,
        "certificateAuthorities": cas,
    }


def rhoso_nodeset_summary(nodeset):
    """Dataplane TLS facts of one OpenStackDataPlaneNodeSet (pure)."""
    meta = nodeset.get("metadata") or {}
    spec = nodeset.get("spec") or {}
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "ready": _condition_true(nodeset),
        "tlsEnabled": spec.get("tlsEnabled"),
        "nodeCount": len(spec.get("nodes") or {}),
    }


def rhoso_certificate_summary(cert):
    """One cert-manager Certificate, reduced to its crypto facts (pure)."""
    meta = cert.get("metadata") or {}
    spec = cert.get("spec") or {}
    status = cert.get("status") or {}
    key = spec.get("privateKey") or {}
    # cert-manager's documented defaults when privateKey is not set.
    algorithm = key.get("algorithm") or "RSA"
    size = key.get("size")
    if size is None:
        size = {"RSA": 2048, "ECDSA": 256}.get(algorithm)
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "issuer": (spec.get("issuerRef") or {}).get("name"),
        "isCA": bool(spec.get("isCA")),
        "keyAlgorithm": algorithm,
        "keySize": size,
        "keyDefaulted": "algorithm" not in key and "size" not in key,
        "duration": spec.get("duration"),
        "notAfter": status.get("notAfter"),
        "ready": _condition_true(cert),
    }


def _k8s_list(path):
    """(items, state) for a list call: state is 'ok', 'absent' (the API or
    resource does not exist — 404), 'denied' (401/403) or 'error'."""
    import urllib.error

    try:
        return k8s_get(path).get("items") or [], "ok"
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return [], "absent"
        if exc.code in (401, 403):
            return [], "denied"
        sys.stderr.write(f"[prober] rhoso: {path}: HTTP {exc.code}\n")
        return [], "error"
    except Exception as exc:  # noqa: BLE001 — degrade, never 500 the dashboard
        sys.stderr.write(f"[prober] rhoso: {path}: {type(exc).__name__}: {exc}\n")
        return [], "error"


def rhoso_presence(control_planes, state):
    """Tri-state presence (pure): True / False, or None when the listing
    could not be answered — unknown must never read as 'not installed'."""
    if state == "ok":
        return len(control_planes) > 0
    if state == "absent":
        return False
    return None


def collect_rhoso_inventory():
    """Presence + configuration facts. Cheap (a few list calls); no probes."""
    cps, state = _k8s_list(RHOSO_CP_PATH)
    present = rhoso_presence(cps, state)
    inventory = {
        "present": present,
        "detection": state,
        "controlPlanes": [],
        "nodeSets": [],
        "certificates": [],
        "certificatesState": "absent",
        "collected": time.time(),
    }
    if not present:
        return inventory
    inventory["controlPlanes"] = [rhoso_control_plane_summary(cp) for cp in cps]
    namespaces = sorted({cp["namespace"] for cp in inventory["controlPlanes"] if cp["namespace"]})

    nodesets, _ = _k8s_list(RHOSO_NODESET_PATH)
    inventory["nodeSets"] = [rhoso_nodeset_summary(n) for n in nodesets]

    certs = []
    cert_state = "ok"
    for ns in namespaces:
        items, st = _k8s_list(f"/apis/cert-manager.io/v1/namespaces/{ns}/certificates")
        if st != "ok":
            cert_state = st
        certs.extend(rhoso_certificate_summary(c) for c in items)
    certs.sort(key=lambda c: (c["namespace"], c["name"]))
    inventory["certificates"] = certs[:MAX_RHOSO_CERTIFICATES]
    inventory["certificatesState"] = cert_state
    return inventory


class RhosoState:
    def __init__(self):
        self.lock = threading.Lock()
        self.inventory = None
        self.inventory_at = 0.0
        self.running = False
        self.rerun_requested = False
        self.target_count = 0
        self.results = []
        self.error = None
        self.started = None
        self.finished = None


RHOSO = RhosoState()


def rhoso_inventory(force=False):
    """Cached inventory; refreshed at most every RHOSO_INVENTORY_CACHE_S."""
    with RHOSO.lock:
        fresh = (
            RHOSO.inventory is not None
            and time.time() - RHOSO.inventory_at < RHOSO_INVENTORY_CACHE_S
        )
        if fresh and not force:
            return RHOSO.inventory
    inventory = collect_rhoso_inventory()
    with RHOSO.lock:
        RHOSO.inventory = inventory
        RHOSO.inventory_at = time.time()
    return inventory


def build_rhoso_targets(inventory):
    targets = []
    for ns in sorted({cp["namespace"] for cp in inventory["controlPlanes"] if cp["namespace"]}):
        services = k8s_get(f"/api/v1/namespaces/{ns}/services").get("items") or []
        targets.extend(rhoso_service_targets(services, ns))
    return targets[:MAX_RHOSO_TARGETS]


def run_rhoso_scan():
    with RHOSO.lock:
        if RHOSO.running:
            return
        RHOSO.running = True
        RHOSO.error = None
        RHOSO.started = time.time()
        RHOSO.finished = None
    try:
        inventory = rhoso_inventory(force=True)
        targets = build_rhoso_targets(inventory) if inventory["present"] else []
        with RHOSO.lock:
            RHOSO.target_count = len(targets)
        with ThreadPoolExecutor(max_workers=SCAN_CONCURRENCY) as pool:
            results = list(pool.map(rhoso_probe_target, targets))
        with RHOSO.lock:
            RHOSO.results = results
            RHOSO.finished = time.time()
    except Exception as exc:  # noqa: BLE001 — report any scan failure to clients
        sys.stderr.write(f"[prober] rhoso scan failed: {type(exc).__name__}: {exc}\n")
        with RHOSO.lock:
            RHOSO.error = classify_scan_error(exc)
            RHOSO.finished = time.time()
    finally:
        rerun = False
        with RHOSO.lock:
            RHOSO.running = False
            if RHOSO.rerun_requested:
                RHOSO.rerun_requested = False
                rerun = True
        if rerun:
            threading.Thread(target=run_rhoso_scan, daemon=True).start()


def rhoso_should_start(refresh, never_scanned, running, finished_age):
    """(start, chain) decision for a /rhoso request (pure) — the same
    rules as /results: self-start once, honour refresh outside the
    cooldown, chain one rescan behind a running scan."""
    if refresh:
        if running:
            return False, True
        if never_scanned or (finished_age is not None and finished_age >= MIN_RESCAN_COOLDOWN_S):
            return True, False
        return False, False
    return never_scanned, False


def rhoso_payload(refresh=False):
    inventory = rhoso_inventory()
    if not inventory["present"]:
        # Nothing to scan and nothing to show: the page hides the section.
        return {
            "present": inventory["present"],
            "detection": inventory["detection"],
        }
    with RHOSO.lock:
        never_scanned = RHOSO.finished is None and not RHOSO.running
        age = None if RHOSO.finished is None else time.time() - RHOSO.finished
        start, chain = rhoso_should_start(refresh, never_scanned, RHOSO.running, age)
        if chain:
            RHOSO.rerun_requested = True
    if start:
        threading.Thread(target=run_rhoso_scan, daemon=True).start()
        time.sleep(0.2)  # let the scan flip the status flag
    with RHOSO.lock:
        scan = {
            "status": "running" if RHOSO.running else ("complete" if RHOSO.finished else "idle"),
            "started": RHOSO.started,
            "finished": RHOSO.finished,
            "error": RHOSO.error,
            "targetCount": RHOSO.target_count,
            "pendingRerun": RHOSO.rerun_requested,
            "openssl": STATE.openssl,
            "results": RHOSO.results,
        }
    return {
        "present": True,
        "detection": inventory["detection"],
        "controlPlanes": inventory["controlPlanes"],
        "nodeSets": inventory["nodeSets"],
        "certificates": inventory["certificates"],
        "certificatesState": inventory["certificatesState"],
        "scan": scan,
    }


# ---------------------------------------------------------------------------
# Node FIPS: collector (runs in the sidecar)
# ---------------------------------------------------------------------------
#
# The node agents sit behind a headless Service. The collector resolves
# that ONE fixed name to the agent pod IPs and asks each agent over TLS,
# verified against the cluster's service CA. It needs no Kubernetes API
# permission at all (no pod or node listing), and — like scan targets —
# the addresses it contacts never come from request parameters.


def node_agent_host():
    """In-cluster DNS name of the node agents' headless Service."""
    service = os.environ.get("NODE_AGENT_SERVICE", "crypto-dashboard-node-agent")
    try:
        namespace = open(os.path.join(SA_DIR, "namespace")).read().strip()
    except OSError:
        namespace = "crypto-dashboard"
    return f"{service}.{namespace}.svc"


def resolve_node_agents(host):
    """Agent pod IPs behind the headless Service; [] when the name does
    not resolve (the DaemonSet is optional and may not be deployed)."""
    try:
        infos = socket.getaddrinfo(host, NODE_AGENT_PORT, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos})[:MAX_NODE_AGENTS]


def node_agent_client_context():
    """TLS 1.3 client context trusting only the service CA."""
    ctx = ssl.create_default_context(cafile=os.path.join(SA_DIR, "service-ca.crt"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def fetch_node_agent(address, host, ctx, port=NODE_AGENT_PORT):
    """Ask one agent for its node's FIPS flag.

    Connects to the pod IP but verifies the certificate against the
    Service name (the serving cert's SAN), so an answer is only accepted
    from a pod holding the agents' service-CA-issued key.
    """
    unreachable = {"nodeName": None, "fipsEnabled": None, "error": "agent unreachable"}
    try:
        with socket.create_connection((address, port), timeout=NODE_AGENT_TIMEOUT_S) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(
                    f"GET /fips HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\n\r\n".encode()
                )
                raw = b""
                while len(raw) <= NODE_AGENT_MAX_BODY:
                    chunk = tls.recv(NODE_AGENT_MAX_BODY)
                    if not chunk:
                        break
                    raw += chunk
    except ssl.SSLError as exc:
        sys.stderr.write(f"[prober] node agent {address}: TLS failure: {exc}\n")
        return dict(unreachable, error="agent TLS verification failed")
    except OSError as exc:
        sys.stderr.write(f"[prober] node agent {address}: {type(exc).__name__}: {exc}\n")
        return unreachable
    try:
        report = validated_agent_report(json.loads(http_response_body(raw) or b""))
    except ValueError:
        report = None
    if report is None:
        return dict(unreachable, error="agent sent an invalid answer")
    return report


class NodesState:
    def __init__(self):
        self.cond = threading.Condition()
        self.payload = None
        self.collected = 0.0
        self.collecting = False


NODES = NodesState()


def collect_nodes():
    host = node_agent_host()
    addresses = resolve_node_agents(host)
    nodes = []
    if addresses:
        ctx = node_agent_client_context()
        with ThreadPoolExecutor(max_workers=NODE_AGENT_CONCURRENCY) as pool:
            nodes = list(pool.map(lambda a: fetch_node_agent(a, host, ctx), addresses))
    nodes.sort(key=lambda n: (n["nodeName"] is None, n["nodeName"] or ""))
    return {
        "agentsFound": len(addresses),
        "collected": time.time(),
        "nodes": nodes,
    }


def collect_nodes_safe():
    """collect_nodes(), but a failure degrades to an empty answer
    instead of a 500 on the dashboard."""
    try:
        return collect_nodes()
    except Exception as exc:  # noqa: BLE001 — never 500 the dashboard
        sys.stderr.write(f"[prober] node collection failed: {type(exc).__name__}: {exc}\n")
        return {"agentsFound": 0, "collected": time.time(), "nodes": []}


def nodes_payload():
    """Per-node FIPS mode, cached for NODES_CACHE_S.

    A refresh is single-flight: one request performs the fan-out while
    concurrent requests serve the previous answer instead of queueing
    behind it — against stalled agents a fan-out can block for
    ceil(N / NODE_AGENT_CONCURRENCY) x NODE_AGENT_TIMEOUT_S, which is
    long enough to run out a proxy's read timeout. Only the very first
    request (no cached answer yet) waits for a running collection.
    """
    with NODES.cond:
        while NODES.collecting and NODES.payload is None:
            NODES.cond.wait()
        fresh = NODES.payload is not None and time.time() - NODES.collected < NODES_CACHE_S
        if fresh or NODES.collecting:
            return NODES.payload
        NODES.collecting = True
    payload = None
    try:
        payload = collect_nodes_safe()
    finally:
        with NODES.cond:
            if payload is not None:
                NODES.payload = payload
                NODES.collected = time.time()
            NODES.collecting = False
            NODES.cond.notify_all()
    with NODES.cond:
        return NODES.payload


# ---------------------------------------------------------------------------
# Node FIPS: agent (python3 prober.py --node-agent, one pod per node)
# ---------------------------------------------------------------------------
#
# Reports exactly one fact about its node: the kernel FIPS flag. It runs
# unprivileged with no host mounts, no host namespaces and no API token.
# Unlike the sidecar it must listen on the pod network (the collector is
# in another pod), so it serves TLS 1.3 with a service-CA certificate and
# a NetworkPolicy admits only the dashboard pod. What it exposes is not
# sensitive in itself: every pod can already read this flag for its own
# node.


def read_fips_flag(path=FIPS_FLAG_PATH):
    """(text, error) for the kernel FIPS flag file."""
    try:
        with open(path) as handle:
            return handle.read(16), None
    except OSError as exc:
        return None, f"cannot read fips_enabled ({type(exc).__name__})"


class AgentHandler(http.server.BaseHTTPRequestHandler):
    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 — stdlib naming
        path = self.path.split("?")[0]
        if path == "/healthz":
            self._json(200, {"ok": True})
        elif path == "/fips":
            text, error = read_fips_flag()
            self._json(200, node_fips_report(os.environ.get("NODE_NAME"), text, error))
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):  # quiet: kubelet probes every few seconds
        pass


class AgentServer(http.server.ThreadingHTTPServer):
    """HTTPS server that loads the certificate per connection, so a
    service-CA rotation of the mounted secret is picked up without a
    restart, and that never lets a bad handshake take the accept loop
    down."""

    daemon_threads = True
    cert_file = NODE_AGENT_CERT
    key_file = NODE_AGENT_KEY

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(NODE_AGENT_TIMEOUT_S)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        try:
            ctx.load_cert_chain(self.cert_file, self.key_file)
            # Handshake deferred to the handler thread (first read), so a
            # slow or silent client cannot stall the accept loop.
            return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr
        except (OSError, ssl.SSLError):
            sock.close()
            raise OSError("TLS setup failed")  # socketserver skips this request

    def handle_error(self, request, client_address):  # keep agent logs compact
        pass


class DualStackAgentServer(AgentServer):
    """One listener for IPv4, IPv6 and dual-stack pod networks."""

    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def serve_node_agent(port=NODE_AGENT_PORT):
    try:
        server = DualStackAgentServer(("::", port), AgentHandler)
    except OSError:
        # Node kernels booted with IPv6 disabled have no AF_INET6 at all.
        server = AgentServer(("0.0.0.0", port), AgentHandler)
    server.serve_forever()


# ---------------------------------------------------------------------------
# HTTP service (behind the plugin nginx at /probe/)
# ---------------------------------------------------------------------------


class Handler(http.server.BaseHTTPRequestHandler):
    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 — stdlib naming
        path = self.path.split("?")[0]
        query = self.path.split("?")[1] if "?" in self.path else ""
        if path == "/healthz":
            self._json(200, {"ok": True})
        elif path == "/results":
            with STATE.lock:
                never_scanned = STATE.finished is None and not STATE.running
                already_running = STATE.running
                fresh = (
                    STATE.finished is not None
                    and time.time() - STATE.finished < MIN_RESCAN_COOLDOWN_S
                )
                now_stale = (
                    STATE.finished is not None
                    and time.time() - STATE.finished >= MIN_RESCAN_COOLDOWN_S
                )

                if "refresh=1" in query:
                    if never_scanned or now_stale:
                        start = True
                    elif already_running:
                        # Acknowledge: chain a re-scan after the current one
                        # instead of silently dropping the request.
                        STATE.rerun_requested = True
                        start = False
                    else:
                        # Recent complete scan — ignore spam within cooldown.
                        start = False
                else:
                    # Server-authoritative self-start: if no scan has EVER
                    # run on this instance, kick one off rather than
                    # returning an empty view forever. Triggering must not
                    # depend on any client-side condition (they can wedge);
                    # a plain GET from a browser that never sent
                    # ?refresh=1 must still converge to real results.
                    start = never_scanned

            if start:
                threading.Thread(target=run_scan, daemon=True).start()
                time.sleep(0.2)  # let the scan flip the status flag
            self._json(200, results_payload())
        elif path == "/nodes":
            self._json(200, nodes_payload())
        elif path in ("/rhoso", "/rhoso/refresh"):
            refresh = path.endswith("/refresh") or "refresh=1" in query
            self._json(200, rhoso_payload(refresh=refresh))
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):  # keep sidecar logs compact
        sys.stderr.write("[prober] " + (fmt % args) + "\n")


def serve():
    # Loopback only: the sidecar must be reachable solely from the plugin's
    # own nginx (which fronts it behind the console's authenticated proxy).
    # Binding the pod network would let ANY in-cluster workload trigger
    # scans and read the endpoint inventory with no authentication.
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), Handler)
    server.serve_forever()


# ---------------------------------------------------------------------------
# Self-test (pure logic only; no network, no cluster)
# ---------------------------------------------------------------------------


def selftest():
    failures = 0
    passed = 0

    def check(label, actual, expected):
        nonlocal failures
        nonlocal passed
        ok = actual == expected
        if not ok:
            failures += 1
        else:
            passed += 1
        print(f"  {'PASS' if ok else 'FAIL'}  {label}"
              + ("" if ok else f"\n         expected {expected!r}\n         actual   {actual!r}"))

    print("=== tls port selection ===")
    check(
        "well-known TLS port 8443 selected",
        tls_ports_for_service([{"name": "https", "port": 8443}]),
        [8443],
    )
    check(
        "port named 'webhook' selected",
        tls_ports_for_service([{"name": "webhook", "port": 9377}]),
        [9377],
    )

    check(
        "plain http port skipped",
        tls_ports_for_service([{"name": "http", "port": 80}, {"name": "metrics", "port": 9090}]),
        [],
    )
    check("empty ports -> []", tls_ports_for_service(None), [])

    print("=== verdict mapping ===")
    check("both accepted -> legacy-tls12", probe_verdict(True, True, None), "legacy-tls12")
    check("1.2 only -> tls12-only", probe_verdict(True, False, None), "tls12-only")
    check("1.3 only -> modern", probe_verdict(False, True, None), "modern-tls13")
    check("1.3 + ML-KEM -> pq-ready", probe_verdict(False, True, True), "pq-ready")
    check("plaintext -> not-tls",
          probe_verdict(False, False, None, "error:wrong version number"), "not-tls")
    check("plaintext (record-layer failure signature) -> not-tls",
          probe_verdict(
              False, False, None,
              "error:0A000139:SSL routines::record layer failure:../ssl/record/rec_layer_s3.c:698:"),
          "not-tls")
    check("no answer -> unreachable", probe_verdict(False, False, None), "unreachable")

    print("=== s_client output parsing ===")
    check("group parsed", parse_negotiated_group("Negotiated TLS1.3 group: X25519MLKEM768\n"),
          "X25519MLKEM768")
    check("no group line -> None", parse_negotiated_group("New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256"), None)
    check("literal <NULL> line -> None",
          parse_negotiated_group("Negotiated TLS1.3 group: <NULL>"), "<NULL>")
    check("group on FAILED handshake -> None (real-bug regression)",
          group_from_output("Negotiated TLS1.3 group: <NULL>\nNew, (NONE), Cipher is (NONE)"),
          None)
    check("group on success -> X25519MLKEM768",
          group_from_output("Negotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256"),
          "X25519MLKEM768")
    check("failed handshake without group line -> None",
          group_from_output("New, (NONE), Cipher is (NONE)"), None)
    check("empty output -> None", group_from_output(None), None)
    check("established -> accepted", s_client_accepted(b"CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n"), True)
    check("protocol-version alert -> rejected",
          s_client_accepted(b"CONNECTION ESTABLISHED\ntlsv1 alert protocol version:  SSL alert number 70\nNew, (NONE), Cipher is (NONE)"),
          False)
    check("none cipher -> rejected", s_client_accepted(b"New, (NONE), Cipher is (NONE)"), False)
    check("no output -> rejected", s_client_accepted(None), False)

    print("=== unreachable-reason preflight (TCP) ===")
    # A guaranteed-unbound local port: bind, read the port, close.
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        refused_port = s.getsockname()[1]
    check("closed local port -> refused",
          tcp_unreachable_reason("127.0.0.1", refused_port), "refused")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        check("live listener -> None (reachable)",
              tcp_unreachable_reason("127.0.0.1", listener.getsockname()[1]), None)
    # TEST-NET-3: unroutable by definition. Whether the stack times out
    # or reports the network unreachable, nothing answers -> filtered.
    check("unroutable address -> filtered",
          tcp_unreachable_reason("203.0.113.10", 1, timeout_s=0.3), "filtered")
    check("unresolvable name -> dns",
          tcp_unreachable_reason("no-such-host.invalid", 443), "dns")
    check("refused error explains no listener",
          "nothing answered" in unreachable_error("refused"), True)
    check("filtered error explains the policy possibility",
          "NetworkPolicy" in unreachable_error("filtered"), True)
    check("unknown reason -> empty string", unreachable_error("nonsense"), "")

    # End-to-end short-circuit: a refused target never spawns openssl.
    pre = probe_target({"host": "127.0.0.1", "port": refused_port, "sni": None})
    check("short-circuit: verdict unreachable",
          pre["verdict"], "unreachable")
    check("short-circuit: carries the reason",
          pre["unreachableReason"], "refused")
    check("short-circuit: error text from the mapping",
          pre["error"], unreachable_error("refused"))

    print("=== node FIPS flag ===")
    check("kernel '1' -> enabled", parse_fips_flag("1\n"), True)
    check("kernel '0' -> disabled", parse_fips_flag("0\n"), False)
    check("empty -> unknown (never 'not FIPS')", parse_fips_flag(""), None)
    check("unexpected content -> unknown", parse_fips_flag("yes"), None)
    check("missing file -> unknown", parse_fips_flag(None), None)
    check("report carries node name and flag",
          node_fips_report("worker-0", "1\n"),
          {"nodeName": "worker-0", "fipsEnabled": True, "error": None})
    check("report without a node name stays null (not empty string)",
          node_fips_report("", "0")["nodeName"], None)
    missing_text, missing_error = read_fips_flag("/nonexistent/fips_enabled")
    check("unreadable flag file -> error, unknown value",
          (missing_text, parse_fips_flag(missing_text), bool(missing_error)), (None, None, True))

    print("=== node agent answer validation ===")
    check("valid answer passes through",
          validated_agent_report({"nodeName": "n1", "fipsEnabled": False, "error": None}),
          {"nodeName": "n1", "fipsEnabled": False, "error": None})
    check("extra fields are dropped",
          validated_agent_report({"nodeName": "n1", "fipsEnabled": True, "x": "y"}),
          {"nodeName": "n1", "fipsEnabled": True, "error": None})
    check("non-boolean flag rejected (no truthy strings)",
          validated_agent_report({"nodeName": "n1", "fipsEnabled": "1"}), None)
    check("missing node name rejected",
          validated_agent_report({"fipsEnabled": True}), None)
    check("oversized node name rejected",
          validated_agent_report({"nodeName": "n" * 300, "fipsEnabled": True}), None)
    check("non-object rejected", validated_agent_report(["n1"]), None)
    check("200 body extracted",
          http_response_body(b"HTTP/1.0 200 OK\r\nA: b\r\n\r\n{}"), b"{}")
    check("non-200 -> None", http_response_body(b"HTTP/1.0 404 Not Found\r\n\r\n{}"), None)
    check("truncated response -> None", http_response_body(b"HTTP/1.0 200 OK\r\n"), None)

    print("=== RHOSO: component, role and target selection ===")
    check("keystone service -> Keystone", rhoso_component("keystone-internal"), "Keystone")
    check("galera service named 'openstack' -> Galera", rhoso_component("openstack-cell1"), "Galera")
    check("ovsdbserver -> OVN", rhoso_component("ovsdbserver-nb-0"), "OVN")
    check("unknown service -> Other", rhoso_component("something-else"), "Other")
    check("3306 is MySQL behind STARTTLS", rhoso_port_role(3306), ("database", "MySQL", "mysql"))
    check("unlisted port defaults to an API", rhoso_port_role(8774, "nova-internal"),
          ("api", "HTTP API", None))
    check("port named metrics -> metrics", rhoso_port_role(8080, "http-metrics")[0], "metrics")
    svc_targets = rhoso_service_targets(
        [
            {"metadata": {"name": "keystone-internal"},
             "spec": {"ports": [{"name": "keystone-internal", "port": 5000}]}},
            {"metadata": {"name": "dnsmasq-dns"},
             "spec": {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}},
            {"metadata": {"name": "openstack-galera"},
             "spec": {"ports": [{"name": "mysql", "port": 3306}]}},
        ],
        "openstack",
    )
    check("every TCP port is a target, UDP skipped, galera gains 4567",
          [(t["name"], t["port"]) for t in svc_targets],
          [("dnsmasq-dns", 53), ("openstack-galera", 3306), ("openstack-galera", 4567),
           ("keystone-internal", 5000)])
    check("undeclared extra port is marked",
          [t["declared"] for t in svc_targets if t["port"] == 4567], [False])
    check("target host is the in-cluster DNS name",
          svc_targets[-1]["host"], "keystone-internal.openstack.svc")
    check("mysql target carries the starttls mode",
          [t["starttls"] for t in svc_targets if t["port"] == 3306], ["mysql"])

    print("=== RHOSO: handshake detail parsing ===")
    full12 = (
        "Certificate chain\n"
        " 0 s:\n   i:CN=rootca-internal\n"
        "   a:PKEY: RSA, 2048 (bit); sigalg: sha384WithRSAEncryption\n"
        "   v:NotBefore: Nov 27 15:40:03 2025 GMT; NotAfter: Nov 26 15:40:03 2030 GMT\n"
        " 1 s:CN=rootca-internal\n   i:CN=rootca-internal\n"
        "   a:PKEY: RSA, 3072 (bit); sigalg: sha256WithRSAEncryption\n"
        "   v:NotBefore: Nov 27 15:38:34 2025 GMT; NotAfter: Nov 25 15:38:34 2035 GMT\n"
        "subject=\nissuer=CN=rootca-internal\n"
        "Peer signature type: rsa_pss_rsae_sha256\n"
        "Peer Temp Key: X25519, 253 bits\n"
        "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
    )
    d = parse_handshake_details(full12)
    check("cipher", d["cipher"], "ECDHE-RSA-AES256-GCM-SHA384")
    check("key exchange from temp key", d["keyExchange"], "X25519")
    check("leaf key, not the CA's", d["certKey"], "RSA 2048")
    check("leaf signature", d["certSignature"], "sha384WithRSAEncryption")
    check("leaf expiry as epoch", d["certNotAfter"],
          ssl.cert_time_to_seconds("Nov 26 15:40:03 2030 GMT"))
    check("issuer", d["certIssuer"], "CN=rootca-internal")
    check("negotiated group line wins over temp key",
          parse_handshake_details(
              "Negotiated TLS1.3 group: X25519MLKEM768\nPeer Temp Key: X25519, 253 bits\n"
          )["keyExchange"], "X25519MLKEM768")
    check("failed handshake -> no cipher",
          parse_handshake_details("New, (NONE), Cipher is (NONE)\n")["cipher"], None)
    check("empty output -> all None",
          set(parse_handshake_details(None).values()), {None})

    print("=== RHOSO: verdicts, presence, config summaries ===")
    check("open port, no handshake -> not-tls", rhoso_verdict(False, False, None), "not-tls")
    check("both versions -> legacy-tls12", rhoso_verdict(True, True, True), "legacy-tls12")
    check("1.3 + ML-KEM only -> pq-ready", rhoso_verdict(False, True, True), "pq-ready")
    check("control plane listed -> present", rhoso_presence([{}], "ok"), True)
    check("CRD installed, no control plane -> not present", rhoso_presence([], "ok"), False)
    check("CRD missing (404) -> not present", rhoso_presence([], "absent"), False)
    check("RBAC denied -> unknown, never 'not present'", rhoso_presence([], "denied"), None)
    cp = rhoso_control_plane_summary({
        "metadata": {"namespace": "openstack", "name": "cp"},
        "spec": {"tls": {"ingress": {"enabled": True}, "podLevel": {"enabled": False}},
                 "keystone": {"enabled": True}, "heat": {"enabled": False}, "secret": "x"},
        "status": {"deployedVersion": "18.0.1",
                   "conditions": [{"type": "Ready", "status": "True"}],
                   "tls": {"caList": [{"name": "rootca-internal", "expires": "2035-01-01T00:00:00Z"}]}},
    })
    check("control plane TLS flags", (cp["ingressTls"], cp["podLevelTls"]), (True, False))
    check("only enabled services listed", cp["enabledServices"], ["keystone"])
    check("control plane ready + CA list", (cp["ready"], cp["certificateAuthorities"][0]["name"]),
          (True, "rootca-internal"))
    check("absent tls block -> None, not False",
          rhoso_control_plane_summary({})["podLevelTls"], None)
    check("nodeset summary",
          rhoso_nodeset_summary({"metadata": {"name": "edpm"},
                                 "spec": {"tlsEnabled": True, "nodes": {"a": {}, "b": {}}}}),
          {"namespace": "", "name": "edpm", "ready": None, "tlsEnabled": True, "nodeCount": 2})
    cert = rhoso_certificate_summary({"metadata": {"name": "c"},
                                      "spec": {"issuerRef": {"name": "rootca-internal"}},
                                      "status": {"notAfter": "2030-11-26T15:40:03Z"}})
    check("certificate without privateKey -> cert-manager default RSA 2048, flagged",
          (cert["keyAlgorithm"], cert["keySize"], cert["keyDefaulted"]), ("RSA", 2048, True))
    check("explicit key is kept",
          rhoso_certificate_summary({"spec": {"privateKey": {"algorithm": "ECDSA", "size": 384}}})["keySize"],
          384)

    print("=== RHOSO: scan start rules ===")
    check("first plain GET self-starts", rhoso_should_start(False, True, False, None), (True, False))
    check("plain GET after a scan does not rescan", rhoso_should_start(False, False, False, 999), (False, False))
    check("refresh after cooldown starts", rhoso_should_start(True, False, False, 60), (True, False))
    check("refresh inside cooldown ignored", rhoso_should_start(True, False, False, 5), (False, False))
    check("refresh while running chains", rhoso_should_start(True, False, True, None), (False, True))

    print("")
    if failures:
        print(f"{failures} self-test check(s) FAILED")
        sys.exit(1)
    print(f"All prober self-test checks passed ({passed} checks).")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    elif "--node-agent" in sys.argv:
        serve_node_agent()
    else:
        serve()

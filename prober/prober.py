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

Node-agent mode (python3 prober.py --node-agent) is the same file run as a
DaemonSet: it reports the kernel FIPS flag of the node it runs on and
nothing else. See the "Node FIPS" sections below.

Self-test (no network):  python3 prober.py --selftest
"""

import http.server
import json
import os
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

#!/usr/bin/env python3
"""
State-machine tests for the TLS prober sidecar.

Covers the layer behind the http endpoints — the part the pure-logic
selftest cannot reach: scan triggering (self-start, cooldown,
rerun-chaining), error classification, and the JSON payload contract
shared with the TypeScript TlsProbeStatus interface.

Runs an in-process ThreadingHTTPServer against the real Handler on an
ephemeral loopback port. No cluster, no TLS, no external subprocesses:
run_scan's collaborators (build_targets, probe_target) are replaced with
deterministic fakes via module attribute patching, which the handler
resolves at call time.

Run standalone:  python3 prober/test_state.py
(Also invoked via: npm run test:probe)
"""

import http.server
import importlib.util
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request

# Load the prober module from this directory.
_spec = importlib.util.spec_from_file_location(
    "prober", __file__.replace("test_state.py", "prober.py")
)
prober = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prober)

# Keep the real run_scan: tests monkeypatch prober.run_scan and must be
# able to restore THIS module's function (not a reimported copy, whose
# globals would point at a different module and bypass the fakes).
REAL_RUN_SCAN = prober.run_scan

failures = 0
passed = 0


def check(label, actual, expected=True):
    global failures
    global passed
    ok = actual == expected
    if not ok:
        failures += 1
    else:
        passed += 1
    print(
        f"  {'PASS' if ok else 'FAIL'}  {label}"
        + ("" if ok else f"\n         expected: {expected!r}\n         actual:   {actual!r}")
    )


def reset_state():
    prober.STATE = prober.ScanState()


def tls_probe_target_fields():
    """Field names of the TypeScript TlsProbeTarget interface, parsed
    out of src/models/types.ts.

    Pins the Python result payload to the TS contract field-for-field:
    a rename or field added on one side without the other fails the
    suite instead of surfacing later as an undefined field in the UI.

    A field line looks like `  name?: type;` — an identifier, an
    optional `?`, then a colon. JSDoc comment lines (`*`, `/**`, `//`)
    and prose never match that shape, so the block's comments (the
    unreachableReason field carries a multiline JSDoc note) parse
    robustly.
    """
    path = os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..", "src", "models", "types.ts",
    ))
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    m = re.search(r"export interface TlsProbeTarget \{(.*?)\n\}", src, re.DOTALL)
    if not m:
        raise SystemExit(f"TlsProbeTarget interface not found in {path}")
    fields = set()
    for line in m.group(1).splitlines():
        fm = re.match(r"\s*([A-Za-z_$][A-Za-z0-9_$]*)\?*\s*:", line)
        if fm:
            fields.add(fm.group(1))
    return fields


def ts_interface_fields(name):
    """Field names of a flat TypeScript interface in src/models/types.ts
    (same contract-pin idea as tls_probe_target_fields)."""
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "src", "models", "types.ts",
    )
    with open(path) as handle:
        source = handle.read()
    match = re.search(r"export interface %s \{(.*?)\n\}" % re.escape(name), source, re.S)
    if not match:
        return set()
    body = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.S)
    return set(re.findall(r"^\s*(\w+)\??:", body, re.M))


def start_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), prober.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def get(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def main():
    server, base = start_server()

    print("=== payload contract (matches TS TlsProbeStatus) ===")
    reset_state()
    payload = prober.results_payload()
    expected_keys = {
        "status",
        "started",
        "finished",
        "error",
        "targetCount",
        "routesSkipped",
        "pendingRerun",
        "openssl",
        "results",
    }
    check("payload keys exactly match the TS interface", set(payload) == expected_keys)
    check("fresh state is idle", payload["status"], "idle")
    check("fresh state pendingRerun is false", payload["pendingRerun"], False)

    print("=== error classification (no raw exceptions to the UI) ===")
    check(
        "HTTPError -> class with code",
        prober.classify_scan_error(urllib.error.HTTPError(None, 403, "forbidden", None, None)),
        "kubernetes api error (HTTP 403)",
    )
    check(
        "URLError -> unreachable",
        prober.classify_scan_error(urllib.error.URLError("conn refused")),
        "kubernetes api unreachable",
    )
    check(
        "TimeoutError -> timed out",
        prober.classify_scan_error(TimeoutError()),
        "scan timed out",
    )
    check(
        "RuntimeError -> class with type name",
        prober.classify_scan_error(RuntimeError("secret detail")),
        "scan failed (RuntimeError)",
    )

    print("=== self-start: a plain GET on a fresh instance starts a scan ===")
    reset_state()
    calls = {"run_scan": 0}

    def fake_run_scan():
        # Imitate the visible sections of a real scan.
        calls["run_scan"] += 1
        with prober.STATE.lock:
            prober.STATE.running = True
            prober.STATE.started = time.time()
            prober.STATE.targets = [{"id": "service/one"}]
            prober.STATE.results = []
        with prober.STATE.lock:
            prober.STATE.running = False
            prober.STATE.results = [{"verdict": "pq-ready"}]
            prober.STATE.finished = time.time()

    prober.run_scan = fake_run_scan
    status, body = get(f"{base}/results")
    check("plain GET triggered a scan", calls["run_scan"], 1)

    # Second plain GET: already scanned, must NOT restart.
    status, body = get(f"{base}/results")
    check("second plain GET does not restart", calls["run_scan"], 1)
    check("scanned state is complete", body["status"], "complete")

    print("=== cooldown: refresh inside the window is ignored ===")
    reset_state()
    with prober.STATE.lock:
        prober.STATE.finished = time.time() - 5  # seconds ago — inside cooldown
    prober.run_scan = fake_run_scan  # fresh counter not needed; count via calls reset
    calls["run_scan"] = 0
    _, body = get(f"{base}/results?refresh=1")
    check("refresh within cooldown ignored", calls["run_scan"], 0)

    with prober.STATE.lock:
        prober.STATE.finished = time.time() - (prober.MIN_RESCAN_COOLDOWN_S + 5)
    _, body = get(f"{base}/results?refresh=1")
    check("refresh after cooldown starts a scan", calls["run_scan"], 1)

    print("=== rerun chaining: refresh during a running scan is queued, not lost ===")
    reset_state()
    release = threading.Event()
    build_calls = {"n": 0}

    def fake_build_targets():
        build_calls["n"] += 1
        if build_calls["n"] == 1:
            release.wait(10)  # block the first scan until the rerun request lands
        return [
            {"id": "service/x:443", "kind": "Service", "namespace": "n", "name": "x",
             "host": "x.n.svc", "sni": "x.n.svc", "port": 443},
            {"id": "service/y:444", "kind": "Service", "namespace": "n", "name": "y",
             "host": "y.n.svc", "sni": "y.n.svc", "port": 444},
        ], False

    def fake_probe_target(t):
        # Stub result shape: exactly the TlsProbeTarget field set of the
        # TS interface (id .. error) — pinned by the per-result payload
        # contract check below. One refused stub (nothing listening) and
        # one reachable stub with a null reason cover both preflight
        # outcomes the UI must distinguish.
        result = {
            "id": t["id"],
            "kind": t["kind"],
            "namespace": t["namespace"],
            "name": t["name"],
            "host": t["host"],
            "port": t["port"],
            "verdict": "pq-ready",
            "tls12Accepted": False,
            "tls13Accepted": True,
            "negotiatedGroup": "X25519MLKEM768",
            "unreachableReason": None,
            "termination": "",
            "error": None,
        }
        if t["port"] == 444:
            result.update(
                verdict="unreachable",
                tls13Accepted=False,
                negotiatedGroup=None,
                unreachableReason="refused",
                error=prober.unreachable_error("refused"),
            )
        return result

    prober.build_targets = fake_build_targets
    prober.probe_target = fake_probe_target
    prober.run_scan = REAL_RUN_SCAN

    t1 = threading.Thread(target=REAL_RUN_SCAN, daemon=True)
    t1.start()
    # Wait until the first scan is running (blocked inside build_targets).
    deadline = time.time() + 5
    while time.time() < deadline:
        with prober.STATE.lock:
            if prober.STATE.running:
                break
        time.sleep(0.05)

    _, body = get(f"{base}/results?refresh=1")
    check("refresh during scan does not restart", build_calls["n"], 1)
    check("refresh during scan reported as pendingRerun", body["pendingRerun"], True)

    release.set()
    t1.join(10)
    # The finally block must chain the queued rerun: second scan runs.
    deadline = time.time() + 10
    while time.time() < deadline and build_calls["n"] < 2:
        time.sleep(0.05)
    check("queued rerun was chained after completion", build_calls["n"], 2)

    # Wait for the CHAINED scan to finish, not merely start: asserting
    # immediately after build #2 begins is a race (status may still be
    # 'running' with empty results).
    deadline = time.time() + 10
    while time.time() < deadline:
        payload = prober.results_payload()
        if (
            build_calls["n"] >= 2
            and payload["status"] == "complete"
            and payload["results"]
        ):
            break
        time.sleep(0.05)

    # NOTE: results_payload() takes STATE.lock itself; read state OUTSIDE
    # the lock or the test self-deadlocks on the non-reentrant Lock.
    with prober.STATE.lock:
        check("rerun flag cleared after chaining", prober.STATE.rerun_requested, False)
    payload = prober.results_payload()
    check("final state complete with results", payload["status"], "complete")
    check(
        "chained scan stored results",
        len(payload["results"]) >= 1,
        True,
    )
    by_id = {r["id"]: r for r in payload["results"]}
    check("refused result carries its reason into the payload",
          by_id["service/y:444"]["unreachableReason"], "refused")
    check("refused result error comes from the reason mapping",
          by_id["service/y:444"]["error"],
          prober.unreachable_error("refused"))
    check("reachable result carries a null reason",
          by_id["service/x:443"]["unreachableReason"], None)

    print("=== per-result payload contract (matches TS TlsProbeTarget) ===")
    ts_fields = tls_probe_target_fields()
    # Parser sanity: a formatting change in types.ts must fail loudly
    # here rather than vacuously pass the per-result checks below.
    check(
        "TS interface parser reads every TlsProbeTarget field",
        ts_fields,
        {
            "id", "kind", "namespace", "name", "host", "port", "verdict",
            "tls12Accepted", "tls13Accepted", "negotiatedGroup",
            "unreachableReason", "termination", "error",
        },
    )
    # Every result object the payload carries must field-for-field match
    # the TS interface: a key renamed, added, or dropped on either side
    # (Python payload vs TlsProbeTarget) fails the suite.
    for r in payload["results"]:
        check(
            f"result {r['id']!r} keys exactly match the TS TlsProbeTarget fields",
            set(r),
            ts_fields,
        )

    print("=== /nodes (node FIPS collection) ===")
    # Collaborators faked: name resolution and the per-agent TLS fetch
    # (covered unfaked in test_tls_integration.py).
    real_resolve, real_fetch, real_ctx = (
        prober.resolve_node_agents, prober.fetch_node_agent, prober.node_agent_client_context,
    )
    fetches = {"n": 0}

    def fake_fetch(address, host, ctx):
        fetches["n"] += 1
        if address == "10.0.0.3":
            return {"nodeName": None, "fipsEnabled": None, "error": "agent unreachable"}
        return {"nodeName": f"node-{address[-1]}", "fipsEnabled": address == "10.0.0.1", "error": None}

    prober.node_agent_client_context = lambda: None
    prober.fetch_node_agent = fake_fetch
    try:
        prober.resolve_node_agents = lambda host: []
        prober.NODES = prober.NodesState()
        status, body = get(f"{base}/nodes")
        check("no agents deployed: 200 with an empty, well-formed answer",
              (status, body["agentsFound"], body["nodes"]), (200, 0, []))

        prober.resolve_node_agents = lambda host: ["10.0.0.3", "10.0.0.2", "10.0.0.1"]
        status, body = get(f"{base}/nodes")
        check("answer is cached within the window (no re-collection)", body["agentsFound"], 0)

        prober.NODES = prober.NodesState()
        status, body = get(f"{base}/nodes")
        check("payload keys exactly match the TS NodeFipsStatus interface",
              set(body), ts_interface_fields("NodeFipsStatus"))
        check("every agent address was asked once", (body["agentsFound"], fetches["n"]), (3, 3))
        check("reports sorted by node name, unreachable agents last",
              [n["nodeName"] for n in body["nodes"]], ["node-1", "node-2", None])
        check("per-node flags relayed as booleans",
              [n["fipsEnabled"] for n in body["nodes"]], [True, False, None])
        for n in body["nodes"]:
            check(f"node report {n['nodeName']!r} keys exactly match the TS NodeFipsReport fields",
                  set(n), ts_interface_fields("NodeFipsReport"))

        def boom(host):
            raise RuntimeError("resolver exploded")

        prober.resolve_node_agents = boom
        prober.NODES = prober.NodesState()
        status, body = get(f"{base}/nodes")
        check("collection failure never 500s the dashboard",
              (status, body["agentsFound"], body["nodes"]), (200, 0, []))

        # Refreshes are single-flight: requests arriving while a slow
        # fan-out runs serve the previous cached answer instead of
        # queueing behind it (worst case ceil(agents/16) x 3 s).
        prober.resolve_node_agents = lambda host: ["10.0.0.1"]
        prober.fetch_node_agent = lambda address, host, ctx: {
            "nodeName": "node-1", "fipsEnabled": True, "error": None}
        prober.NODES = prober.NodesState()
        get(f"{base}/nodes")  # prime the cache

        fanout_started = threading.Event()

        def slow_fetch(address, host, ctx):
            fanout_started.set()
            time.sleep(1.5)
            return {"nodeName": "node-1", "fipsEnabled": False, "error": None}

        prober.fetch_node_agent = slow_fetch
        prober.NODES.collected = 0.0  # force the next request to refresh

        refreshed = {}

        def refresh():
            refreshed["status"], refreshed["body"] = get(f"{base}/nodes")

        worker = threading.Thread(target=refresh)
        worker.start()
        if not fanout_started.wait(5):
            check("refresh request started collecting", False)
        status, body = get(f"{base}/nodes")
        check("stale answer served while a refresh is in flight",
              [n["fipsEnabled"] for n in body["nodes"]], [True])
        worker.join(10)
        check("the refreshing request got the fresh answer",
              [n["fipsEnabled"] for n in refreshed["body"]["nodes"]], [False])
        status, body = get(f"{base}/nodes")
        check("subsequent requests see the refreshed cache",
              [n["fipsEnabled"] for n in body["nodes"]], [False])
    finally:
        prober.resolve_node_agents, prober.fetch_node_agent, prober.node_agent_client_context = (
            real_resolve, real_fetch, real_ctx,
        )

    print("=== handler basics ===")
    status, body = get(f"{base}/healthz")
    check("healthz responds ok", (status, body), (200, {"ok": True}))
    status, body = get(f"{base}/nope")
    check("unknown path is 404", status, 404)

    server.shutdown()
    print("")
    if failures:
        print(f"{failures} state test check(s) FAILED")
        sys.exit(1)
    print(f"All prober state-machine checks passed ({passed} checks).")


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""Offline, deterministic seam tests for the L1 bypass probe prototype.

All target servers live on 127.0.0.1:0 and are closed in tearDown.
No external network access is required.
"""

import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import l1_probe  # noqa: E402


class _MockHttpServer(object):
    """Minimal HTTP server that keeps the connection open briefly."""

    def __init__(self, hold=1.2):
        self.hold = hold
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(3.0)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                         b"Connection: keep-alive\r\n\r\nok")
            time.sleep(self.hold)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class _MockTcpServer(object):
    """Accepts TCP connections and holds them open until the client leaves."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._conns = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self._conns.append(conn)
            threading.Thread(target=self._drain, args=(conn,), daemon=True).start()

    @staticmethod
    def _drain(conn):
        try:
            conn.settimeout(5.0)
            while True:
                if not conn.recv(4096):
                    return
        except OSError:
            return

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        for c in self._conns:
            try:
                c.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


CHILD_PROXIED = r"""
import http.client, os, time
proxy = os.environ["HTTP_PROXY"]
hostport = proxy.split("//", 1)[1]
h, p = hostport.split(":")
conn = http.client.HTTPConnection(h, int(p), timeout=5)
conn.request("GET", "http://127.0.0.1:%s/" % os.environ["MOCK_HTTP_PORT"])
resp = conn.getresponse()
resp.read()
time.sleep(1.0)
conn.close()
"""

CHILD_DIRECT = r"""
import socket, sys, time
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), timeout=5)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("127.0.0.1", 0))
u.sendto(b"ping", ("127.0.0.1", port))
time.sleep(1.0)
u.close()
s.close()
"""

GRANDCHILD = r"""
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
time.sleep(1.0)
s.close()
"""

CHILD_MIXED_ROOT = r"""
import http.client, os, subprocess, sys, time
GRANDCHILD_SRC = __GRANDCHILD__
proxy = os.environ["HTTP_PROXY"]
hostport = proxy.split("//", 1)[1]
h, p = hostport.split(":")
conn = http.client.HTTPConnection(h, int(p), timeout=5)
conn.request("GET", "http://127.0.0.1:%s/" % os.environ["MOCK_HTTP_PORT"])
resp = conn.getresponse()
resp.read()
subprocess.Popen([sys.executable, "-c", GRANDCHILD_SRC, os.environ["MOCK_TCP_PORT"]])
time.sleep(1.2)
conn.close()
"""

CHILD_LISTEN_ONLY = r"""
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(4)
time.sleep(1.0)
s.close()
"""


class L1ProbeTestBase(unittest.TestCase):
    def setUp(self):
        self.http_server = _MockHttpServer()
        self.tcp_server = _MockTcpServer()
        self.proxy = l1_probe.ProbeProxyServer()
        self.proxy.start()
        self.runner = None
        self.monitor = None

    def tearDown(self):
        if self.monitor is not None:
            self.monitor.stop()
        if self.runner is not None:
            self.runner.close()
        self.proxy.stop()
        self.http_server.close()
        self.tcp_server.close()

    def _launch(self, script, extra_env=None, argv=()):
        command = [sys.executable, "-c", script]
        command.extend(str(a) for a in argv)
        env = {"MOCK_HTTP_PORT": str(self.http_server.port),
               "MOCK_TCP_PORT": str(self.tcp_server.port)}
        env.update(extra_env or {})
        self.runner = l1_probe.Win32JobRunner(command, extra_env=env)
        root_pid = self.runner.start(self.proxy.port)
        self.monitor = l1_probe.Win32NetTableMonitor(self.runner, interval_ms=50)
        self.monitor.start()
        return root_pid

    def _classify(self, loopback_bypass=False):
        return l1_probe.classify_result(
            self.proxy.hits, self.monitor.tcp_events, self.monitor.udp_events,
            self.proxy.port,
            treat_loopback_non_probe_as_bypass=loopback_bypass)


class TestProxiedOnly(L1ProbeTestBase):
    def test_child_uses_probe_proxy_only(self):
        root_pid = self._launch(CHILD_PROXIED)
        time.sleep(1.6)
        self.monitor.stop()
        result = self._classify()
        self.assertEqual(result["verdict"], l1_probe.PROXIED_ONLY)
        self.assertGreaterEqual(result["probe_hits"], 1)
        self.assertEqual(len(result["bypass_tcp"]), 0)
        self.assertEqual(len(result["udp_sockets"]), 0)
        self.assertEqual(result["probe_hit_details"][0]["method"], "GET")
        self.assertEqual(result["probe_hit_details"][0]["target_port"],
                         self.http_server.port)
        self.assertTrue(any(ev["pid"] == root_pid
                            for ev in result["proxied_tcp"]))


class TestDirectBypass(L1ProbeTestBase):
    def test_tcp_and_udp_bypass_detected(self):
        root_pid = self._launch(CHILD_DIRECT, argv=[self.tcp_server.port])
        time.sleep(1.6)
        self.monitor.stop()
        result = self._classify(loopback_bypass=True)
        self.assertEqual(result["verdict"], l1_probe.DIRECT_BYPASS)
        self.assertEqual(result["probe_hits"], 0)
        self.assertTrue(any(ev["pid"] == root_pid and
                            ev["remote_port"] == self.tcp_server.port
                            for ev in result["bypass_tcp"]))
        self.assertTrue(any(ev["pid"] == root_pid
                            for ev in result["udp_sockets"]))
        self.assertTrue(result["has_udp_activity"])


class TestMixedBypass(L1ProbeTestBase):
    def test_grandchild_bypass_is_attributed(self):
        script = CHILD_MIXED_ROOT.replace("__GRANDCHILD__", repr(GRANDCHILD))
        root_pid = self._launch(script)
        time.sleep(1.8)
        self.monitor.stop()
        job_pids = set(self.monitor.job_pids_seen)
        result = self._classify(loopback_bypass=True)
        self.assertEqual(result["verdict"], l1_probe.MIXED_BYPASS)
        self.assertGreaterEqual(result["probe_hits"], 1)
        self.assertGreaterEqual(len(result["bypass_tcp"]), 1)
        bypass_pids = {ev["pid"] for ev in result["bypass_tcp"]}
        offenders = bypass_pids - {root_pid}
        self.assertTrue(offenders, "expected a grandchild pid among bypass events")
        self.assertTrue(offenders <= job_pids)
        offender = next(ev for ev in result["bypass_tcp"] if ev["pid"] != root_pid)
        self.assertTrue(str(offender.get("image", "")).lower().endswith(".exe"))


class TestBoundariesAndCleanup(L1ProbeTestBase):
    def test_listen_socket_is_not_a_bypass(self):
        self._launch(CHILD_LISTEN_ONLY)
        time.sleep(1.4)
        self.monitor.stop()
        result = self._classify(loopback_bypass=True)
        self.assertEqual(len(result["bypass_tcp"]), 0)
        self.assertEqual(result["verdict"], l1_probe.NO_NETWORK)

    def test_empty_input_is_no_network(self):
        result = l1_probe.classify_result([], [], [], 12345)
        self.assertEqual(result["verdict"], l1_probe.NO_NETWORK)
        self.assertFalse(result["has_udp_activity"])
        self.assertEqual(result["bypass_pids"], [])

    def test_loopback_non_probe_ignored_by_default(self):
        events = [{"protocol": "TCP", "pid": 1, "local_addr": "127.0.0.1",
                   "local_port": 5000, "remote_addr": "127.0.0.1",
                   "remote_port": 9999}]
        default = l1_probe.classify_result([], events, [], 12345)
        self.assertEqual(default["verdict"], l1_probe.NO_NETWORK)
        strict = l1_probe.classify_result([], events, [], 12345,
                                          treat_loopback_non_probe_as_bypass=True)
        self.assertEqual(strict["verdict"], l1_probe.DIRECT_BYPASS)

    def test_job_close_kills_residual_processes(self):
        self._launch(CHILD_LISTEN_ONLY)
        time.sleep(0.4)
        pids = self.runner.list_job_pids()
        self.assertTrue(pids)
        runner = self.runner
        self.runner = None
        runner.close()
        self.assertTrue(runner.job is None)


if __name__ == "__main__":
    unittest.main(verbosity=2)

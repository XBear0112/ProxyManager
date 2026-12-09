#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L1 bypass probe prototype (Windows x64, no administrator required).

Pure Python standard library + ctypes against real Win32 APIs:
  * kernel32.dll  Job Object (process tree tracking + KILL_ON_JOB_CLOSE cleanup)
  * iphlpapi.dll  GetExtendedTcpTable / GetExtendedUdpTable (owner-PID tables)
  * local HTTP/CONNECT probe proxy on 127.0.0.1:0
"""

import argparse
import ctypes
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from ctypes import wintypes

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JobObjectExtendedLimitInformation = 9
JobObjectBasicProcessIdList = 3
ERROR_MORE_DATA = 234
ERROR_INSUFFICIENT_BUFFER = 122

CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NEW_PROCESS_GROUP = 0x00000200

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WAIT_OBJECT_0 = 0

AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1
MIB_TCP_STATE_LISTEN = 2

NO_NETWORK = "NO_NETWORK"
PROXIED_ONLY = "PROXIED_ONLY"
DIRECT_BYPASS = "DIRECT_BYPASS"
MIXED_BYPASS = "MIXED_BYPASS"


def _is_windows():
    return sys.platform == "win32"


class ProbeProxyServer(object):
    """Lightweight local HTTP / CONNECT proxy bound to 127.0.0.1:0."""

    def __init__(self, host="127.0.0.1", port=0):
        self.host = host
        self.requested_port = port
        self.port = None
        self.hits = []
        self._sock = None
        self._accept_thread = None
        self._client_threads = []
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def start(self):
        if self._sock is not None:
            raise RuntimeError("probe proxy already started")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.requested_port))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop.clear()
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="probe-accept", daemon=True)
        self._accept_thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        for t in list(self._client_threads):
            t.join(timeout=2.0)
        self._client_threads = []

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn, addr),
                                 name="probe-client", daemon=True)
            t.start()
            with self._lock:
                self._client_threads.append(t)

    def _record(self, method, target_host, target_port, client_port):
        entry = {
            "method": method,
            "target_host": target_host,
            "target_port": int(target_port),
            "client_port": int(client_port),
            "timestamp": time.time(),
        }
        with self._lock:
            self.hits.append(entry)
        return entry

    def _handle_client(self, conn, addr):
        conn.settimeout(5.0)
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                head += chunk
                if len(head) > 65536:
                    return
            head, _, rest = head.partition(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            try:
                method, target, _version = lines[0].decode("latin-1").split(" ", 2)
            except ValueError:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return

            if method.upper() == "CONNECT":
                host, _, port_s = target.rpartition(":")
                try:
                    port = int(port_s)
                except ValueError:
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                self._record(method.upper(), host, port, addr[1])
                try:
                    upstream = socket.create_connection((host, port), timeout=5.0)
                except OSError:
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    return
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self._relay_both(conn, upstream, b"", rest)
                return

            if "://" not in target:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            _scheme, _, remainder = target.partition("://")
            hostport, _, path = remainder.partition("/")
            path = "/" + path
            if ":" in hostport:
                host, _, port_s = hostport.rpartition(":")
                port = int(port_s)
            else:
                host, port = hostport, 80
            self._record(method.upper(), host, port, addr[1])
            try:
                upstream = socket.create_connection((host, port), timeout=5.0)
            except OSError:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            new_head = ("%s %s HTTP/1.1\r\n" % (method, path)).encode("latin-1")
            for line in lines[1:]:
                if line.lower().startswith(b"proxy-connection"):
                    continue
                new_head += line + b"\r\n"
            new_head += b"\r\n"
            self._relay_both(conn, upstream, new_head, rest)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _pump(src, dst, initial=b""):
        try:
            if initial:
                dst.sendall(initial)
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _relay_both(self, client, upstream, head_to_upstream, leftover):
        upstream.settimeout(None)
        client.settimeout(None)
        if head_to_upstream:
            try:
                upstream.sendall(head_to_upstream)
            except OSError:
                return
        t1 = threading.Thread(target=self._pump,
                              args=(client, upstream, leftover), daemon=True)
        t2 = threading.Thread(target=self._pump,
                              args=(upstream, client, b""), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        for s in (upstream, client):
            try:
                s.close()
            except OSError:
                pass


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
    _fields_ = [
        ("NumberOfAssignedProcesses", wintypes.DWORD),
        ("NumberOfProcessIdsInList", wintypes.DWORD),
        ("ProcessIdList", ctypes.c_size_t * 1),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


def _ntoh_port(raw):
    v = raw & 0xFFFF
    return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)


def _ipv4(raw):
    return socket.inet_ntoa(struct.pack("<I", raw & 0xFFFFFFFF))


class Win32JobRunner(object):
    """Starts a process inside a Windows Job Object and tracks its whole tree."""

    def __init__(self, command, extra_env=None, cwd=None):
        if not _is_windows():
            raise RuntimeError("Win32JobRunner requires Windows")
        self.command = list(command)
        self.extra_env = dict(extra_env or {})
        self.cwd = cwd
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._setup_prototypes()
        self.job = None
        self.process_handle = None
        self.root_pid = None

    def _setup_prototypes(self):
        k = self._kernel32
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k.SetInformationJobObject.restype = wintypes.BOOL
        k.SetInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.QueryInformationJobObject.restype = wintypes.BOOL
        k.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)]
        k.AssignProcessToJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k.CreateProcessW.restype = wintypes.BOOL
        k.CreateProcessW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
            wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
        k.ResumeThread.restype = wintypes.DWORD
        k.ResumeThread.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.OpenProcess.restype = wintypes.HANDLE
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD)]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

    def start(self, probe_port):
        env = dict(os.environ)
        proxy_url = "http://127.0.0.1:%d" % probe_port
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["ALL_PROXY"] = proxy_url
        env.update(self.extra_env)
        env_block = "".join("%s=%s\0" % (k, v) for k, v in env.items()) + "\0"
        env_buf = ctypes.create_unicode_buffer(env_block)

        self.job = self._kernel32.CreateJobObjectW(None, None)
        if not self.job:
            raise ctypes.WinError(ctypes.get_last_error())

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = self._kernel32.SetInformationJobObject(
            self.job, JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info))
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(self.command))
        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        pi = PROCESS_INFORMATION()
        flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP
        ok = self._kernel32.CreateProcessW(
            None, cmdline, None, None, False, flags,
            ctypes.cast(env_buf, ctypes.c_void_p), self.cwd,
            ctypes.byref(si), ctypes.byref(pi))
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        self.process_handle = pi.hProcess
        self.root_pid = int(pi.dwProcessId)
        if not self._kernel32.AssignProcessToJobObject(self.job, pi.hProcess):
            err = ctypes.get_last_error()
            self._kernel32.CloseHandle(pi.hThread)
            self.close()
            raise ctypes.WinError(err)
        self._kernel32.ResumeThread(pi.hThread)
        self._kernel32.CloseHandle(pi.hThread)
        return self.root_pid

    def close(self):
        if self.job:
            self._kernel32.CloseHandle(self.job)
            self.job = None
        if self.process_handle:
            self._kernel32.WaitForSingleObject(self.process_handle, 5000)
            self._kernel32.CloseHandle(self.process_handle)
            self.process_handle = None

    def wait_for_exit(self, timeout_ms=5000):
        if not self.process_handle:
            return True
        return self._kernel32.WaitForSingleObject(
            self.process_handle, timeout_ms) == WAIT_OBJECT_0

    def list_job_pids(self):
        if not self.job:
            return []
        size = 4096
        for _ in range(8):
            buf = ctypes.create_string_buffer(size)
            ret = wintypes.DWORD(0)
            ok = self._kernel32.QueryInformationJobObject(
                self.job, JobObjectBasicProcessIdList, buf, size,
                ctypes.byref(ret))
            if ok:
                header = JOBOBJECT_BASIC_PROCESS_ID_LIST.from_buffer(buf)
                count = int(header.NumberOfProcessIdsInList)
                base = JOBOBJECT_BASIC_PROCESS_ID_LIST.ProcessIdList.offset
                arr = (ctypes.c_size_t * count).from_buffer(buf, base)
                return [int(p) for p in arr]
            if ctypes.get_last_error() != ERROR_MORE_DATA:
                return []
            size *= 4
        return []

    def get_process_image_name(self, pid):
        h = self._kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            size = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(1024)
            ok = self._kernel32.QueryFullProcessImageNameW(
                h, 0, buf, ctypes.byref(size))
            if not ok:
                return None
            return buf.value
        finally:
            self._kernel32.CloseHandle(h)


class Win32NetTableMonitor(object):
    """Polls owner-PID TCP/UDP tables without administrator rights."""

    def __init__(self, job_runner, interval_ms=50):
        self.job_runner = job_runner
        self.interval_ms = interval_ms
        self.tcp_events = []
        self.udp_events = []
        self.job_pids_seen = set()
        self._seen = set()
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self._iphlpapi.GetExtendedTcpTable.restype = wintypes.ULONG
        self._iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL,
            wintypes.ULONG, wintypes.ULONG, wintypes.ULONG]
        self._iphlpapi.GetExtendedUdpTable.restype = wintypes.ULONG
        self._iphlpapi.GetExtendedUdpTable.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL,
            wintypes.ULONG, wintypes.ULONG, wintypes.ULONG]

    def _read_table(self, func, table_class):
        size = wintypes.ULONG(65536)
        while True:
            buf = ctypes.create_string_buffer(size.value)
            rc = func(ctypes.byref(buf), ctypes.byref(size), True,
                      AF_INET, table_class, 0)
            if rc == 0:
                return buf
            if rc == ERROR_INSUFFICIENT_BUFFER:
                if size.value > 16 * 1024 * 1024:
                    return None
                size = wintypes.ULONG(size.value * 2)
                continue
            return None

    def read_tcp_table(self):
        buf = self._read_table(self._iphlpapi.GetExtendedTcpTable,
                               TCP_TABLE_OWNER_PID_ALL)
        if buf is None:
            return []
        count = ctypes.c_ulong.from_buffer(buf, 0).value
        rows = []
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        for i in range(count):
            row = MIB_TCPROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
            rows.append({
                "protocol": "TCP",
                "state": int(row.dwState),
                "local_addr": _ipv4(row.dwLocalAddr),
                "local_port": _ntoh_port(row.dwLocalPort),
                "remote_addr": _ipv4(row.dwRemoteAddr),
                "remote_port": _ntoh_port(row.dwRemotePort),
                "pid": int(row.dwOwningPid),
            })
        return rows

    def read_udp_table(self):
        buf = self._read_table(self._iphlpapi.GetExtendedUdpTable,
                               UDP_TABLE_OWNER_PID)
        if buf is None:
            return []
        count = ctypes.c_ulong.from_buffer(buf, 0).value
        rows = []
        row_size = ctypes.sizeof(MIB_UDPROW_OWNER_PID)
        for i in range(count):
            row = MIB_UDPROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
            rows.append({
                "protocol": "UDP",
                "local_addr": _ipv4(row.dwLocalAddr),
                "local_port": _ntoh_port(row.dwLocalPort),
                "pid": int(row.dwOwningPid),
            })
        return rows

    def poll_once(self):
        pids = set(self.job_runner.list_job_pids())
        if not pids:
            return
        self.job_pids_seen |= pids
        with self._lock:
            for row in self.read_tcp_table():
                if row["pid"] not in pids:
                    continue
                if row["state"] == MIB_TCP_STATE_LISTEN:
                    continue
                if row["remote_addr"] == "0.0.0.0" and row["remote_port"] == 0:
                    continue
                key = (row["pid"], "TCP", row["local_addr"], row["local_port"],
                       row["remote_addr"], row["remote_port"])
                if key in self._seen:
                    continue
                self._seen.add(key)
                row["image"] = self.job_runner.get_process_image_name(row["pid"])
                self.tcp_events.append(row)
            for row in self.read_udp_table():
                if row["pid"] not in pids:
                    continue
                key = (row["pid"], "UDP", row["local_addr"], row["local_port"])
                if key in self._seen:
                    continue
                self._seen.add(key)
                row["image"] = self.job_runner.get_process_image_name(row["pid"])
                self.udp_events.append(row)

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                traceback.print_exc()
            self._stop.wait(self.interval_ms / 1000.0)

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="netmon",
                                        daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


def _is_loopback(addr):
    return addr.startswith("127.")


def classify_result(probe_hits, tcp_events, udp_events, probe_port,
                    treat_loopback_non_probe_as_bypass=False):
    proxied_tcp = []
    bypass_tcp = []
    for ev in tcp_events:
        if ev.get("remote_addr") == "127.0.0.1" and \
                int(ev.get("remote_port", 0)) == int(probe_port):
            proxied_tcp.append(ev)
            continue
        if _is_loopback(ev.get("remote_addr", "")):
            if treat_loopback_non_probe_as_bypass:
                bypass_tcp.append(ev)
            continue
        bypass_tcp.append(ev)

    udp_sockets = list(udp_events)
    hits = len(probe_hits)
    has_udp = len(udp_sockets) > 0
    has_bypass = len(bypass_tcp) > 0

    if hits == 0 and not has_bypass and not has_udp:
        verdict = NO_NETWORK
    elif hits >= 1 and not has_bypass and not has_udp:
        verdict = PROXIED_ONLY
    elif hits == 0 and (has_bypass or has_udp):
        verdict = DIRECT_BYPASS
    else:
        verdict = MIXED_BYPASS

    bypass_pids = sorted({int(ev["pid"]) for ev in bypass_tcp} |
                         {int(ev["pid"]) for ev in udp_sockets})
    return {
        "verdict": verdict,
        "probe_hits": hits,
        "probe_hit_details": list(probe_hits),
        "proxied_tcp": proxied_tcp,
        "bypass_tcp": bypass_tcp,
        "udp_sockets": udp_sockets,
        "has_udp_activity": has_udp,
        "bypass_pids": bypass_pids,
    }


def run_probe(command, duration=3.0, poll_ms=50, include_loopback_bypass=False,
              extra_env=None):
    proxy = ProbeProxyServer()
    proxy.start()
    runner = Win32JobRunner(command, extra_env=extra_env)
    monitor = None
    try:
        root_pid = runner.start(proxy.port)
        monitor = Win32NetTableMonitor(runner, interval_ms=poll_ms)
        monitor.start()
        time.sleep(duration)
        monitor.stop()
        result = classify_result(proxy.hits, monitor.tcp_events,
                                 monitor.udp_events, proxy.port,
                                 treat_loopback_non_probe_as_bypass=
                                 include_loopback_bypass)
        result["root_pid"] = root_pid
        result["probe_port"] = proxy.port
        result["job_pids"] = runner.list_job_pids()
        result["job_pids_seen"] = sorted(monitor.job_pids_seen)
        result["command"] = command
        return result
    finally:
        if monitor is not None:
            monitor.stop()
        runner.close()
        proxy.stop()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in argv:
        idx = argv.index("--")
        opts, command = argv[:idx], argv[idx + 1:]
    else:
        opts, command = argv, []
    parser = argparse.ArgumentParser(prog="l1_probe.py")
    parser.add_argument("--duration", type=float, default=3.0)
    parser.add_argument("--poll-ms", type=int, default=50)
    parser.add_argument("--include-loopback-bypass", action="store_true")
    args = parser.parse_args(opts)
    if not command:
        parser.error("missing target command after '--'")

    result = run_probe(command, duration=args.duration, poll_ms=args.poll_ms,
                       include_loopback_bypass=args.include_loopback_bypass)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    print("")
    print("verdict       : %s" % result["verdict"])
    print("probe hits    : %d" % result["probe_hits"])
    print("bypass tcp    : %d" % len(result["bypass_tcp"]))
    print("udp sockets   : %d" % len(result["udp_sockets"]))
    for ev in result["bypass_tcp"]:
        print("  BYPASS pid=%s %s -> %s:%s" %
              (ev["pid"], ev.get("image"), ev["remote_addr"], ev["remote_port"]))
    for ev in result["udp_sockets"]:
        print("  UDP    pid=%s %s bind %s:%s" %
              (ev["pid"], ev.get("image"), ev["local_addr"], ev["local_port"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

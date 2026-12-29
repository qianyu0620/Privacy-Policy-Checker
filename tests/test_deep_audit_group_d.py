# -*- coding: utf-8 -*-
"""Wave 1C (Group D) deep audit regression tests: webui/server.py, scan_sensitive.py, check_release.py."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import quote

from scripts import check_release, scan_sensitive
from webui import server as S


def _raw_request(port, raw_bytes, timeout=5.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(raw_bytes)
        sock.settimeout(timeout)
        chunks = []
        while True:
            try:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
            except socket.timeout:
                break
        return b"".join(chunks)


def _split_http(resp):
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


class TestWebServerHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="pcweb-groupd-")
        cls._old_out = S.OUT_DIR
        S.OUT_DIR = os.path.join(cls._tmp.name, "out")
        os.makedirs(S.OUT_DIR, exist_ok=True)
        cls.httpd = S.ThreadingHTTPServer(("127.0.0.1", 0), S.Handler)
        cls.port = cls.httpd.server_address[1]
        cls._thr = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls._thr.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        S.OUT_DIR = cls._old_out
        cls._tmp.cleanup()

    def test_http_framing_rejections(self):
        # Transfer-Encoding rejected with 400 + Connection: close
        raw_te = (
            f"POST /api/beta HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"\r\n0\r\n\r\n"
        ).encode("ascii")
        st, hdrs, _ = _split_http(_raw_request(self.port, raw_te))
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")

        # Duplicate Content-Length rejected
        raw_dup = (
            f"POST /api/beta HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Length: 2\r\n"
            f"Content-Length: 2\r\n"
            f"\r\n{{}}"
        ).encode("ascii")
        st, hdrs, _ = _split_http(_raw_request(self.port, raw_dup))
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")

        # Negative Content-Length rejected
        raw_neg = (
            f"POST /api/beta HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Length: -5\r\n"
            f"\r\n"
        ).encode("ascii")
        st, hdrs, _ = _split_http(_raw_request(self.port, raw_neg))
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")

        # Oversized declared Content-Length returns 413 immediately without hanging
        t0 = time.monotonic()
        raw_big = (
            f"POST /api/beta HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Length: {999 * 1024 * 1024}\r\n"
            f"\r\n"
        ).encode("ascii")
        st, hdrs, _ = _split_http(_raw_request(self.port, raw_big, timeout=3.0))
        self.assertEqual(st, 413)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")
        self.assertLess(time.monotonic() - t0, 2.0)

        # Truncated JSON body rejected with 400
        raw_trunc = (
            f"POST /api/beta HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Length: 50\r\n"
            f"\r\n{{\"a\":1"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", self.port), timeout=3.0) as sock:
            sock.sendall(raw_trunc)
            sock.shutdown(socket.SHUT_WR)
            resp = b""
            while True:
                c = sock.recv(4096)
                if not c:
                    break
                resp += c
        st, hdrs, _ = _split_http(resp)
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")

    def test_unknown_post_keepalive_safety(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=3.0) as sock:
            req1 = (
                f"POST /api/no-such-route HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 13\r\n"
                f"\r\n{{\"hello\":123}}"
            ).encode("ascii")
            req2 = (
                f"GET /api/health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(req1 + req2)
            resp = b""
            while True:
                c = sock.recv(65536)
                if not c:
                    break
                resp += c
        self.assertIn(b"HTTP/1.1 404", resp)
        self.assertIn(b"HTTP/1.1 200", resp)

    def test_same_origin_and_host_checks(self):
        bad_requests = [
            # Host userinfo smuggling
            f"GET /api/health HTTP/1.1\r\nHost: localhost@evil.com\r\nConnection: close\r\n\r\n",
            # Duplicate Host headers
            f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nHost: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n",
            # Origin port mismatch
            f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: http://127.0.0.1:9999\r\nConnection: close\r\n\r\n",
            # Origin cross-host
            f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: http://evil.example:{self.port}\r\nConnection: close\r\n\r\n",
            # Origin null
            f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: null\r\nConnection: close\r\n\r\n",
            # Forwarded header
            f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nForwarded: for=1.2.3.4\r\nConnection: close\r\n\r\n",
        ]
        for req in bad_requests:
            st, _, _ = _split_http(_raw_request(self.port, req.encode("ascii")))
            self.assertEqual(st, 403, f"expected 403 for {req!r}, got {st}")

        good = (
            f"GET /api/health HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Origin: http://127.0.0.1:{self.port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        st, hdrs, body = _split_http(_raw_request(self.port, good))
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertTrue(json.loads(body.decode("utf-8"))["ok"])

    def test_download_percent_filename_and_traversal(self):
        fpath = os.path.join(S.OUT_DIR, "100%合规.docx")
        with open(fpath, "wb") as fh:
            fh.write(b"PK-FAKE-DOCX")
        raw_ok = (
            f"GET /api/download?path={quote(fpath, safe='')} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        st, _, body = _split_http(_raw_request(self.port, raw_ok))
        self.assertEqual(st, 200)
        self.assertEqual(body, b"PK-FAKE-DOCX")

        trav = os.path.join(S.OUT_DIR, "%2e%2e", "secret.txt")
        raw_bad = (
            f"GET /api/download?path={quote(trav, safe='')} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        st, _, _ = _split_http(_raw_request(self.port, raw_bad))
        self.assertIn(st, (403, 404))

    def test_pick_port_skips_occupied_and_validates_range(self):
        with self.assertRaises(SystemExit):
            S._pick_port(0)
        with self.assertRaises(SystemExit):
            S._pick_port(70000)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            occupied = s.getsockname()[1]
            chosen = S._pick_port(occupied)
            self.assertNotEqual(chosen, occupied)
            self.assertGreater(chosen, occupied)


class TestScanAndReleaseScripts(unittest.TestCase):
    def test_scan_sensitive_encodings_svg_extensionless_and_badzip(self):
        pat = scan_sensitive.PATTERNS[0]
        fake_secret = "sk-" + ("B" * 24)
        with tempfile.TemporaryDirectory() as td:
            p_u16 = os.path.join(td, "u16.txt")
            with open(p_u16, "wb") as fh:
                fh.write(b"\xff\xfe" + ("前缀 " + pat).encode("utf-16-le"))
            p_gb = os.path.join(td, "gb.txt")
            with open(p_gb, "wb") as fh:
                fh.write(("测试 " + pat).encode("gb18030"))
            p_svg = os.path.join(td, "icon.svg")
            with open(p_svg, "w", encoding="utf-8") as fh:
                fh.write(f"<svg><text>{fake_secret}</text></svg>")
            p_extless = os.path.join(td, "NOTICE")
            with open(p_extless, "w", encoding="utf-8") as fh:
                fh.write(f"key={fake_secret}")
            p_badzip = os.path.join(td, "broken.docx")
            with open(p_badzip, "wb") as fh:
                fh.write(b"not a zip")

            hits = []
            for path in (p_u16, p_gb, p_svg, p_extless, p_badzip):
                scan_sensitive.scan_file(path, td, hits)
            hit_files = {h[0] for h in hits}
            self.assertEqual(hit_files, {"u16.txt", "gb.txt", "icon.svg", "NOTICE", "broken.docx"})

    def test_check_release_missing_dir_arg_exits_2(self):
        self.assertEqual(check_release.main(["--dir"]), 2)
        self.assertEqual(check_release.main(["--dir="]), 2)

    def test_ndjson_stream_pipelined_and_eof_cancel(self):
        cancelled = threading.Event()
        seen_ready = threading.Event()

        def _fake_fn(cb, ev):
            seen_ready.set()
            cb({"stage": "test", "percent": 50})
            ev.wait(timeout=1.5)
            return {"ok": True, "cancelled": ev.is_set()}

        class _PipeHandler(S.Handler):
            def do_POST(self):
                return self._run_ndjson_stream(_fake_fn)

        srv = S.ThreadingHTTPServer(("127.0.0.1", 0), _PipeHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # Send pipelined extra bytes: watcher must not busy-spin CPU
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(
                    f"POST /stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\nX".encode("ascii")
                )
                seen_ready.wait(timeout=2.0)
                time.sleep(0.25)
                sock.shutdown(socket.SHUT_WR)
                # Read result chunk
                data = sock.recv(4096)
                self.assertIn(b"progress", data)
        finally:
            cancelled.set()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()

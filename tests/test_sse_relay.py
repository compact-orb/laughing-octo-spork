"""Unit tests for laughing_octo_spork.sse_relay and laughing_octo_spork.sse."""

from __future__ import annotations

import datetime
import http.client
import http.server
import ipaddress
import json
import os
import selectors
import socket
import ssl
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from typing import Any
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from laughing_octo_spork.config import BrokerError, ColabAdcConfig
from laughing_octo_spork.scrub import SecretScrubber
from laughing_octo_spork.sse import (
    SseFrameBuffer,
    parse_sse_events,
    process_sse_frame,
)
from laughing_octo_spork.sse_relay import (
    SSE_KEEPALIVE_FRAME,
    _SseBodyReader,
    _client_disconnected,
    _response_socket,
    _wait_sse_ready,
    getresponse_with_prefix,
    relay_sse,
    wait_for_upstream_response,
)
from laughing_octo_spork.upstream_colab import (
    OUTPUT_CAP_BYTES,
    UpstreamColabClient,
    truncate_execute_code_message,
    truncate_text,
)
from tests.helpers import FakeUpstreamServer, cached_rsa_keypair_pem


def _adc() -> ColabAdcConfig:
    return ColabAdcConfig(
        client_id="cid",
        client_secret="csec",
        refresh_token="rtok",
        quota_project_id="quota-p",
    )


def _chunk(data: bytes) -> bytes:
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"


def _make_tls13_contexts(
    tmpdir: str,
) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Create loopback TLS 1.3 (server_ctx, client_ctx) with ephemeral cert."""
    priv_pem, _ = cached_rsa_keypair_pem()
    priv_key = serialization.load_pem_private_key(
        priv_pem.encode("ascii"), password=None
    )
    assert isinstance(priv_key, rsa.RSAPrivateKey)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(priv_key, hashes.SHA256())
    )
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "w", encoding="ascii") as fh:
        fh.write(priv_pem)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    cli_ctx = ssl.create_default_context(cafile=cert_path)
    cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return srv_ctx, cli_ctx


class _TlsUpstreamServer(FakeUpstreamServer):
    """Loopback HTTPS (TLS 1.3) FakeUpstreamServer for SSE relay tests."""

    def __init__(
        self, ssl_ctx: ssl.SSLContext, *, keep_alive: bool = False
    ) -> None:
        super().__init__(keep_alive=keep_alive)
        self._ssl_ctx = ssl_ctx

    @property
    def url(self) -> str:
        return super().url.replace("http://", "https://", 1)

    def __enter__(self) -> "_TlsUpstreamServer":
        super().__enter__()
        assert self._server is not None
        self._server.socket = self._ssl_ctx.wrap_socket(
            self._server.socket, server_side=True
        )
        return self


class TestSseRelay(unittest.TestCase):
    def test_truncate_utf8_head_tail(self) -> None:
        text = ("é" * 50000) + ("Z" * 10000)
        out, did = truncate_text(text, OUTPUT_CAP_BYTES)
        self.assertTrue(did)
        self.assertLessEqual(len(out.encode("utf-8")), OUTPUT_CAP_BYTES)
        self.assertIn("...[truncated ", out)
        self.assertTrue(out.endswith("Z" * 100))

    def test_truncate_execute_code_message_both_views(self) -> None:
        big = "a" * (OUTPUT_CAP_BYTES + 4096)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "structuredContent": {"stdout": big, "executionCount": 1},
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"stdout": big, "executionCount": 1}
                        ),
                    }
                ],
            },
        }
        out, did = truncate_execute_code_message(payload)
        self.assertTrue(did)
        sc_stdout = out["result"]["structuredContent"]["stdout"]
        txt_obj = json.loads(out["result"]["content"][0]["text"])
        self.assertLessEqual(len(sc_stdout.encode("utf-8")), OUTPUT_CAP_BYTES)
        self.assertLessEqual(
            len(txt_obj["stdout"].encode("utf-8")), OUTPUT_CAP_BYTES
        )

    def test_truncate_execute_code_oversized_json_items(self) -> None:
        big = "z" * (OUTPUT_CAP_BYTES + 4096)
        cases = (
            json.dumps([big]),
            json.dumps(big),
            json.dumps({"output": big}),
            json.dumps({"stdout": big, "output": big}),
        )
        for text_val in cases:
            payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [{"type": "text", "text": text_val}]},
            }
            out, did = truncate_execute_code_message(payload)
            self.assertTrue(did)
            out_txt = out["result"]["content"][0]["text"]
            self.assertLessEqual(
                len(out_txt.encode("utf-8")), OUTPUT_CAP_BYTES
            )
            self.assertIn("...[truncated ", out_txt)

        # Small valid JSON values remain untouched with did=False.
        for small_val in (
            json.dumps([1, 2, 3]),
            json.dumps("hello"),
            json.dumps({"output": "ok"}),
        ):
            payload = {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"content": [{"type": "text", "text": small_val}]},
            }
            out, did = truncate_execute_code_message(payload)
            self.assertFalse(did)
            self.assertEqual(out["result"]["content"][0]["text"], small_val)

    def test_sse_frame_buffer_crlf_standalone_cr_split_and_flush(self) -> None:
        buf = SseFrameBuffer()
        frames: list[bytes] = []
        # Split \r\n\r\n, standalone \r\r, and multiple frames in one chunk.
        for chunk in (
            b"data: one\r",
            b"\n\r",
            b"\ndata: two\r",
            b"\rdata: three\n\ndata: four\r",
        ):
            frames.extend(buf.feed(chunk))
        tail = buf.flush()
        self.assertEqual(
            frames, [b"data: one", b"data: two", b"data: three"]
        )
        # Pending trailing \r normalized to \n in flush().
        self.assertEqual(tail, b"data: four\n")
        # Buffer is reusable after flush().
        self.assertEqual(buf.feed(b"data: five\n\n"), [b"data: five"])
        self.assertIsNone(buf.flush())

    def test_sse_frame_buffer_linear_scaling_and_max_frame_cap(self) -> None:
        # 2 MiB frame fed in 4096-byte chunks should complete well under 1s.
        payload = b"data: " + (b"A" * (2 * 1024 * 1024 - 8)) + b"\n\n"
        buf = SseFrameBuffer()
        t0 = time.monotonic()
        out: list[bytes] = []
        for i in range(0, len(payload), 4096):
            out.extend(buf.feed(payload[i:i + 4096]))
        elapsed = time.monotonic() - t0
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0], payload[:-2])
        self.assertLess(elapsed, 1.0)

        # Single oversized frame raises ValueError.
        small_buf = SseFrameBuffer(max_frame_bytes=32)
        with self.assertRaises(ValueError):
            small_buf.feed(b"x" * 33)

        # Many small valid frames in one chunk exceeding max_frame_bytes pass.
        many_buf = SseFrameBuffer(max_frame_bytes=32)
        many_chunk = b"data: 12345\n\n" * 10
        self.assertGreater(len(many_chunk), 32)
        self.assertEqual(len(many_buf.feed(many_chunk)), 10)

    def test_sse_relay_closes_on_client_disconnect(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )

            def _sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Mcp-Session-Id", "sess-chunk-1")
                req.send_header("Connection", "close")
                req.end_headers()
                ev = b'data: {"jsonrpc":"2.0","method":"progress"}\r\n\r\n'
                req.wfile.write(_chunk(ev))
                req.wfile.flush()
                srv.shutdown_event.wait(timeout=5.0)

            srv.add_route("POST", "/mcp", _sse)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=10.0,
            )
            c_local, c_remote = socket.socketpair()
            started_hdrs: list[dict[str, str]] = []
            events: list[bytes] = []

            def _on_event(ev: bytes) -> None:
                events.append(ev)
                c_remote.close()

            try:
                t0 = time.monotonic()
                _, _, _, _, dropped = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-sse",
                    client_sock=c_local,
                    on_sse_event=_on_event,
                    on_sse_start=started_hdrs.append,
                    is_execute_code=True,
                )
                elapsed = time.monotonic() - t0
                self.assertTrue(dropped)
                self.assertEqual(len(events), 1)
                self.assertEqual(
                    started_hdrs[0].get("mcp-session-id"), "sess-chunk-1"
                )
                self.assertLess(elapsed, 1.5)
            finally:
                c_remote.close()
                c_local.close()
                client.close()

    def test_sse_multiframe_split_crlf_truncation_and_trailing_flush(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        big = "X" * (OUTPUT_CAP_BYTES + 2048)
        ev1 = b'data: {"jsonrpc":"2.0","method":"progress"}\r\n\r\n'
        ev2 = (
            b"data: "
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "result": {"structuredContent": {"stdout": big}},
                }
            ).encode("utf-8")
        )
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )

            def _sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Connection", "close")
                req.end_headers()
                # Split CRLF across two chunks and omit final \n\n to hit flush.
                req.wfile.write(_chunk(ev1[:-3]))
                req.wfile.flush()
                req.wfile.write(_chunk(ev1[-3:] + ev2))
                req.wfile.write(b"0\r\n\r\n")
                req.wfile.flush()

            srv.add_route("POST", "/mcp", _sse)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=5.0,
            )
            try:
                events: list[bytes] = []
                st, _, last_msg, truncated, dropped = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 7, "method": "tools/call"},
                    request_id="req-multi",
                    on_sse_event=events.append,
                    is_execute_code=True,
                )
                self.assertEqual(st, 200)
                self.assertFalse(dropped)
                self.assertTrue(truncated)
                self.assertEqual(len(events), 2)
                assert last_msg is not None
                stdout = last_msg["result"]["structuredContent"]["stdout"]
                self.assertLessEqual(
                    len(stdout.encode("utf-8")), OUTPUT_CAP_BYTES
                )

                # Buffered SSE (on_sse_event=None) exercises _parse_sse_events.
                st2, _, body2, trunc2, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/call"},
                    request_id="req-buf-sse",
                    is_execute_code=True,
                )
                self.assertEqual(st2, 200)
                self.assertTrue(trunc2)
                assert body2 is not None
                self.assertEqual(body2["id"], 7)
            finally:
                client.close()

    def test_sse_deadline_timeout_and_shutdown_event(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )

            def _idle_sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.flush()
                srv.shutdown_event.wait(timeout=5.0)

            srv.add_route("POST", "/mcp", _idle_sse)
            client_to = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=0.15,
            )
            try:
                with self.assertRaises(BrokerError) as t_ctx:
                    client_to.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                        request_id="req-to",
                        on_sse_event=lambda _: None,
                        is_execute_code=True,
                    )
                self.assertEqual(
                    t_ctx.exception.error_class, "upstream_timeout"
                )
                self.assertIn("0.15s", t_ctx.exception.message)
            finally:
                client_to.close()

            client_sd = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=10.0,
            )
            sd_evt = threading.Event()
            timer = threading.Timer(0.05, sd_evt.set)
            timer.start()
            try:
                t0 = time.monotonic()
                with self.assertRaises(BrokerError) as s_ctx:
                    client_sd.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                        request_id="req-sd",
                        on_sse_event=lambda _: None,
                        is_execute_code=True,
                        shutdown_event=sd_evt,
                    )
                self.assertEqual(
                    s_ctx.exception.error_class, "server_shutdown"
                )
                self.assertLess(time.monotonic() - t0, 1.5)
            finally:
                timer.cancel()
                client_sd.close()

    def test_sse_relay_unregisters_readable_non_eof_client_sock(self) -> None:
        c_local, c_remote = socket.socketpair()
        u_local, u_remote = socket.socketpair()
        sel = selectors.DefaultSelector()
        try:
            c_remote.sendall(b"X")
            sel.register(u_local, selectors.EVENT_READ, "up")
            sel.register(c_local, selectors.EVENT_READ, "client")
            deadline = time.monotonic() + 5.0
            up_ready, dropped = _wait_sse_ready(
                sel, c_local, deadline, time.monotonic, None
            )
            self.assertFalse(up_ready)
            self.assertFalse(dropped)
            # client_sock must now be unregistered to prevent busy-spin.
            with self.assertRaises(KeyError):
                sel.get_key(c_local)
        finally:
            sel.close()
            c_local.close()
            c_remote.close()
            u_local.close()
            u_remote.close()

    def test_sse_relay_handles_ssl_want_write_error(self) -> None:
        # _client_disconnected returns False on SSLWantWriteError.
        fake_csock = mock.MagicMock()
        fake_csock.gettimeout.return_value = 5.0
        fake_csock.recv.side_effect = ssl.SSLWantWriteError("want write")
        self.assertFalse(_client_disconnected(fake_csock))

        # relay_sse switches up_sock to EVENT_WRITE and back to EVENT_READ.
        u_local, u_remote = socket.socketpair()
        try:
            frame_bytes = (
                b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":1}}\n\n'
            )
            chunks_to_return: list[bytes | Exception] = [
                ssl.SSLWantWriteError("rekey"),
                frame_bytes,
                b"",
            ]

            class _FakeTlsSock:
                def fileno(self) -> int:
                    return u_local.fileno()

                def setblocking(self, flag: bool) -> None:
                    u_local.setblocking(flag)

                def pending(self) -> int:
                    return 0

                def recv(self, _n: int) -> bytes:
                    nxt = chunks_to_return.pop(0)
                    if isinstance(nxt, Exception):
                        raise nxt
                    return nxt

            # Make u_local readable so select wakes immediately.
            u_remote.sendall(b"1")
            fake_sock = _FakeTlsSock()
            fake_conn = mock.MagicMock()
            fake_conn.sock = fake_sock
            fake_resp = mock.MagicMock()
            fake_resp.status = 200
            fake_resp.chunked = False
            fake_resp.length = len(frame_bytes)
            fake_resp.fp = None

            modify_events: list[int] = []

            class _RecordingSelector(selectors.SelectSelector):
                def modify(
                    self, fileobj: Any, events: int, data: Any = None
                ) -> selectors.SelectorKey:
                    modify_events.append(events)
                    return super().modify(fileobj, events, data)

            emitted: list[bytes] = []
            with mock.patch(
                "laughing_octo_spork.sse_relay.selectors.DefaultSelector",
                _RecordingSelector,
            ):
                st, _, last_msg, _, dropped, _ = relay_sse(
                    fake_conn,
                    fake_resp,
                    {"content-type": "text/event-stream"},
                    None,
                    emitted.append,
                    False,
                    timeout_s=5.0,
                )
            self.assertEqual(st, 200)
            self.assertFalse(dropped)
            self.assertEqual(len(emitted), 1)
            self.assertEqual(
                last_msg, {"jsonrpc": "2.0", "id": 1, "result": {"ok": 1}}
            )
            self.assertEqual(
                modify_events, [selectors.EVENT_WRITE, selectors.EVENT_READ]
            )
        finally:
            u_local.close()
            u_remote.close()

    def test_sse_buffered_and_streaming_keep_alive_reuse(self) -> None:
        scrubber = SecretScrubber()
        client_ports: list[int] = []
        ev = b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.sse-ka"}
            )

            def _sse_ka(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(int(req.client_address[1]))
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.end_headers()
                req.wfile.write(_chunk(ev) + b"0\r\n\r\n")
                req.wfile.flush()

            srv.add_route("POST", "/mcp", _sse_ka)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                # Buffered SSE keep-alive reuse.
                for i in range(3):
                    st, _, body, _, dropped = client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": i, "method": "tools/list"},
                        request_id=f"req-buf-{i}",
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(dropped)
                    self.assertEqual(
                        body,
                        {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}},
                    )
                self.assertEqual(len(client._pool), 1)

                # Streaming SSE keep-alive reuse on the same socket.
                for i in range(3):
                    events: list[bytes] = []
                    st, _, body, _, dropped = client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": i, "method": "tools/call"},
                        request_id=f"req-stream-{i}",
                        on_sse_event=events.append,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(dropped)
                    self.assertEqual(len(events), 1)
                self.assertEqual(len(client._pool), 1)
                self.assertEqual(len(client_ports), 6)
                self.assertEqual(len(set(client_ports)), 1)
            finally:
                client.close()

    def test_sse_pool_not_reused_on_disconnect_truncation_timeout_shutdown(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        ev = b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        mode = ["trunc_chunked"]
        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.sse-neg"}
            )

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.end_headers()
                if mode[0] == "trunc_chunked":
                    req.wfile.write(_chunk(ev))
                    req.wfile.flush()
                    req.close_connection = True
                    return
                req.wfile.write(_chunk(ev))
                req.wfile.flush()
                srv.shutdown_event.wait(timeout=1.5)
                req.close_connection = True

            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=0.2,
            )
            try:
                # Truncated chunked EOF -> upstream_error, pool empty.
                with self.assertRaises(BrokerError) as err_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                        request_id="req-trunc-c",
                        on_sse_event=lambda _b: None,
                    )
                self.assertEqual(
                    err_ctx.exception.error_class, "upstream_error"
                )
                self.assertEqual(len(client._pool), 0)

                # Client disconnect -> dropped=True, pool empty.
                mode[0] = "slow"
                c_local, c_remote = socket.socketpair()
                try:
                    c_remote.close()
                    _, _, _, _, dropped = client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                        request_id="req-disc",
                        client_sock=c_local,
                        on_sse_event=lambda _b: None,
                    )
                    self.assertTrue(dropped)
                    self.assertEqual(len(client._pool), 0)
                finally:
                    c_local.close()

                # Shutdown event -> server_shutdown, pool empty.
                sd = threading.Event()
                sd.set()
                with self.assertRaises(BrokerError) as sd_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 3, "method": "tools/call"},
                        request_id="req-sd",
                        on_sse_event=lambda _b: None,
                        shutdown_event=sd,
                    )
                self.assertEqual(
                    sd_ctx.exception.error_class, "server_shutdown"
                )
                self.assertEqual(len(client._pool), 0)

                # Timeout -> upstream_timeout, pool empty.
                with self.assertRaises(BrokerError) as to_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 4, "method": "tools/call"},
                        request_id="req-to",
                        on_sse_event=lambda _b: None,
                    )
                self.assertEqual(
                    to_ctx.exception.error_class, "upstream_timeout"
                )
                self.assertEqual(len(client._pool), 0)
            finally:
                client.close()

    def test_sse_content_length_truncated_complete_and_close_delimited(
        self,
    ) -> None:
        # Unit check on _SseBodyReader.finish().
        resp_trunc = mock.MagicMock(chunked=False, length=100)
        reader_trunc = _SseBodyReader(resp_trunc)
        reader_trunc.feed(b"hello")
        with self.assertRaises(http.client.IncompleteRead) as ir_ctx:
            reader_trunc.finish()
        self.assertEqual(ir_ctx.exception.expected, 95)

        resp_none = mock.MagicMock(chunked=False, length=None)
        reader_none = _SseBodyReader(resp_none)
        reader_none.feed(b"hello")
        reader_none.finish()  # Close-delimited stream finishes cleanly.

        # Loopback check: truncated Content-Length raises upstream_error,
        # complete Content-Length reuses socket, close-delimited finishes OK.
        scrubber = SecretScrubber()
        ev = b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        mode = ["truncated"]
        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.cl"}
            )

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                if mode[0] == "truncated":
                    req.send_header("Content-Length", "500")
                    req.end_headers()
                    req.wfile.write(ev)
                    req.wfile.flush()
                    req.close_connection = True
                elif mode[0] == "complete":
                    req.send_header("Content-Length", str(len(ev)))
                    req.end_headers()
                    req.wfile.write(ev)
                    req.wfile.flush()
                else:
                    req.send_header("Connection", "close")
                    req.end_headers()
                    req.wfile.write(ev)
                    req.wfile.flush()
                    req.close_connection = True

            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with self.assertRaises(BrokerError) as err_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                        request_id="req-cl-trunc",
                        on_sse_event=lambda _b: None,
                    )
                self.assertEqual(
                    err_ctx.exception.error_class, "upstream_error"
                )
                self.assertEqual(len(client._pool), 0)

                mode[0] = "complete"
                events: list[bytes] = []
                st, _, _, _, dropped = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                    request_id="req-cl-ok",
                    on_sse_event=events.append,
                )
                self.assertEqual(st, 200)
                self.assertFalse(dropped)
                self.assertEqual(len(events), 1)
                self.assertEqual(len(client._pool), 1)

                mode[0] = "close_delim"
                events2: list[bytes] = []
                st2, _, _, _, dropped2 = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call"},
                    request_id="req-cl-none",
                    on_sse_event=events2.append,
                )
                self.assertEqual(st2, 200)
                self.assertFalse(dropped2)
                self.assertEqual(len(events2), 1)
                self.assertEqual(len(client._pool), 0)
            finally:
                client.close()

    def test_sse_byte_span_parsing_edge_cases(self) -> None:
        sc = SecretScrubber()
        sc.register_secret("top-secret-header-val")

        # Multi-line data: with ASCII/Unicode whitespace and non-data headers.
        multi = (
            b"event: message\n"
            b'data: \t{"a":\n'
            b"data: \xc2\xa0\xe3\x80\x801}\n"
            b"id: 7"
        )
        out_m, parsed_m, trunc_m = process_sse_frame(multi, False, scrubber=sc)
        self.assertIs(out_m, multi)
        self.assertEqual(parsed_m, {"a": 1})
        self.assertFalse(trunc_m)
        self.assertEqual(parse_sse_events(multi + b"\n\n"), [{"a": 1}])

        # Secret in non-data header triggers rebuild and redaction.
        hdr_dirty = (
            b'event: top-secret-header-val\ndata: {"a": 1}'
        )
        out_hd, parsed_hd, _ = process_sse_frame(
            hdr_dirty, False, scrubber=sc
        )
        self.assertNotIn(b"top-secret-header-val", out_hd)
        self.assertIn(b"event: [REDACTED]", out_hd)
        self.assertEqual(parsed_hd, {"a": 1})

        # Empty data:, data-less, and non-JSON frames with/without scrubber.
        for raw_frame in (b"data:\n", b"data:   ", b": keepalive", b"data: x"):
            out_no_sc, p_no_sc, _ = process_sse_frame(raw_frame, False, None)
            self.assertIs(out_no_sc, raw_frame)
            self.assertIsNone(p_no_sc)
            out_sc, p_sc, _ = process_sse_frame(raw_frame, False, scrubber=sc)
            self.assertIs(out_sc, raw_frame)
            self.assertIsNone(p_sc)

        dirty_non_json = b"data: not-json top-secret-header-val"
        out_nj, parsed_nj, _ = process_sse_frame(
            dirty_non_json, False, scrubber=sc
        )
        self.assertIsNone(parsed_nj)
        self.assertNotIn(b"top-secret-header-val", out_nj)
        self.assertIn(b"[REDACTED]", out_nj)

        dirty_dataless = b"comment: top-secret-header-val"
        out_dl, parsed_dl, _ = process_sse_frame(
            dirty_dataless, False, scrubber=sc
        )
        self.assertIsNone(parsed_dl)
        self.assertNotIn(b"top-secret-header-val", out_dl)

        # Malformed UTF-8 in data: and fallback frames uses errors="replace".
        bad_utf8_json = b'data: {"msg": "\xff\xfe"}'
        out_bu, parsed_bu, _ = process_sse_frame(
            bad_utf8_json, False, scrubber=sc
        )
        self.assertIs(out_bu, bad_utf8_json)
        self.assertEqual(parsed_bu, {"msg": "\ufffd\ufffd"})
        self.assertEqual(
            parse_sse_events(bad_utf8_json + b"\n\n"),
            [{"msg": "\ufffd\ufffd"}],
        )

        bad_utf8_lead = b"data: \xc2 top-secret-header-val"
        out_bl, parsed_bl, _ = process_sse_frame(
            bad_utf8_lead, False, scrubber=sc
        )
        self.assertIsNone(parsed_bl)
        self.assertIn("\ufffd".encode("utf-8"), out_bl)
        self.assertNotIn(b"top-secret-header-val", out_bl)

    def test_sse_large_unicode_frame_bounded_memory(self) -> None:
        sc = SecretScrubber()
        sc.register_secret("secret-token-value-123456")
        payload_text = ("a" * (1024 * 1024)) + "\U0001f600"
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"structuredContent": {"stdout": payload_text}},
        }
        frame = b"data: " + json.dumps(msg, ensure_ascii=False).encode("utf-8")

        tracemalloc.start()
        try:
            out_frame, parsed, did_trunc = process_sse_frame(
                frame, True, scrubber=sc
            )
            _, peak_proc = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(did_trunc)
        self.assertIsNotNone(parsed)
        self.assertLess(len(out_frame), len(frame))
        # 1 MiB ASCII + 1 emoji is 4 MiB in UCS-4; byte-span decode + chunked
        # scrub keeps peak well under 14 MiB (vs ~28+ MiB before).
        self.assertLess(peak_proc, 14 * 1024 * 1024)

        raw = frame + b"\n\n"
        tracemalloc.start()
        try:
            events = parse_sse_events(raw)
            _, peak_parse = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(events), 1)
        self.assertLess(peak_parse, 16 * 1024 * 1024)

    def test_truncate_text_multibyte_respects_tight_caps(self) -> None:
        sample = "\U0001f600" * 50
        for cap in (-5, -1, 0):
            self.assertEqual(truncate_text(sample, cap=cap), ("", True))
            self.assertEqual(truncate_text("", cap=cap), ("", False))
        for cap in range(20, 60):
            out, did = truncate_text(sample, cap=cap)
            self.assertTrue(did)
            self.assertLessEqual(len(out.encode("utf-8")), cap)

        # redact_payload runs even when scrubber is None.
        def _redact(obj: dict[str, Any]) -> bool:
            if "secret" in obj:
                obj["secret"] = "[REDACTED]"
                return True
            return False

        out_r, parsed_r, _ = process_sse_frame(
            b'data: {"secret": "val"}',
            False,
            scrubber=None,
            redact_payload=_redact,
        )
        self.assertEqual(parsed_r, {"secret": "[REDACTED]"})
        self.assertNotIn(b"val", out_r)

        # Newly discovered connectionInfo.token is registered before non-data
        # SSE lines (comments/id) in the same frame are scrubbed.
        sc = SecretScrubber()
        fresh_tok = "fresh-sse-comment-token-12345"

        def _redact_and_reg(obj: dict[str, Any]) -> bool:
            tok_v = obj.get("token")
            if isinstance(tok_v, str):
                sc.register_secret(tok_v)
                obj["token"] = "[REDACTED]"
                return True
            return False

        frame_with_comment = (
            f": debug {fresh_tok}\n"
            f'data: {{"token": "{fresh_tok}"}}'
        ).encode("utf-8")
        out_c, _, _ = process_sse_frame(
            frame_with_comment,
            False,
            scrubber=sc,
            redact_payload=_redact_and_reg,
        )
        self.assertNotIn(fresh_tok.encode("utf-8"), out_c)
        self.assertIn(b": debug [REDACTED]", out_c)

        # Non-object JSON frames (arrays/strings) decode \uXXXX escapes
        # before scrubbing and preserve None for the dict message return.
        sc.register_secret("my-secret-value-123")
        arr_frame = b'data: ["my-secret-\\u0076alue-123"]'
        out_arr, msg_arr, _ = process_sse_frame(arr_frame, False, scrubber=sc)
        self.assertIsNone(msg_arr)
        self.assertEqual(out_arr, b'data: ["[REDACTED]"]')

    def test_streamed_sse_redacts_connection_info_token(self) -> None:
        sc = SecretScrubber()
        tok = "streamed-runtime-proxy-secret-99999"
        inner = json.dumps(
            {"connectionInfo": {"url": "https://x", "token": tok}}
        )
        ev = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": inner}]},
        }
        payload = f"data: {json.dumps(ev)}\n\n".encode("utf-8")
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            srv.add_raw_route(
                "POST",
                "/mcp",
                200,
                payload,
                content_type="text/event-stream",
            )
            client = UpstreamColabClient(
                _adc(),
                sc,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            chunks: list[bytes] = []
            try:
                _, _, msg, _, _ = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "execute_code", "arguments": {}},
                    },
                    request_id="req-sse-redact",
                    on_sse_event=chunks.append,
                    is_execute_code=True,
                )
            finally:
                client.close()
        joined = b"".join(chunks).decode("utf-8")
        self.assertNotIn(tok, joined)
        self.assertIn("[REDACTED]", joined)
        self.assertIsNotNone(msg)
        self.assertEqual(sc.scrub_text(tok), "[REDACTED]")

    def test_wait_for_upstream_response_keepalive_and_disconnect(self) -> None:
        up_r, up_w = socket.socketpair()
        cli_r, cli_w = socket.socketpair()
        self.addCleanup(up_r.close)
        self.addCleanup(up_w.close)
        self.addCleanup(cli_r.close)
        self.addCleanup(cli_w.close)

        starts: list[dict[str, str]] = []
        events: list[bytes] = []

        def _send_delayed() -> None:
            time.sleep(0.13)
            up_w.sendall(b"HTTP/1.1 200 OK\r\n")

        writer = threading.Thread(target=_send_delayed, daemon=True)
        writer.start()
        dropped, started, prefetched = wait_for_upstream_response(
            up_r,
            cli_r,
            events.append,
            timeout_s=2.0,
            keepalive_interval_s=0.05,
            on_sse_start=starts.append,
        )
        writer.join(timeout=2)
        self.assertFalse(dropped)
        self.assertTrue(started)
        self.assertEqual(prefetched, b"")
        self.assertEqual(len(starts), 1)
        self.assertGreaterEqual(len(events), 1)
        self.assertTrue(all(ev == SSE_KEEPALIVE_FRAME for ev in events))
        # Must not consume upstream response bytes.
        self.assertEqual(up_r.recv(64), b"HTTP/1.1 200 OK\r\n")

        up2_r, up2_w = socket.socketpair()
        cli2_r, cli2_w = socket.socketpair()
        self.addCleanup(up2_r.close)
        self.addCleanup(up2_w.close)
        self.addCleanup(cli2_r.close)
        cli2_w.close()
        dropped2, _, prefetched2 = wait_for_upstream_response(
            up2_r,
            cli2_r,
            lambda _b: None,
            timeout_s=2.0,
            keepalive_interval_s=0.5,
        )
        self.assertTrue(dropped2)
        self.assertEqual(prefetched2, b"")

    def test_relay_sse_already_started_and_idle_gap_keepalive(self) -> None:
        ev = {"jsonrpc": "2.0", "id": 1, "result": {"stdout": "done"}}
        frame1 = b": upstream-init\n\n"
        frame2 = f"data: {json.dumps(ev)}\n\n".encode("utf-8")

        def _stream(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            req.send_response(200)
            req.send_header("Content-Type", "text/event-stream")
            req.send_header("Transfer-Encoding", "chunked")
            req.end_headers()
            req.wfile.write(f"{len(frame1):x}\r\n".encode("ascii"))
            req.wfile.write(frame1 + b"\r\n")
            req.wfile.flush()
            time.sleep(0.14)
            req.wfile.write(f"{len(frame2):x}\r\n".encode("ascii"))
            req.wfile.write(frame2 + b"\r\n0\r\n\r\n")
            req.wfile.flush()

        with FakeUpstreamServer() as srv:
            srv.add_route("POST", "/mcp", _stream)
            port = int(srv.url.rsplit(":", 1)[1])
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            self.addCleanup(conn.close)
            conn.request("POST", "/mcp", body=b"{}")
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            starts: list[dict[str, str]] = []
            events: list[bytes] = []
            st, _, msg, _, dropped, _ = relay_sse(
                conn,
                resp,
                hdrs,
                None,
                events.append,
                True,
                timeout_s=2.0,
                keepalive_interval_s=0.05,
                already_started=True,
                on_sse_start=starts.append,
            )
        self.assertEqual(st, 200)
        self.assertFalse(dropped)
        self.assertEqual(starts, [])
        self.assertIn(SSE_KEEPALIVE_FRAME, events)
        self.assertEqual(msg, ev)

    def test_delayed_execute_code_emits_keepalive_before_headers(self) -> None:
        sc = SecretScrubber()
        ev = {"jsonrpc": "2.0", "id": 1, "result": {"stdout": "slept"}}
        payload = f"data: {json.dumps(ev)}\n\n".encode("utf-8")

        def _delayed_sse(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            time.sleep(0.16)
            req.send_response(200)
            req.send_header("Content-Type", "text/event-stream")
            req.send_header("Content-Length", str(len(payload)))
            req.end_headers()
            req.wfile.write(payload)
            req.wfile.flush()

        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            srv.add_route("POST", "/mcp", _delayed_sse)
            client = UpstreamColabClient(
                _adc(),
                sc,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                sse_keepalive_s=0.05,
            )
            starts: list[dict[str, str]] = []
            chunks: list[bytes] = []
            try:
                st, _, msg, _, dropped = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "execute_code", "arguments": {}},
                    },
                    request_id="req-keepalive",
                    on_sse_start=starts.append,
                    on_sse_event=chunks.append,
                    is_execute_code=True,
                )
            finally:
                client.close()
        self.assertEqual(st, 200)
        self.assertFalse(dropped)
        self.assertEqual(len(starts), 1)
        self.assertGreaterEqual(chunks.count(SSE_KEEPALIVE_FRAME), 1)
        self.assertEqual(msg, ev)
        self.assertTrue(b"".join(chunks).endswith(payload))

    def test_tls13_fresh_keepalive_and_pool_reuse(self) -> None:
        sc = SecretScrubber()
        ev = {"jsonrpc": "2.0", "id": 1, "result": {"stdout": "tls13-ok"}}
        payload = f"data: {json.dumps(ev)}\n\n".encode("utf-8")
        seen_conns: set[int] = set()

        def _delayed_sse(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            seen_conns.add(id(req.connection))
            time.sleep(0.18)
            req.send_response(200)
            req.send_header("Content-Type", "text/event-stream")
            req.send_header("Transfer-Encoding", "chunked")
            req.end_headers()
            req.wfile.write(_chunk(payload) + b"0\r\n\r\n")
            req.wfile.flush()

        with tempfile.TemporaryDirectory() as tmpdir:
            srv_ctx, cli_ctx = _make_tls13_contexts(tmpdir)
            with (
                _TlsUpstreamServer(srv_ctx, keep_alive=True) as srv,
                mock.patch(
                    "laughing_octo_spork.http_transport._default_ssl_context",
                    return_value=cli_ctx,
                ),
            ):
                srv.add_json_route(
                    "POST", "/token", 200, {"access_token": "ya29.tls13"}
                )
                srv.add_route("POST", "/mcp", _delayed_sse)
                client = UpstreamColabClient(
                    _adc(),
                    sc,
                    mcp_url=f"{srv.url}/mcp",
                    token_url=f"{srv.url}/token",
                    sse_keepalive_s=0.05,
                )
                try:
                    for idx in (1, 2):
                        starts: list[dict[str, str]] = []
                        chunks: list[bytes] = []
                        st, _, msg, _, dropped = client.forward_jsonrpc(
                            {
                                "jsonrpc": "2.0",
                                "id": idx,
                                "method": "tools/call",
                                "params": {
                                    "name": "execute_code",
                                    "arguments": {},
                                },
                            },
                            request_id=f"req-tls13-{idx}",
                            on_sse_start=starts.append,
                            on_sse_event=chunks.append,
                            is_execute_code=True,
                        )
                        self.assertEqual(st, 200)
                        self.assertFalse(dropped)
                        self.assertEqual(len(starts), 1)
                        self.assertGreaterEqual(
                            chunks.count(SSE_KEEPALIVE_FRAME), 1
                        )
                        self.assertEqual(msg, ev)
                        self.assertTrue(b"".join(chunks).endswith(payload))
                finally:
                    client.close()
        # Both requests must share one pooled TLS 1.3 connection.
        self.assertEqual(len(seen_conns), 1)

    def test_tls13_connection_close_chunked_sse_and_eof_during_wait(
        self,
    ) -> None:
        ev = {"jsonrpc": "2.0", "id": 1, "result": {"stdout": "closed-ok"}}
        frame1 = b": init\n\n"
        frame2 = f"data: {json.dumps(ev)}\n\n".encode("utf-8")

        def _close_stream(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            time.sleep(0.14)
            req.send_response(200)
            req.send_header("Content-Type", "text/event-stream")
            req.send_header("Transfer-Encoding", "chunked")
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(_chunk(frame1))
            req.wfile.flush()
            time.sleep(0.03)
            req.wfile.write(_chunk(frame2) + b"0\r\n\r\n")
            req.wfile.flush()

        def _eof_before_headers(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            time.sleep(0.12)
            req.close_connection = True

        with tempfile.TemporaryDirectory() as tmpdir:
            srv_ctx, cli_ctx = _make_tls13_contexts(tmpdir)
            with _TlsUpstreamServer(srv_ctx, keep_alive=False) as srv:
                srv.add_route("POST", "/close-sse", _close_stream)
                srv.add_route("POST", "/eof", _eof_before_headers)
                port = int(srv.url.rsplit(":", 1)[1])

                conn = http.client.HTTPSConnection(
                    "127.0.0.1", port, timeout=5, context=cli_ctx
                )
                self.addCleanup(conn.close)
                conn.request("POST", "/close-sse", body=b"{}")
                events: list[bytes] = []
                dropped, started, prefetched = wait_for_upstream_response(
                    conn.sock,
                    None,
                    events.append,
                    timeout_s=3.0,
                    keepalive_interval_s=0.05,
                )
                self.assertFalse(dropped)
                self.assertEqual(len(prefetched), 1)
                self.assertGreaterEqual(len(events), 1)
                resp = getresponse_with_prefix(conn, prefetched)
                self.assertIsNone(conn.sock)
                self.assertIsInstance(
                    _response_socket(conn, resp), ssl.SSLSocket
                )
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                st, _, msg, _, dropped_sse, reusable = relay_sse(
                    conn,
                    resp,
                    hdrs,
                    None,
                    events.append,
                    True,
                    timeout_s=3.0,
                    already_started=started,
                )
                self.assertEqual(st, 200)
                self.assertFalse(dropped_sse)
                self.assertFalse(reusable)
                self.assertEqual(msg, ev)

                conn2 = http.client.HTTPSConnection(
                    "127.0.0.1", port, timeout=5, context=cli_ctx
                )
                self.addCleanup(conn2.close)
                conn2.request("POST", "/eof", body=b"{}")
                eof_events: list[bytes] = []
                dropped2, _, prefetched2 = wait_for_upstream_response(
                    conn2.sock,
                    None,
                    eof_events.append,
                    timeout_s=3.0,
                    keepalive_interval_s=0.05,
                )
                self.assertFalse(dropped2)
                self.assertEqual(prefetched2, b"")
                self.assertGreaterEqual(len(eof_events), 1)
                with self.assertRaises(http.client.RemoteDisconnected):
                    getresponse_with_prefix(conn2, prefetched2)

    def test_sse_deep_nesting_scrub_and_overdeep_fallbacks(self) -> None:
        def _exceeds_loads(depth: int) -> bool:
            try:
                json.loads("[" * depth + "1" + "]" * depth)
            except RecursionError:
                return True
            return False

        lo = 0
        hi = 1
        while hi < 250000 and not _exceeds_loads(hi):
            lo = hi
            hi = min(250000, hi * 2)
        self.assertTrue(_exceeds_loads(hi))
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if _exceeds_loads(mid):
                hi = mid
            else:
                lo = mid
        over_depth = hi + 200

        # Deep dict SSE frame above sys.getrecursionlimit() // 2 (which
        # previously crashed mutual recursion in scrub_obj) scrubs cleanly.
        safe_dict_depth = max(
            10, min(hi - 40, sys.getrecursionlimit() // 2 + 50)
        )
        secret = "sse-deep-secret-998877"
        scrubber = SecretScrubber()
        scrubber.register_secret(secret)

        clean_payload = (
            '{"a":' * safe_dict_depth + '"ok"' + "}" * safe_dict_depth
        )
        clean_frame = f"data: {clean_payload}".encode("utf-8")
        out_clean, parsed_clean, trunc_clean = process_sse_frame(
            clean_frame, is_execute_code=False, scrubber=scrubber
        )
        self.assertIs(out_clean, clean_frame)
        self.assertIsInstance(parsed_clean, dict)
        self.assertFalse(trunc_clean)

        dirty_payload = (
            '{"a":' * safe_dict_depth
            + json.dumps(f"tok={secret}")
            + "}" * safe_dict_depth
        )
        dirty_frame = f"data: {dirty_payload}".encode("utf-8")
        out_dirty, parsed_dirty, _ = process_sse_frame(
            dirty_frame, is_execute_code=False, scrubber=scrubber
        )
        self.assertNotIn(secret.encode("utf-8"), out_dirty)
        self.assertIn(b"[REDACTED]", out_dirty)
        self.assertIsInstance(parsed_dirty, dict)

        # Over-deep JSON SSE frame falls back to raw text scrubbing.
        over_json = (
            "[" * over_depth + json.dumps(f"leak={secret}") + "]" * over_depth
        )
        over_frame = f"data: {over_json}".encode("utf-8")
        out_over, parsed_over, trunc_over = process_sse_frame(
            over_frame, is_execute_code=False, scrubber=scrubber
        )
        self.assertIsNone(parsed_over)
        self.assertFalse(trunc_over)
        self.assertNotIn(secret.encode("utf-8"), out_over)
        self.assertIn(b"[REDACTED]", out_over)
        self.assertEqual(parse_sse_events(over_frame + b"\n\n"), [])

        # Over-deep JSON in execute_code content[].text falls back to
        # truncate_text without raising RecursionError.
        over_big = (
            "[" * over_depth
            + json.dumps("Z" * (OUTPUT_CAP_BYTES + 1024))
            + "]" * over_depth
        )
        msg = {
            "jsonrpc": "2.0",
            "id": 9,
            "result": {"content": [{"type": "text", "text": over_big}]},
        }
        trunc_msg, did_trunc = truncate_execute_code_message(msg)
        self.assertTrue(did_trunc)
        out_txt = trunc_msg["result"]["content"][0]["text"]
        self.assertLessEqual(len(out_txt.encode("utf-8")), OUTPUT_CAP_BYTES)
        self.assertIn("...[truncated ", out_txt)

    def test_sse_oversized_int_fallbacks(self) -> None:
        big_int = "9" * 4301
        secret = "sse-big-int-secret-778899"
        scrubber = SecretScrubber()
        scrubber.register_secret(secret)

        # Oversized JSON integer in SSE frame falls back to raw text scrubbing.
        sse_json = f'{{"big": {big_int}, "msg": "leak={secret}"}}'
        sse_frame = f"data: {sse_json}".encode("utf-8")
        out_frame, parsed, did_trunc = process_sse_frame(
            sse_frame, is_execute_code=False, scrubber=scrubber
        )
        self.assertIsNone(parsed)
        self.assertFalse(did_trunc)
        self.assertNotIn(secret.encode("utf-8"), out_frame)
        self.assertIn(b"[REDACTED]", out_frame)
        self.assertEqual(parse_sse_events(sse_frame + b"\n\n"), [])

        # Oversized JSON integer in execute_code content[].text falls back to
        # raw truncate_text without raising ValueError.
        big_text = (
            f'{{"big": {big_int}, "stdout": "'
            + ("A" * (OUTPUT_CAP_BYTES + 1024))
            + '"}'
        )
        msg = {
            "jsonrpc": "2.0",
            "id": 10,
            "result": {"content": [{"type": "text", "text": big_text}]},
        }
        trunc_msg, did_trunc = truncate_execute_code_message(msg)
        self.assertTrue(did_trunc)
        out_txt = trunc_msg["result"]["content"][0]["text"]
        self.assertLessEqual(len(out_txt.encode("utf-8")), OUTPUT_CAP_BYTES)
        self.assertIn("...[truncated ", out_txt)

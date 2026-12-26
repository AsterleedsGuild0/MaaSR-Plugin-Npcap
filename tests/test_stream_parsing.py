"""Offline tests for game server detection and per-connection framing."""

import struct
import unittest
from unittest import mock

import zstandard

from maasr_plugin_npcap import tcp_reassembly
from maasr_plugin_npcap.message_parser import WORLD_NTF_SERVICE_UUID, MessageParser
from maasr_plugin_npcap.tcp_reassembly import TcpReassembler

LOCAL_IP = "192.168.1.2"
SERVER_A = "198.51.100.1"
SERVER_B = "198.51.100.2"
SERVER_PORT = 5003


def frame(kind: int, body: bytes) -> bytes:
    return struct.pack(">IH", 6 + len(body), kind) + body


def notify(body: bytes) -> bytes:
    return frame(2, struct.pack(">QII", WORLD_NTF_SERVICE_UUID, 0, 0x2D) + body)


def frame_down(nested: bytes, compressed: bool = False) -> bytes:
    if compressed:
        nested = zstandard.ZstdCompressor().compress(nested)
    return frame(0x8006 if compressed else 6, struct.pack(">I", 1) + nested)


class StreamParsingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.bodies: list[bytes] = []
        parser = MessageParser()
        parser.register_handler(
            WORLD_NTF_SERVICE_UUID, lambda _service, _method, body: self.bodies.append(body)
        )
        self.reassembler = TcpReassembler(on_frame=parser.process_frame, local_ips={LOCAL_IP})

    def send(self, payload: bytes, seq: int, server: str = SERVER_A, local_port: int = 50000) -> None:
        self.reassembler.process_packet(server, SERVER_PORT, LOCAL_IP, local_port, seq, payload)

    def test_detects_server_mid_session(self) -> None:
        segments = {
            "notify": notify(b"x"),
            "plain FrameDown": frame_down(notify(b"x")),
            "compressed FrameDown": frame_down(notify(b"x"), compressed=True),
            "compressed FrameDown after echo": frame(4, b"") + frame_down(notify(b"x"), compressed=True),
        }
        for name, segment in segments.items():
            with self.subTest(name):
                self.setUp()
                self.send(segment, seq=1)
                self.assertEqual(self.bodies, [b"x"])

    def test_ignores_unrelated_traffic(self) -> None:
        segments = {
            "header lookalike": struct.pack(">IH", 4096, 3) + b"x" * 40,
            "corrupt compressed FrameDown": frame(0x8006, b"\0\0\0\1" + b"\x28\xb5\x2f\xfd" + b"\xff" * 40),
            "uuid without a header": b"GET /" + struct.pack(">Q", WORLD_NTF_SERVICE_UUID) + b"x" * 40,
        }
        for name, segment in segments.items():
            with self.subTest(name):
                self.send(segment, seq=1)
                self.assertEqual(self.reassembler.server_endpoints, set())
                self.assertEqual(self.bodies, [])

    def assert_interleaved_connections_parse(self, first: dict, second: dict) -> None:
        a, b = notify(b"A" * 200), notify(b"B" * 200)
        # The second server is still unknown while a frame of the first is incomplete.
        for i in range(50):
            seq = 1 + i * len(a)
            self.send(a[:120], seq, **first)
            self.send(b[:120], seq, **second)
            self.send(a[120:], seq + 120, **first)
            self.send(b[120:], seq + 120, **second)
        self.assertEqual(self.bodies.count(b"A" * 200), 50)
        self.assertEqual(self.bodies.count(b"B" * 200), 50)

    def test_interleaved_servers(self) -> None:
        self.assert_interleaved_connections_parse({"server": SERVER_A}, {"server": SERVER_B})

    def test_interleaved_connections_to_one_server(self) -> None:
        self.assert_interleaved_connections_parse({"local_port": 50000}, {"local_port": 50001})

    def test_large_frame_spans_segments(self) -> None:
        stream = notify(b"1") + notify(b"L" * 100_000) + notify(b"2")
        for start in range(0, len(stream), 1460):
            self.send(stream[start : start + 1460], seq=1 + start)
        self.assertEqual(self.bodies, [b"1", b"L" * 100_000, b"2"])

    def test_recovers_after_lost_segment(self) -> None:
        # Remains of a frame whose start was lost. Waiting for the false headers in them would stall the stream.
        tails = {
            "valid size, invalid type": b"\x00\x01\x20\x30\x40" * 40,
            "valid header of a 64 KiB frame": b"\x00\x01" * 100,
        }
        lost_frame = notify(b"L" * 200)
        first, second = notify(b"1"), notify(b"2")
        for name, tail in tails.items():
            with self.subTest(name):
                self.setUp()
                now = 1000.0
                with mock.patch.object(tcp_reassembly.time, "monotonic", side_effect=lambda: now):
                    self.send(first + lost_frame[:50], seq=1)
                    gap_end = 1 + len(first) + len(lost_frame)
                    self.send(tail, seq=gap_end)
                    now += tcp_reassembly.GAP_TIMEOUT_SECONDS + 0.1
                    self.send(tail + second, seq=gap_end + len(tail))
                self.assertEqual(self.bodies, [b"1", b"2"])


if __name__ == "__main__":
    unittest.main()

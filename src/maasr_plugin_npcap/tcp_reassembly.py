"""TCP stream reassembly for game packet capture.

Tracks TCP sequence numbers per connection 4-tuple, handles out-of-order packets
with a bounded cache, and splits each ordered byte stream into protocol frames.

Reference: TcpStreamProcessor.cs from StarResonanceDps.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from maasr_plugin_npcap.logger import logger
from maasr_plugin_npcap.message_parser import FrameSplitter, carries_world_ntf

if TYPE_CHECKING:
    from collections.abc import Callable

# --- Constants matching C# reference ---
MAX_CACHE_ENTRIES = 1000
CACHE_TTL_SECONDS = 30.0
GAP_TIMEOUT_SECONDS = 2.0
IDLE_TIMEOUT_SECONDS = 10.0

# Server detection signature, seen only during login
LOGIN_RETURN_PREFIX = bytes(
    [0x00, 0x00, 0x00, 0x62, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01]
)
LOGIN_RETURN_MID = bytes([0x00, 0x11, 0x45, 0x14, 0x00, 0x00])


@dataclass
class CacheEntry:
    """An out-of-order packet waiting for reassembly."""

    data: bytes
    timestamp: float


@dataclass(frozen=True)
class StreamKey:
    """4-tuple identifying a TCP stream direction."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int


@dataclass(frozen=True)
class ServerEndpoint:
    """Identified game server endpoint."""

    ip: str
    port: int


class TcpStream:
    """State for a single TCP stream direction.

    Tracks expected sequence numbers, caches out-of-order segments,
    reassembles contiguous data, and holds the frame split state.
    """

    def __init__(self) -> None:
        self.next_seq: int | None = None
        self.frames = FrameSplitter()
        self.cache: OrderedDict[int, CacheEntry] = OrderedDict()
        self.last_activity: float = time.monotonic()
        self.gap_start_time: float | None = None

    def _seq_compare(self, a: int, b: int) -> int:
        """Compare two sequence numbers with 32-bit wraparound.

        Matches the C# ``(int)(a - b)`` comparison.

        Args:
            a: First sequence number.
            b: Second sequence number.

        Returns:
            Signed difference (negative if a < b).
        """
        diff = (a - b) & 0xFFFFFFFF
        if diff >= 0x80000000:
            return diff - 0x100000000
        return diff

    def _evict_stale_cache(self) -> None:
        """Remove cache entries that have exceeded TTL."""
        now = time.monotonic()
        stale_keys = [
            k for k, v in self.cache.items() if now - v.timestamp > CACHE_TTL_SECONDS
        ]
        for key in stale_keys:
            del self.cache[key]

    def _enforce_cache_limit(self) -> None:
        """Evict oldest entries if cache exceeds maximum size."""
        while len(self.cache) > MAX_CACHE_ENTRIES:
            self.cache.popitem(last=False)

    def _drain_cache(self, result: bytearray) -> None:
        """Drain contiguous segments from cache into result.

        Pops cached entries whose sequence number matches ``next_seq``,
        appending their data to *result* and advancing ``next_seq``.

        Args:
            result: Buffer to extend with cached segment data.
        """
        while self.cache:
            if self.next_seq in self.cache:
                entry = self.cache.pop(self.next_seq)
                result.extend(entry.data)
                self.next_seq = (self.next_seq + len(entry.data)) & 0xFFFFFFFF
            else:
                break

    def process_segment(self, seq: int, payload: bytes) -> bytes:
        """Process an incoming TCP segment and return reassembled data.

        Args:
            seq: TCP sequence number of this segment.
            payload: TCP payload bytes.

        Returns:
            Contiguous reassembled bytes (may be empty if segment is out of order).
        """
        now = time.monotonic()
        self.last_activity = now
        payload_len = len(payload)

        if payload_len == 0:
            return b""

        # First segment initializes the stream
        if self.next_seq is None:
            self.next_seq = (seq + payload_len) & 0xFFFFFFFF
            return payload

        cmp = self._seq_compare(seq, self.next_seq)

        if cmp == 0:
            # In-order: consume directly and drain cache
            self.gap_start_time = None
            result = bytearray(payload)
            self.next_seq = (self.next_seq + payload_len) & 0xFFFFFFFF

            # Try to consume cached segments
            self._drain_cache(result)

            return bytes(result)

        elif cmp > 0:
            # Future segment: cache it
            if seq not in self.cache:
                self.cache[seq] = CacheEntry(data=payload, timestamp=now)
                self._enforce_cache_limit()

            # Check gap timeout
            if self.gap_start_time is None:
                self.gap_start_time = now
            elif now - self.gap_start_time > GAP_TIMEOUT_SECONDS:
                # Force resync: skip to this segment
                logger.debug(f"TCP gap timeout, resyncing to seq={seq}")
                self.gap_start_time = None
                return self._force_resync_to(seq)

            return b""

        else:
            # Past segment: check if it extends beyond next_seq (overlapping retransmit).
            # This commonly happens on Windows/Npcap where the same TCP data is captured
            # twice — first as a small segment, then as the full coalesced segment.
            seg_end = (seq + payload_len) & 0xFFFFFFFF
            overlap = self._seq_compare(seg_end, self.next_seq)
            if overlap > 0:
                # This segment has new data beyond next_seq. Trim the old part
                # and process the new portion as an in-order segment.
                trim = self._seq_compare(self.next_seq, seq)  # always > 0
                new_data = payload[trim:]
                self.gap_start_time = None
                result = bytearray(new_data)
                self.next_seq = (self.next_seq + len(new_data)) & 0xFFFFFFFF

                # Try to consume cached segments
                self._drain_cache(result)

                return bytes(result)

            # Pure retransmit (no new data): ignore
            return b""

    def _force_resync_to(self, seq: int) -> bytes:
        """Force resync by skipping to the given sequence number.

        Discards all cached segments before this seq, then tries to
        reassemble from the target seq forward.

        Args:
            seq: Sequence number to resync to.

        Returns:
            Reassembled bytes from the resync point.
        """
        # Remove entries before this seq
        stale = [k for k in self.cache if self._seq_compare(k, seq) < 0]
        for k in stale:
            del self.cache[k]

        # The skipped bytes make a partially received frame unusable.
        self.frames.clear()
        self.next_seq = seq

        # Try consuming from this point
        result = bytearray()
        while self.next_seq in self.cache:
            entry = self.cache.pop(self.next_seq)
            result.extend(entry.data)
            self.next_seq = (self.next_seq + len(entry.data)) & 0xFFFFFFFF

        return bytes(result)

    def check_idle(self) -> bool:
        """Check if this stream has been idle beyond the timeout.

        Returns:
            True if the stream should be reset due to inactivity.
        """
        return time.monotonic() - self.last_activity > IDLE_TIMEOUT_SECONDS

    def reset(self) -> None:
        """Reset all stream state (on reconnect or idle timeout)."""
        self.next_seq = None
        self.frames = FrameSplitter()
        self.cache.clear()
        self.last_activity = time.monotonic()
        self.gap_start_time = None


class TcpReassembler:
    """Manages TCP stream reassembly for multiple connections.

    Identifies game server endpoints from packet content, then turns each of
    their TCP streams into complete protocol frames.
    """

    def __init__(
        self, on_frame: Callable[[bytes], None], local_ips: set[str] | None = None
    ) -> None:
        """Initialize the reassembler.

        Args:
            on_frame: Callback invoked with each complete frame from the
                server->client direction.
            local_ips: Set of local IP addresses owned by the game process.
                If provided, used as a pre-filter: packets whose dst_ip is
                not in this set are discarded early. Server detection always
                relies on endpoint caching and signature-based identification.
        """
        self._streams: dict[StreamKey, TcpStream] = {}
        self._server_endpoints: set[ServerEndpoint] = set()
        self._local_ips: set[str] = local_ips or set()
        self._on_frame = on_frame

    @property
    def server_endpoints(self) -> set[ServerEndpoint]:
        """The detected game server endpoints."""
        return self._server_endpoints

    def set_local_ips(self, local_ips: set[str]) -> None:
        """Update the local IPs used for packet pre-filtering.

        Args:
            local_ips: Set of local IP addresses.
        """
        self._local_ips = local_ips

    def process_packet(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        seq: int,
        payload: bytes,
    ) -> None:
        """Process a single TCP packet.

        Handles server detection, stream tracking, and reassembly.

        Args:
            src_ip: Source IP address.
            src_port: Source port.
            dst_ip: Destination IP address.
            dst_port: Destination port.
            seq: TCP sequence number.
            payload: TCP payload bytes.
        """
        if len(payload) == 0:
            return

        # local_ips only used as pre-filter: drop packets not destined to us
        if self._local_ips and dst_ip not in self._local_ips:
            return

        endpoint = ServerEndpoint(ip=src_ip, port=src_port)
        if endpoint not in self._server_endpoints and not self._detect_server(
            endpoint, payload
        ):
            return

        key = StreamKey(src_ip, src_port, dst_ip, dst_port)
        stream = self._streams.get(key)
        if stream is None:
            stream = TcpStream()
            self._streams[key] = stream

        # Check idle timeout
        if stream.check_idle():
            logger.debug(f"TCP stream idle timeout, resetting: {key}")
            stream.reset()

        reassembled = stream.process_segment(seq, payload)
        for frame in stream.frames.feed(reassembled):
            self._on_frame(frame)

    def _detect_server(self, endpoint: ServerEndpoint, payload: bytes) -> bool:
        """Attempt to detect the game server from packet content.

        Accepts the login return signature, which precedes the first WorldNtf
        message of a session, or any segment that carries a WorldNtf message.

        Args:
            endpoint: Source endpoint of the packet.
            payload: Packet payload.

        Returns:
            True if the endpoint is a game server.
        """
        if (
            len(payload) >= 24
            and payload[:10] == LOGIN_RETURN_PREFIX
            and payload[14:20] == LOGIN_RETURN_MID
        ):
            reason = "login return"
        elif carries_world_ntf(payload):
            reason = "WorldNtf message"
        else:
            return False

        self._server_endpoints.add(endpoint)
        logger.info(f"Game server detected ({reason}): {endpoint.ip}:{endpoint.port}")
        return True

    def reset(self) -> None:
        """Reset all state including server detection."""
        self._server_endpoints.clear()
        self._streams.clear()

    def cleanup_idle_streams(self) -> None:
        """Remove streams that have been idle beyond the timeout."""
        idle_keys = [k for k, v in self._streams.items() if v.check_idle()]
        for key in idle_keys:
            del self._streams[key]
            logger.debug(f"Cleaned up idle TCP stream: {key}")

        # Evict stale cache entries in remaining streams
        for stream in self._streams.values():
            stream._evict_stale_cache()

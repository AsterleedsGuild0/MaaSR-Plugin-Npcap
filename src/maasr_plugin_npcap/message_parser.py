"""Game protocol message framing, envelope parsing, and zstd decompression.

Splits reassembled TCP byte streams into individual messages, extracts
the protocol envelope (type, service UUID, method ID), decompresses zstd payloads,
and routes Notify messages to registered handlers.

Reference: MessageAnalyzerV2.cs from StarResonanceDps.
"""

from __future__ import annotations

import enum
import struct
import traceback
from collections.abc import Callable

import zstandard

from maasr_plugin_npcap.logger import logger

# --- Constants ---
WORLD_NTF_SERVICE_UUID = 1664308034

# Zstd magic bytes (little-endian in buffer)
ZSTD_MAGIC = 0xFD2FB528
ZSTD_SKIPPABLE_MIN = 0x184D2A50
ZSTD_SKIPPABLE_MAX = 0x184D2A5F
ZSTD_MAX_OUTPUT_SIZE = 32 * 1024 * 1024  # 32MB

# Message type flag for zstd compression
ZSTD_COMPRESSION_FLAG = 0x8000

# Frame header: [4B total size, including itself][2B type]
FRAME_HEADER = struct.Struct(">IH")
MAX_FRAME_SIZE = 0x0FFFFF
# Largest incomplete frame to wait for while out of sync. A false header may claim
# up to MAX_FRAME_SIZE, which would hold back every later message until it fills.
MAX_UNSYNCED_FRAME_SIZE = 0x4000
# Live captures contain type 7, which MessageType does not name, so header checks
# accept a small range instead of only the enum values.
MAX_FRAME_KIND = 0x0F

# serverSequenceId between a FrameDown header and its nested frames
FRAME_DOWN_SEQUENCE_SIZE = 4

WORLD_NTF_MARKER = struct.pack(">Q", WORLD_NTF_SERVICE_UUID)


class MessageType(enum.IntEnum):
    """Protocol message type enum.

    Matches MessageType.cs from the C# reference.
    """

    NONE = 0
    CALL = 1
    NOTIFY = 2
    RETURN = 3
    ECHO = 4
    FRAME_UP = 5
    FRAME_DOWN = 6


# Type alias for message handler callbacks
# (service_uuid: int, method_id: int, payload: bytes) -> None
MessageHandler = Callable[[int, int, bytes], None]


def read_frame_header(
    data: bytes | bytearray, offset: int = 0
) -> tuple[int, int] | None:
    """Read the frame header at ``offset``.

    Args:
        data: Buffer to read from.
        offset: Position of the header.

    Returns:
        Tuple of (frame size, raw type), or None if no plausible header is there.
    """
    if len(data) - offset < FRAME_HEADER.size:
        return None
    size, type_raw = FRAME_HEADER.unpack_from(data, offset)
    kind = type_raw & ~ZSTD_COMPRESSION_FLAG
    if FRAME_HEADER.size <= size <= MAX_FRAME_SIZE and 0 < kind <= MAX_FRAME_KIND:
        return size, type_raw
    return None


def _has_world_ntf_header(data: bytes) -> bool:
    """Check whether a Notify header addressed to WorldNtf occurs in ``data``."""
    index = data.find(WORLD_NTF_MARKER)
    while index != -1:
        start = index - FRAME_HEADER.size
        header = read_frame_header(data, start) if start >= 0 else None
        if header is not None and header[1] & ~ZSTD_COMPRESSION_FLAG == MessageType.NOTIFY:
            return True
        index = data.find(WORLD_NTF_MARKER, index + 1)
    return False


def carries_world_ntf(payload: bytes) -> bool:
    """Check whether a single TCP segment carries a WorldNtf message.

    Only the game server sends these, so this identifies its endpoint even when
    capture starts in the middle of a session.

    Args:
        payload: TCP payload of one segment. It may end in the middle of a frame.

    Returns:
        True if a WorldNtf header is present, either in plain bytes or inside a
        compressed FrameDown that starts on a frame boundary of the segment.
    """
    if _has_world_ntf_header(payload):
        return True

    offset = 0
    while (header := read_frame_header(payload, offset)) is not None:
        size, type_raw = header
        if type_raw == MessageType.FRAME_DOWN | ZSTD_COMPRESSION_FLAG:
            body_start = offset + FRAME_HEADER.size + FRAME_DOWN_SEQUENCE_SIZE
            try:
                # The streaming API also decodes the available part of a frame
                # that continues in the next segment.
                nested = (
                    zstandard.ZstdDecompressor()
                    .decompressobj()
                    .decompress(payload[body_start : offset + size])
                )
            except zstandard.ZstdError:
                return False
            if _has_world_ntf_header(nested):
                return True
        offset += size
    return False


class FrameSplitter:
    """Splits one direction of one TCP connection into length-prefixed frames.

    Every connection needs its own instance: a frame may span several segments,
    and segments of different connections interleave.
    """

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._synced = True

    def feed(self, data: bytes) -> list[bytes]:
        """Append stream data and return the frames completed by it.

        Bytes that cannot start a frame are skipped until the next plausible
        header, which recovers framing after lost data.

        Args:
            data: Next contiguous bytes of the stream.

        Returns:
            Complete frames, including their headers.
        """
        buffer = self._buffer
        buffer.extend(data)

        frames: list[bytes] = []
        offset = 0
        skipped = 0
        while len(buffer) - offset >= FRAME_HEADER.size:
            header = read_frame_header(buffer, offset)
            end = offset + header[0] if header is not None else 0
            incomplete = end > len(buffer)
            if header is None or (
                incomplete and not self._synced and header[0] > MAX_UNSYNCED_FRAME_SIZE
            ):
                self._synced = False
                offset += 1
                skipped += 1
                continue
            if incomplete:
                break
            frames.append(bytes(buffer[offset:end]))
            self._synced = True
            offset = end

        del buffer[:offset]
        if skipped:
            logger.debug(f"Frame resync: skipped {skipped} bytes")
        return frames

    def clear(self) -> None:
        """Drop buffered bytes after the stream lost continuity."""
        self._buffer.clear()
        self._synced = False


class MessageParser:
    """Parses complete message frames and routes them to handlers.

    Handles:
    - Protocol envelope extraction (message type, compression flag)
    - Zstd decompression for compressed payloads
    - FrameDown recursive unpacking
    - Notify message routing to registered handlers
    """

    def __init__(self) -> None:
        self._handlers: dict[int, MessageHandler] = {}
        self._decompressor = zstandard.ZstdDecompressor()

    def register_handler(self, service_uuid: int, handler: MessageHandler) -> None:
        """Register a handler for a specific service UUID.

        Args:
            service_uuid: The service UUID to handle (e.g., WORLD_NTF_SERVICE_UUID).
            handler: Callback receiving (service_uuid, method_id, payload).
        """
        self._handlers[service_uuid] = handler

    def process_frame(self, frame: bytes) -> None:
        """Process a single complete message frame.

        Args:
            frame: Complete frame bytes including the 4-byte length prefix.
        """
        if len(frame) < 6:
            return

        # Parse envelope: [4B size][2B type]
        packet_type_raw = struct.unpack_from(">H", frame, 4)[0]
        is_compressed = bool(packet_type_raw & ZSTD_COMPRESSION_FLAG)
        msg_type_value = packet_type_raw & 0x7FFF

        payload = frame[6:]

        # Only process Notify and FrameDown; silently skip all other types.
        # Using integer comparison instead of MessageType(value) to avoid
        # ValueError on unknown/unexpected type values.
        if msg_type_value == MessageType.NOTIFY:
            self._handle_notify(payload, is_compressed)
        elif msg_type_value == MessageType.FRAME_DOWN:
            self._handle_frame_down(payload, is_compressed)

    def _handle_notify(self, payload: bytes, is_compressed: bool) -> None:
        """Handle a Notify message.

        Envelope for Notify:
        - [8B] serviceUuid (big-endian uint64)
        - [4B] stubId (ignored)
        - [4B] methodId (big-endian uint32)
        - [...] protobuf payload

        Args:
            payload: Message payload after the 6-byte envelope header.
            is_compressed: Whether the payload is zstd-compressed.
        """
        if len(payload) < 16:
            return

        service_uuid = struct.unpack_from(">Q", payload, 0)[0]
        # stubId at offset 8, 4 bytes - ignored
        method_id = struct.unpack_from(">I", payload, 12)[0]
        proto_payload = payload[16:]

        if is_compressed:
            proto_payload = self._decompress_zstd(proto_payload)
            if proto_payload is None:
                return

        handler = self._handlers.get(service_uuid)
        if handler is not None:
            try:
                handler(service_uuid, method_id, proto_payload)
            except Exception as exc:
                tb = traceback.format_exc()
                logger.error(
                    f"Error in message handler for service {service_uuid}, "
                    f"method 0x{method_id:02X}: {exc!r}\n{tb}"
                )

    def _handle_frame_down(self, payload: bytes, is_compressed: bool) -> None:
        """Handle a FrameDown message by recursively parsing nested frames.

        FrameDown envelope:
        - [4B] serverSequenceId (ignored)
        - [...] nested message frames

        Args:
            payload: FrameDown payload.
            is_compressed: Whether the payload is zstd-compressed.
        """
        if len(payload) < 4:
            return

        data = payload[4:]  # Skip serverSequenceId

        if is_compressed:
            data = self._decompress_zstd(data)
            if data is None:
                return

        # Recursively parse nested frames
        offset = 0
        while offset + 4 <= len(data):
            nested_size = struct.unpack_from(">I", data, offset)[0]
            if nested_size <= 4 or nested_size > 0x0FFFFF:
                break
            if offset + nested_size > len(data):
                break
            nested_frame = data[offset : offset + nested_size]
            self.process_frame(nested_frame)
            offset += nested_size

    def _decompress_zstd(self, data: bytes) -> bytes | None:
        """Decompress zstd-compressed data.

        Handles skippable frames by scanning for the actual zstd magic.

        Args:
            data: Possibly compressed data.

        Returns:
            Decompressed bytes, or None on failure.
        """
        if len(data) < 4:
            return None

        offset = 0
        # Skip skippable frames (0x184D2A50 - 0x184D2A5F)
        while offset + 8 <= len(data):
            magic = struct.unpack_from("<I", data, offset)[0]
            if ZSTD_SKIPPABLE_MIN <= magic <= ZSTD_SKIPPABLE_MAX:
                skip_size = struct.unpack_from("<I", data, offset + 4)[0]
                offset += 8 + skip_size
            else:
                break

        if offset >= len(data):
            return None

        # Verify zstd magic
        if offset + 4 > len(data):
            return None
        magic = struct.unpack_from("<I", data, offset)[0]
        if magic != ZSTD_MAGIC:
            # Not actually compressed, return as-is
            return data[offset:]

        try:
            return self._decompressor.decompress(
                data[offset:], max_output_size=ZSTD_MAX_OUTPUT_SIZE
            )
        except zstandard.ZstdError:
            logger.debug("Zstd decompression failed")
            return None

"""PCAP and PCAPNG validation, safe storage, and streaming packet parsing."""

from pathlib import Path
import struct
from typing import BinaryIO

from scapy.error import Scapy_Exception  # type: ignore[import-untyped]
from scapy.utils import PcapNgReader, PcapReader  # type: ignore[import-untyped]

from tracenet.pcap.analyzer import extract_packet_record
from tracenet.pcap.schemas import FlowRecord, PacketRecord, TrafficSummary
from tracenet.pcap.summary import TrafficAccumulator

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}

_PCAP_MAGIC_ENDIAN = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\xa1\xb2\x3c\x4d": ">",
}
_PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
_MIN_PCAP_HEADER_BYTES = 24
_MIN_PCAPNG_HEADER_BYTES = 28
_CHUNK_SIZE = 1024 * 1024  # 1 MB chunks keep peak upload memory low on 8 GB RAM


class InvalidCaptureError(ValueError):
    """Raised when an uploaded capture fails validation or cannot be parsed."""


class CaptureTooLargeError(ValueError):
    """Raised when an uploaded capture exceeds the configured size limit."""


def validate_extension(filename: str) -> str:
    """Validate filename has a .pcap or .pcapng extension and return it normalized."""
    safe_name = Path(filename).name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise InvalidCaptureError(
            "Unsupported file extension. Only .pcap and .pcapng files are accepted."
        )
    return ext


def _validate_pcap_framing(file_path: Path, endian: str) -> None:
    """Verify classic PCAP packet headers and payload lengths are not truncated."""
    file_size = file_path.stat().st_size
    with file_path.open("rb") as handle:
        handle.seek(_MIN_PCAP_HEADER_BYTES)
        while True:
            pkt_hdr = handle.read(16)
            if not pkt_hdr:
                return
            if len(pkt_hdr) < 16:
                raise InvalidCaptureError("Corrupted PCAP file: truncated packet header.")
            _, _, incl_len, _ = struct.unpack(f"{endian}IIII", pkt_hdr)
            remaining = file_size - handle.tell()
            if incl_len > remaining:
                raise InvalidCaptureError("Corrupted PCAP file: truncated packet payload.")
            handle.seek(incl_len, 1)


def _validate_pcapng_framing(file_path: Path) -> None:
    """Verify PCAPNG block headers and total block lengths are well-formed."""
    file_size = file_path.stat().st_size
    with file_path.open("rb") as handle:
        shb_header = handle.read(12)
        if len(shb_header) < 12:
            raise InvalidCaptureError("Corrupted PCAPNG file: truncated section header.")
        byte_order_magic = shb_header[8:12]
        if byte_order_magic == b"\x4d\x3c\x2b\x1a":
            endian = "<"
        elif byte_order_magic == b"\x1a\x2b\x3c\x4d":
            endian = ">"
        else:
            raise InvalidCaptureError("Corrupted PCAPNG file: invalid byte-order magic.")

        handle.seek(0)
        while True:
            block_hdr = handle.read(8)
            if not block_hdr:
                return
            if len(block_hdr) < 8:
                raise InvalidCaptureError("Corrupted PCAPNG file: truncated block header.")
            _, block_len = struct.unpack(f"{endian}II", block_hdr)
            if block_len < 12 or block_len % 4 != 0:
                raise InvalidCaptureError("Corrupted PCAPNG file: invalid block length.")
            block_end = handle.tell() - 8 + block_len
            if block_end > file_size:
                raise InvalidCaptureError("Corrupted PCAPNG file: truncated block body.")
            handle.seek(block_end)


def detect_capture_format(file_path: Path) -> str:
    """Inspect magic bytes and framing, returning 'pcap' or 'pcapng'."""
    if not file_path.exists():
        raise InvalidCaptureError("Capture file does not exist.")

    size = file_path.stat().st_size
    if size == 0:
        raise InvalidCaptureError("Uploaded file is empty (0 bytes).")

    with file_path.open("rb") as handle:
        magic = handle.read(4)

    if magic in _PCAP_MAGIC_ENDIAN:
        if size < _MIN_PCAP_HEADER_BYTES:
            raise InvalidCaptureError("Corrupted PCAP file: truncated global header.")
        _validate_pcap_framing(file_path, _PCAP_MAGIC_ENDIAN[magic])
        return "pcap"

    if magic == _PCAPNG_SHB_MAGIC:
        if size < _MIN_PCAPNG_HEADER_BYTES:
            raise InvalidCaptureError("Corrupted PCAPNG file: truncated section header.")
        _validate_pcapng_framing(file_path)
        return "pcapng"

    raise InvalidCaptureError(
        "Unrecognized capture file header. File is not a valid PCAP or PCAPNG capture."
    )


def build_safe_upload_path(upload_dir: Path, analysis_id: str, extension: str) -> Path:
    """Resolve a storage path strictly inside upload_dir using analysis_id."""
    resolved_dir = upload_dir.resolve()
    resolved_dir.mkdir(parents=True, exist_ok=True)
    target = (resolved_dir / f"{analysis_id}{extension}").resolve()
    if not target.is_relative_to(resolved_dir):
        raise InvalidCaptureError("Invalid storage path outside the project data directory.")
    return target


def save_stream_to_upload_dir(
    stream: BinaryIO,
    filename: str,
    analysis_id: str,
    upload_dir: Path,
    max_size_bytes: int,
) -> tuple[Path, int]:
    """Stream an upload to disk safely within upload_dir, enforcing size and header checks."""
    ext = validate_extension(filename)
    target_path = build_safe_upload_path(upload_dir, analysis_id, ext)

    total_written = 0
    try:
        with target_path.open("wb") as out_file:
            while True:
                chunk = stream.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > max_size_bytes:
                    raise CaptureTooLargeError(
                        f"File exceeds maximum allowed size of "
                        f"{max_size_bytes // (1024 * 1024)} MB."
                    )
                out_file.write(chunk)

        detect_capture_format(target_path)
    except Exception:
        target_path.unlink(missing_ok=True)
        raise

    return target_path, total_written


def analyze_capture_file(
    file_path: Path,
) -> tuple[list[PacketRecord], TrafficSummary, list[FlowRecord]]:
    """Parse a validated PCAP/PCAPNG file and return packets, summary, and flows."""
    capture_format = detect_capture_format(file_path)
    reader_cls = PcapNgReader if capture_format == "pcapng" else PcapReader

    accumulator = TrafficAccumulator()
    packets: list[PacketRecord] = []

    try:
        with reader_cls(str(file_path)) as reader:
            for index, pkt in enumerate(reader, start=1):
                record = extract_packet_record(pkt, packet_index=index)
                packets.append(record)
                accumulator.add_packet(record)
    except (Scapy_Exception, EOFError, struct.error, OSError, ValueError) as exc:
        raise InvalidCaptureError(f"Invalid or corrupted capture file: {exc}") from exc

    return packets, accumulator.build_summary(), accumulator.build_flows()

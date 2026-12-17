#!/usr/bin/env python3
"""Read-only .pdata function triage against the experimental x64->AArch64 translator.

Loads the PE once, validates bounded metadata, and reports which functions are
accepted by the current deliberately tiny translator. It never executes either
input or output and never writes to the inspected executable.
"""
from __future__ import annotations
import argparse, hashlib, json, struct
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from .x64_to_arm64_aot import TranslationError, translate
except ImportError:
    from x64_to_arm64_aot import TranslationError, translate


class ScanError(ValueError):
    pass


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ScanError("truncated PE structure")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ScanError("truncated PE structure")
    return struct.unpack_from("<I", data, offset)[0]


def scan(path: str | Path, limit: int = 1_000_000,
         max_function_size: int = 4096) -> dict[str, Any]:
    """Scan .pdata once; test only bounded, file-backed executable functions."""
    data = Path(path).read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ScanError("missing MZ signature")
    pe = _u32(data, 0x3C)
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise ScanError("missing PE signature")
    coff = pe + 4
    machine, section_count, _, _, _, optional_size, _ = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    optional = coff + 20
    if machine != 0x8664 or _u16(data, optional) != 0x20B:
        raise ScanError("requires AMD64 PE32+")
    if optional_size < 112 + 4 * 8 or _u32(data, optional + 108) <= 3:
        raise ScanError("optional header lacks exception directory")
    exception_rva, exception_size = struct.unpack_from(
        "<II", data, optional + 112 + 3 * 8
    )
    if not exception_rva or not exception_size or exception_size % 12:
        raise ScanError("invalid exception directory")
    section_offset = optional + optional_size
    sections = []
    for index in range(section_count):
        offset = section_offset + index * 40
        if offset + 40 > len(data):
            raise ScanError("truncated section table")
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, offset + 8
        )
        characteristics = _u32(data, offset + 36)
        sections.append((virtual_address, max(virtual_size, raw_size),
                         raw_size, raw_pointer, characteristics))

    def rva_to_offset(rva: int, size: int):
        for section in sections:
            va, _, raw_size, raw_pointer, flags = section
            if va <= rva and rva + size <= va + raw_size:
                file_offset = raw_pointer + (rva - va)
                if file_offset + size > len(data):
                    raise ScanError("RVA maps beyond end of file")
                return file_offset, section
        raise ScanError(f"RVA 0x{rva:x} is not fully file-backed")

    table_offset, _ = rva_to_offset(exception_rva, exception_size)
    count = exception_size // 12
    if count > limit:
        raise ScanError(f"exception table count {count} exceeds limit {limit}")

    outcomes = Counter()
    reasons = Counter()
    accepted_samples = []
    rejected_samples = []
    previous_begin = -1
    for index in range(count):
        begin, end, _unwind = struct.unpack_from(
            "<III", data, table_offset + index * 12
        )
        if begin >= end or begin < previous_begin:
            raise ScanError(f"invalid/unsorted runtime function at record {index}")
        previous_begin = begin
        size = end - begin
        if size > max_function_size:
            outcomes["too_large"] += 1
            continue
        try:
            file_offset, section = rva_to_offset(begin, size)
        except ScanError:
            outcomes["not_file_backed"] += 1
            continue
        if not section[4] & 0x20000000:
            outcomes["not_executable"] += 1
            continue
        code = data[file_offset:file_offset + size]
        try:
            translated = translate(code)
            outcomes["accepted"] += 1
            if len(accepted_samples) < 100:
                accepted_samples.append({
                    "begin_rva": hex(begin), "end_rva": hex(end), "size": size,
                    "sha256": hashlib.sha256(code).hexdigest(),
                    "arm64_size": len(translated.machine_code),
                })
        except TranslationError as error:
            outcomes["unsupported_or_invalid"] += 1
            message = str(error)
            import re
            match = re.search(r"unsupported opcode 0x([0-9A-Fa-f]{2})", message)
            if match:
                reason = f"opcode_0x{match.group(1).upper()}"
            elif "truncated" in message:
                reason = "truncated_instruction"
            elif "no terminal RET" in message:
                reason = "no_terminal_ret"
            elif "bytes after RET" in message:
                reason = "bytes_after_ret"
            else:
                reason = message.split(" at +")[0][:100]
            reasons[reason] += 1
            if len(rejected_samples) < 20:
                rejected_samples.append({
                    "begin_rva": hex(begin), "size": size,
                    "reason": message[:160], "first_bytes": code[:16].hex(" "),
                })

    return {
        "file": Path(path).name,
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "runtime_function_records": count,
        "max_function_size_tested": max_function_size,
        "results": dict(outcomes),
        "unsupported_reason_counts": dict(reasons.most_common(40)),
        "accepted_samples": accepted_samples,
        "unsupported_samples": rejected_samples,
        "mode": "static read-only function triage; no code was executed; "
                "accepted means only current tiny translator subset",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--max-function-size", type=int, default=4096)
    parser.add_argument("--limit", type=int, default=1_000_000)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()
    try:
        result = scan(args.executable, args.limit, args.max_function_size)
    except (OSError, ScanError, ValueError) as error:
        parser.exit(2, f"function scan refused: {error}\n")
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

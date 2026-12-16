#!/usr/bin/env python3
"""Read-only PE32+ metadata inspector for compatibility research.

This tool never loads or executes the inspected binary. It reports basic
headers, sections, imports, file size, and SHA-256 using Python's stdlib.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any


class PEFormatError(ValueError):
    """Raised when an input is not a supported, structurally valid PE32+ file."""


def _unpack(fmt: str, data: bytes, offset: int) -> tuple[Any, ...]:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise PEFormatError("Unexpected end of file while reading PE structure")
    return struct.unpack_from(fmt, data, offset)


def _cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        raise PEFormatError("String offset is outside the file")
    end = data.find(b"\0", offset, min(len(data), offset + limit))
    if end < 0:
        raise PEFormatError("Unterminated string in PE metadata")
    return data[offset:end].decode("ascii", errors="replace")


def inspect_pe(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    data = file_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEFormatError("Missing DOS MZ signature")

    pe_offset = _unpack("<I", data, 0x3C)[0]
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise PEFormatError("Missing PE signature")

    coff = pe_offset + 4
    machine, section_count, timestamp, _, _, optional_size, characteristics = _unpack(
        "<HHIIIHH", data, coff
    )
    optional = coff + 20
    magic = _unpack("<H", data, optional)[0]
    if magic != 0x20B:
        raise PEFormatError(f"Expected PE32+ optional header, found 0x{magic:04x}")
    if optional_size < 112:
        raise PEFormatError("Optional header is too small for PE32+")

    entry_rva = _unpack("<I", data, optional + 16)[0]
    image_base = _unpack("<Q", data, optional + 24)[0]
    subsystem = _unpack("<H", data, optional + 68)[0]
    size_of_image = _unpack("<I", data, optional + 56)[0]
    size_of_headers = _unpack("<I", data, optional + 60)[0]
    directory_count = _unpack("<I", data, optional + 108)[0]

    directories: dict[str, dict[str, int]] = {}
    directory_names = [
        "export", "import", "resource", "exception", "security", "base_relocation",
        "debug", "architecture", "global_pointer", "tls", "load_config",
        "bound_import", "iat", "delay_import", "clr", "reserved",
    ]
    directory_base = optional + 112
    for index, name in enumerate(directory_names[:min(directory_count, 16)]):
        rva, size = _unpack("<II", data, directory_base + index * 8)
        if rva or size:
            directories[name] = {"rva": rva, "size": size}

    section_offset = optional + optional_size
    sections: list[dict[str, Any]] = []
    for index in range(section_count):
        offset = section_offset + index * 40
        raw_name = data[offset:offset + 8]
        if len(raw_name) != 8:
            raise PEFormatError("Truncated section table")
        virtual_size, virtual_address, raw_size, raw_pointer = _unpack(
            "<IIII", data, offset + 8
        )
        flags = _unpack("<I", data, offset + 36)[0]
        sections.append({
            "name": raw_name.rstrip(b"\0").decode("ascii", errors="replace"),
            "virtual_address": virtual_address,
            "virtual_size": virtual_size,
            "raw_pointer": raw_pointer,
            "raw_size": raw_size,
            "characteristics": f"0x{flags:08x}",
        })

    def rva_to_offset(rva: int, length: int = 1) -> int:
        if rva < size_of_headers and rva + length <= len(data):
            return rva
        for section in sections:
            start = section["virtual_address"]
            span = max(section["virtual_size"], section["raw_size"])
            if start <= rva < start + span:
                delta = rva - start
                if delta + length > section["raw_size"]:
                    raise PEFormatError("RVA points beyond raw section data")
                result = section["raw_pointer"] + delta
                if result + length > len(data):
                    raise PEFormatError("RVA maps beyond end of file")
                return result
        raise PEFormatError(f"Could not map RVA 0x{rva:x} to file offset")

    imports: list[str] = []
    import_directory = directories.get("import")
    if import_directory and import_directory["rva"]:
        descriptor_rva = import_directory["rva"]
        max_descriptors = min(import_directory["size"] // 20, 4096)
        for _ in range(max_descriptors):
            descriptor_offset = rva_to_offset(descriptor_rva, 20)
            fields = _unpack("<IIIII", data, descriptor_offset)
            if not any(fields):
                break
            name_rva = fields[3]
            if not name_rva:
                raise PEFormatError("Import descriptor has no module name")
            imports.append(_cstring(data, rva_to_offset(name_rva)))
            descriptor_rva += 20

    machine_names = {0x8664: "x86-64", 0xAA64: "ARM64", 0x14C: "x86"}
    subsystem_names = {2: "Windows GUI", 3: "Windows console"}
    return {
        "file": file_path.name,
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "format": "PE32+",
        "machine": f"0x{machine:04x}",
        "architecture": machine_names.get(machine, "unknown"),
        "subsystem": subsystem_names.get(subsystem, f"unknown ({subsystem})"),
        "timestamp": timestamp,
        "entry_point_rva": f"0x{entry_rva:x}",
        "image_base": f"0x{image_base:x}",
        "size_of_image": size_of_image,
        "characteristics": f"0x{characteristics:04x}",
        "sections": sections,
        "data_directories": directories,
        "imports": imports,
        "clr_header_present": "clr" in directories,
        "inspection_mode": "static metadata only; executable was not run",
    }


def extract_runtime_function(path: str | Path, function_rva: int, max_function_size: int = 1 << 20) -> dict[str, Any]:
    """Extract one file-backed AMD64 function using its .pdata runtime-function entry.

    This is read-only metadata-guided extraction. It does not relocate, decode,
    translate, or execute the bytes.
    """
    if function_rva < 0 or function_rva > 0xFFFFFFFF:
        raise PEFormatError("Function RVA must be a 32-bit unsigned value")
    if max_function_size <= 0:
        raise PEFormatError("Maximum function size must be positive")

    file_path = Path(path)
    data = file_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEFormatError("Missing DOS MZ signature")
    pe_offset = _unpack("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\\0\\0":
        raise PEFormatError("Missing PE signature")

    coff = pe_offset + 4
    machine, section_count, _, _, _, optional_size, _ = _unpack("<HHIIIHH", data, coff)
    if machine != 0x8664:
        raise PEFormatError("Runtime-function extraction currently requires AMD64 PE32+")
    optional = coff + 20
    if _unpack("<H", data, optional)[0] != 0x20B:
        raise PEFormatError("Expected PE32+ optional header")
    if optional_size < 112:
        raise PEFormatError("Optional header is too small for PE32+")
    directory_count = _unpack("<I", data, optional + 108)[0]
    if directory_count <= 3 or optional_size < 112 + 4 * 8:
        raise PEFormatError("PE has no exception data-directory entry")
    exception_rva, exception_size = _unpack("<II", data, optional + 112 + 3 * 8)
    if not exception_rva or not exception_size:
        raise PEFormatError("PE has no AMD64 exception directory")
    if exception_size % 12:
        raise PEFormatError("AMD64 exception directory size is not a multiple of 12")
    entry_count = exception_size // 12
    if entry_count > 1_000_000:
        raise PEFormatError("AMD64 exception directory exceeds the one-million-entry limit")

    section_offset = optional + optional_size
    sections: list[dict[str, int]] = []
    for index in range(section_count):
        offset = section_offset + index * 40
        if offset + 40 > len(data):
            raise PEFormatError("Truncated section table")
        virtual_size, virtual_address, raw_size, raw_pointer = _unpack("<IIII", data, offset + 8)
        characteristics = _unpack("<I", data, offset + 36)[0]
        sections.append({
            "virtual_size": virtual_size,
            "virtual_address": virtual_address,
            "raw_size": raw_size,
            "raw_pointer": raw_pointer,
            "characteristics": characteristics,
        })

    size_of_headers = _unpack("<I", data, optional + 60)[0]

    def rva_to_offset(rva: int, length: int) -> tuple[int, dict[str, int] | None]:
        if rva < size_of_headers and rva + length <= len(data):
            return rva, None
        for section in sections:
            start = section["virtual_address"]
            if start <= rva < start + max(section["virtual_size"], section["raw_size"]):
                delta = rva - start
                if delta + length > section["raw_size"]:
                    raise PEFormatError("Requested RVA range extends beyond file-backed section data")
                file_offset = section["raw_pointer"] + delta
                if file_offset + length > len(data):
                    raise PEFormatError("Requested RVA range extends beyond end of file")
                return file_offset, section
        raise PEFormatError(f"Could not map RVA range 0x{rva:x}+0x{length:x}")

    table_offset, _ = rva_to_offset(exception_rva, exception_size)
    begins: list[int] = []
    selected: tuple[int, int, int] | None = None
    previous_begin = -1
    for index in range(entry_count):
        begin, end, unwind = _unpack("<III", data, table_offset + index * 12)
        if begin >= end:
            raise PEFormatError(f"Invalid runtime-function range at entry {index}")
        if begin < previous_begin:
            raise PEFormatError("AMD64 runtime-function table is not sorted by begin RVA")
        previous_begin = begin
        begins.append(begin)
        if begin <= function_rva < end:
            selected = (begin, end, unwind)

    if selected is None:
        raise PEFormatError(f"No .pdata runtime-function entry contains RVA 0x{function_rva:x}")
    begin, end, unwind = selected
    function_size = end - begin
    if function_size > max_function_size:
        raise PEFormatError(
            f"Function size {function_size} exceeds the {max_function_size}-byte extraction limit"
        )
    if not unwind or unwind & 3:
        raise PEFormatError("Runtime-function entry has an invalid UNWIND_INFO RVA")
    rva_to_offset(unwind, 4)

    code_offset, code_section = rva_to_offset(begin, function_size)
    if code_section is None or not (code_section["characteristics"] & 0x20000000):
        raise PEFormatError("Runtime-function range is not in an executable section")
    code = data[code_offset:code_offset + function_size]
    return {
        "file": file_path.name,
        "requested_rva": f"0x{function_rva:x}",
        "begin_rva": f"0x{begin:x}",
        "end_rva": f"0x{end:x}",
        "unwind_info_rva": f"0x{unwind:x}",
        "file_offset": f"0x{code_offset:x}",
        "size": function_size,
        "sha256": hashlib.sha256(code).hexdigest(),
        "code": code,
        "inspection_mode": "read-only .pdata-guided function-byte extraction; not relocated or executed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="PE file to inspect (read-only)")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    parser.add_argument("--extract-function-rva", type=lambda value: int(value, 0), help="Extract the .pdata function containing this RVA")
    parser.add_argument("--extract-to", type=Path, help="Write extracted raw function bytes to this file")
    parser.add_argument("--max-function-size", type=int, default=1 << 20, help="Maximum extracted function size (default: 1 MiB)")
    args = parser.parse_args()
    if (args.extract_function_rva is None) != (args.extract_to is None):
        parser.error("--extract-function-rva and --extract-to must be supplied together")
    try:
        if args.extract_function_rva is not None:
            result = extract_runtime_function(args.executable, args.extract_function_rva, args.max_function_size)
            args.extract_to.write_bytes(result.pop("code"))
            print(json.dumps(result, indent=2))
            print(f"Raw function bytes written to {args.extract_to}")
            return 0
        result = inspect_pe(args.executable)
    except (OSError, PEFormatError) as error:
        parser.error(str(error))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['file']} — {result['architecture']} {result['format']}")
        print(f"Size: {result['file_size']:,} bytes")
        print(f"SHA-256: {result['sha256']}")
        print(f"Subsystem: {result['subsystem']}")
        print("Sections: " + ", ".join(s["name"] for s in result["sections"]))
        print("Imports: " + ", ".join(result["imports"]))
        print(result["inspection_mode"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

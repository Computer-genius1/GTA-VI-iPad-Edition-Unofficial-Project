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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="PE file to inspect (read-only)")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args()
    try:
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

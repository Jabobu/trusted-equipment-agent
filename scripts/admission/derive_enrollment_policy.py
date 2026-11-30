#!/usr/bin/env python3
"""Derive the atomic-v1 enrollment policy from frozen OP-TEE build artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from typing import Iterable


PAGE_SIZE = 4096
SHDR_MAGIC = 0x4F545348
PT_LOAD = 1
PF_W = 2
DT_NEEDED = 1
R_AARCH64_RELATIVE = 0x403
LEASE_EXECUTION_TA_UUID = bytes.fromhex("877663a7e7d84e3d82f90c1b078f3075")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_hash(path: Path, expected: str, label: str) -> None:
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError(f"expected {label} SHA-256 must be lowercase hex")
    actual = file_sha256(path)
    if actual != expected:
        raise ValueError(f"{label} SHA-256 mismatch: expected {expected}, got {actual}")


class Elf64:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        if self.data[:6] != b"\x7fELF\x02\x01":
            raise ValueError(f"{path}: expected little-endian ELF64")
        header = struct.unpack_from("<16sHHIQQQIHHHHHH", self.data, 0)
        self.phoff = header[5]
        self.shoff = header[6]
        self.phentsize = header[9]
        self.phnum = header[10]
        self.shentsize = header[11]
        self.shnum = header[12]
        self.shstrndx = header[13]
        if self.phentsize != 56 or self.shentsize != 64:
            raise ValueError(f"{path}: unexpected ELF table entry size")
        self.program_headers = [
            struct.unpack_from("<IIQQQQQQ", self.data, self.phoff + i * self.phentsize)
            for i in range(self.phnum)
        ]
        self.section_headers = [
            struct.unpack_from("<IIQQQQIIQQ", self.data, self.shoff + i * self.shentsize)
            for i in range(self.shnum)
        ]
        shstr = self.section_headers[self.shstrndx]
        self.shstr = self.data[shstr[4]:shstr[4] + shstr[5]]

    @staticmethod
    def _cstring(table: bytes, offset: int) -> str:
        end = table.find(b"\0", offset)
        if end < 0:
            raise ValueError("unterminated ELF string")
        return table[offset:end].decode("ascii")

    def section(self, name: str) -> tuple[int, ...] | None:
        for section in self.section_headers:
            if self._cstring(self.shstr, section[0]) == name:
                return section
        return None

    def symbols(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for section in self.section_headers:
            if section[1] != 2:  # SHT_SYMTAB
                continue
            strings = self.section_headers[section[6]]
            string_table = self.data[strings[4]:strings[4] + strings[5]]
            if section[9] != 24 or section[5] % section[9]:
                raise ValueError(f"{self.path}: malformed symbol table")
            for offset in range(section[4], section[4] + section[5], section[9]):
                st_name, _info, _other, _shndx, st_value, _size = struct.unpack_from(
                    "<IBBHQQ", self.data, offset
                )
                if st_name:
                    result[self._cstring(string_table, st_name)] = st_value
        return result

    def bytes_at_vaddr(self, start: int, end: int) -> bytes:
        if end < start:
            raise ValueError("reversed ELF virtual-address range")
        for header in self.program_headers:
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = header
            if p_type == PT_LOAD and p_vaddr <= start and end <= p_vaddr + p_filesz:
                offset = p_offset + start - p_vaddr
                return self.data[offset:offset + end - start]
        raise ValueError(f"{self.path}: virtual-address range is not file-backed")

    def has_needed_library(self) -> bool:
        dynamic = self.section(".dynamic")
        if dynamic is None:
            return False
        if dynamic[9] != 16 or dynamic[5] % 16:
            raise ValueError(f"{self.path}: malformed dynamic section")
        for offset in range(dynamic[4], dynamic[4] + dynamic[5], 16):
            tag, _value = struct.unpack_from("<QQ", self.data, offset)
            if tag == DT_NEEDED:
                return True
        return False

    def relocations(self) -> Iterable[tuple[int, int, int]]:
        for section in self.section_headers:
            if section[1] != 4:  # SHT_RELA
                continue
            if section[9] != 24 or section[5] % 24:
                raise ValueError(f"{self.path}: malformed RELA section")
            for offset in range(section[4], section[4] + section[5], 24):
                target, info, addend = struct.unpack_from("<QQq", self.data, offset)
                yield target, info & 0xFFFFFFFF, addend

    def relocation_targets(self) -> Iterable[int]:
        for target, _relocation_type, _addend in self.relocations():
            yield target


def round_up(value: int, alignment: int = PAGE_SIZE) -> int:
    return (value + alignment - 1) & -alignment


def ta_signed_header_measurement(ta_path: Path, ta_elf: bytes) -> bytes:
    encoded = ta_path.read_bytes()
    if len(encoded) < 20:
        raise ValueError("signed TA is shorter than its fixed header")
    magic, image_type, image_size, _algorithm, hash_size, signature_size = struct.unpack_from(
        "<IIIIHH", encoded, 0
    )
    if magic != SHDR_MAGIC or image_type != 1 or hash_size != 32:
        raise ValueError("signed TA header profile mismatch")
    tail_offset = 20 + hash_size + signature_size
    tail = encoded[tail_offset:]
    if len(tail) != 20 + image_size:
        raise ValueError("signed TA bootstrap/image length mismatch")
    if tail[:16] != LEASE_EXECUTION_TA_UUID or tail[16:20] != b"\0" * 4:
        raise ValueError("signed TA bootstrap identity/version mismatch")
    if tail[20:] != ta_elf:
        raise ValueError("signed TA payload does not equal the frozen stripped ELF")
    stored = encoded[20:52]
    recomputed = sha256(encoded[:20] + tail)
    if stored != recomputed:
        raise ValueError("signed TA authenticated image tag mismatch")
    return stored


def ta_runtime_measurement(elf: Elf64) -> bytes:
    if elf.has_needed_library():
        raise ValueError("TA runtime derivation refuses dynamic library dependencies")
    readonly_ranges: list[tuple[int, int]] = []
    if len(elf.data) < PAGE_SIZE:
        raise ValueError("TA ELF is shorter than ldelf's initial header mapping")
    # ldelf init_elf() retains its initial read-only, one-page ELF-header
    # mapping after the main image has loaded. The Attestation PTA measures
    # that vm_region in addition to the non-writable PT_LOAD mappings.
    regions: list[bytes] = [elf.data[:PAGE_SIZE]]
    for header in elf.program_headers:
        p_type, flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = header
        if p_type != PT_LOAD or flags & PF_W:
            continue
        if p_filesz != p_memsz:
            raise ValueError("read-only TA segment has unequal file/memory size")
        region = elf.data[p_offset:p_offset + p_filesz]
        region += b"\0" * (round_up(len(region)) - len(region))
        regions.append(region)
        readonly_ranges.append((p_vaddr, p_vaddr + p_memsz))
    if len(regions) == 1:
        raise ValueError("TA has no read-only load region")
    for target in elf.relocation_targets():
        if any(start <= target < end for start, end in readonly_ranges):
            raise ValueError("TA has a relocation that mutates a measured read-only region")
    # Mirrors compare_regions() in the Attestation PTA.
    regions.sort(key=lambda region: (len(region), region))
    return sha256(b"".join(regions))


def parse_tzdram_base(bct_path: Path, bct_misc_path: Path) -> int:
    include_name = bct_path.name
    misc = bct_misc_path.read_text(encoding="utf-8")
    if f'#include "{include_name}"' not in misc:
        raise ValueError("active MB1 BCT does not include the pinned TZDRAM override")
    source = bct_path.read_text(encoding="utf-8")
    blocks = re.findall(
        r"aux_info@CARVEOUT_TZDRAM\s*\{(?P<body>.*?)\};", source, re.DOTALL
    )
    if len(blocks) != 1:
        raise ValueError("expected exactly one TZDRAM override in pinned MB1 BCT")
    match = re.search(
        r"pref_base\s*=\s*<\s*0x0\s+(0x[0-9a-fA-F]+)\s*>\s*;", blocks[0]
    )
    if not match:
        raise ValueError("pinned MB1 BCT has no 32-bit TZDRAM preferred base")
    return int(match.group(1), 16)


def parse_bl31_reserved_size(tegra_def_path: Path, platform_def_path: Path) -> int:
    tegra_def = tegra_def_path.read_text(encoding="utf-8")
    match = re.search(
        r"^#define\s+BL31_SIZE\s+U\((0x[0-9a-fA-F]+)\)\s*$",
        tegra_def,
        re.MULTILINE,
    )
    if not match:
        raise ValueError("pinned T234 definition has no unambiguous BL31_SIZE")
    platform_def = platform_def_path.read_text(encoding="utf-8")
    if not re.search(
        r"^#define\s+BL32_BASE\s+\(PLAT_BL31_BASE\s*\+\s*BL31_SIZE\)\s*$",
        platform_def,
        re.MULTILINE,
    ):
        raise ValueError("pinned NVIDIA platform does not place BL32 after BL31_SIZE")
    return int(match.group(1), 16)


def tee_runtime_measurement(
    elf: Elf64,
    tee_raw_path: Path,
    conf_path: Path,
    tzdram_base: int,
    bl31_reserved_size: int,
) -> bytes:
    conf = conf_path.read_text(encoding="utf-8")
    required_conf = (
        "CFG_WITH_PAGER=n",
        "CFG_CORE_ASLR=n",
        "CFG_CORE_PHYS_RELOCATABLE=y",
    )
    if any(setting not in conf for setting in required_conf):
        raise ValueError(
            "TEE policy derivation requires the frozen non-pager/non-ASLR/"
            "physically-relocatable profile"
        )
    symbols = elf.symbols()
    required = [
        "__text_start",
        "__text_data_start",
        "__text_data_end",
        "__text_end",
        "__rodata_start",
        "__rodata_end",
    ]
    missing = [name for name in required if name not in symbols]
    if missing:
        raise ValueError(f"TEE ELF is missing measurement symbols: {', '.join(missing)}")
    ranges = [
        (symbols["__text_start"], symbols["__text_data_start"]),
        (symbols["__text_data_end"], symbols["__text_end"]),
        (symbols["__rodata_start"], symbols["__rodata_end"]),
    ]
    linked_base = symbols["__text_start"]
    conf_link = re.search(r"^CFG_TZDRAM_START=(0x[0-9a-fA-F]+)$", conf, re.MULTILINE)
    if not conf_link or int(conf_link.group(1), 16) != linked_base:
        raise ValueError("TEE ELF link base does not match frozen CFG_TZDRAM_START")
    raw = bytearray(tee_raw_path.read_bytes())
    for start, end in ranges:
        raw_start = start - linked_base
        raw_end = end - linked_base
        if raw_start < 0 or raw_end > len(raw):
            raise ValueError("TEE measurement range is outside tee-raw.bin")
        if raw[raw_start:raw_end] != elf.bytes_at_vaddr(start, end):
            raise ValueError("tee-raw.bin does not match TEE ELF measurement bytes")

    physical_load = tzdram_base + bl31_reserved_size
    relocation_delta = (physical_load - linked_base) & 0xFFFFFFFFFFFFFFFF
    relocation_count = 0
    for target, relocation_type, addend in elf.relocations():
        if relocation_type != R_AARCH64_RELATIVE:
            raise ValueError(f"TEE ELF has unsupported relocation type {relocation_type:#x}")
        offset = target - linked_base
        if offset < 0 or offset + 8 > len(raw):
            raise ValueError("TEE relocation target is outside tee-raw.bin")
        initial = struct.unpack_from("<Q", raw, offset)[0]
        if initial != addend & 0xFFFFFFFFFFFFFFFF:
            raise ValueError("tee-raw.bin relocation addend differs from TEE ELF")
        struct.pack_into(
            "<Q", raw, offset, (initial + relocation_delta) & 0xFFFFFFFFFFFFFFFF
        )
        relocation_count += 1
    if not relocation_count:
        raise ValueError("physically relocatable TEE ELF has no relocations")

    return sha256(
        b"".join(raw[start - linked_base:end - linked_base] for start, end in ranges)
    )


def write_exclusive(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, mode)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ta", type=Path, required=True)
    parser.add_argument("--ta-elf", type=Path, required=True)
    parser.add_argument("--tee-elf", type=Path, required=True)
    parser.add_argument("--tee-raw", type=Path, required=True)
    parser.add_argument("--optee-conf", type=Path, required=True)
    parser.add_argument("--tzdram-bct", type=Path, required=True)
    parser.add_argument("--bct-misc", type=Path, required=True)
    parser.add_argument("--atf-tegra-def", type=Path, required=True)
    parser.add_argument("--atf-platform-def", type=Path, required=True)
    parser.add_argument("--receipt-public-key-sha256", required=True)
    parser.add_argument("--expect-ta-sha256", required=True)
    parser.add_argument("--expect-ta-elf-sha256", required=True)
    parser.add_argument("--expect-tee-elf-sha256", required=True)
    parser.add_argument("--expect-tee-raw-sha256", required=True)
    parser.add_argument("--expect-optee-conf-sha256", required=True)
    parser.add_argument("--expect-tzdram-bct-sha256", required=True)
    parser.add_argument("--expect-bct-misc-sha256", required=True)
    parser.add_argument("--expect-atf-tegra-def-sha256", required=True)
    parser.add_argument("--expect-atf-platform-def-sha256", required=True)
    parser.add_argument("--output-policy", type=Path, required=True)
    parser.add_argument("--output-provenance", type=Path, required=True)
    args = parser.parse_args()

    for path, expected, label in [
        (args.ta, args.expect_ta_sha256, "signed TA"),
        (args.ta_elf, args.expect_ta_elf_sha256, "stripped TA ELF"),
        (args.tee_elf, args.expect_tee_elf_sha256, "TEE ELF"),
        (args.tee_raw, args.expect_tee_raw_sha256, "TEE raw image"),
        (args.optee_conf, args.expect_optee_conf_sha256, "OP-TEE config"),
        (args.tzdram_bct, args.expect_tzdram_bct_sha256, "TZDRAM BCT override"),
        (args.bct_misc, args.expect_bct_misc_sha256, "active MB1 BCT"),
        (args.atf_tegra_def, args.expect_atf_tegra_def_sha256, "T234 ATF definition"),
        (
            args.atf_platform_def,
            args.expect_atf_platform_def_sha256,
            "NVIDIA ATF platform definition",
        ),
    ]:
        require_hash(path, expected, label)
    if len(args.receipt_public_key_sha256) != 64 or any(
        c not in "0123456789abcdef" for c in args.receipt_public_key_sha256
    ):
        raise ValueError("receipt public-key SHA-256 must be 32-byte lowercase hex")

    ta_elf_bytes = args.ta_elf.read_bytes()
    ta_elf = Elf64(args.ta_elf)
    tee_elf = Elf64(args.tee_elf)
    tzdram_base = parse_tzdram_base(args.tzdram_bct, args.bct_misc)
    bl31_reserved_size = parse_bl31_reserved_size(
        args.atf_tegra_def, args.atf_platform_def
    )
    policy = {
        "schema_version": "lab_oem_enrollment_policy/v1",
        "receipt_public_key_sha256": args.receipt_public_key_sha256,
        "ta_shdr_measurement": ta_signed_header_measurement(args.ta, ta_elf_bytes).hex(),
        "ta_runtime_measurement": ta_runtime_measurement(ta_elf).hex(),
        "tee_runtime_measurement": tee_runtime_measurement(
            tee_elf,
            args.tee_raw,
            args.optee_conf,
            tzdram_base,
            bl31_reserved_size,
        ).hex(),
    }
    policy_encoded = (json.dumps(policy, indent=2) + "\n").encode()
    provenance = {
        "schema_version": "lab_oem_enrollment_policy_provenance/v1",
        "derivation_source_sha256": file_sha256(Path(__file__)),
        "inputs": {
            "signed_ta_sha256": args.expect_ta_sha256,
            "stripped_ta_elf_sha256": args.expect_ta_elf_sha256,
            "tee_elf_sha256": args.expect_tee_elf_sha256,
            "tee_raw_sha256": args.expect_tee_raw_sha256,
            "optee_conf_sha256": args.expect_optee_conf_sha256,
            "tzdram_bct_sha256": args.expect_tzdram_bct_sha256,
            "bct_misc_sha256": args.expect_bct_misc_sha256,
            "atf_tegra_def_sha256": args.expect_atf_tegra_def_sha256,
            "atf_platform_def_sha256": args.expect_atf_platform_def_sha256,
        },
        "runtime_layout": {
            "tzdram_base": f"0x{tzdram_base:x}",
            "bl31_reserved_size": f"0x{bl31_reserved_size:x}",
            "tee_physical_load_address": f"0x{tzdram_base + bl31_reserved_size:x}",
        },
        "policy_sha256": hashlib.sha256(policy_encoded).hexdigest(),
        "independence_rule": "derived from frozen build artifacts; never from enrollment evidence",
    }
    provenance_encoded = (json.dumps(provenance, indent=2) + "\n").encode()
    write_exclusive(args.output_policy, policy_encoded, 0o644)
    write_exclusive(args.output_provenance, provenance_encoded, 0o600)
    print("LAB_OEM_ENROLLMENT_POLICY_CANDIDATE_READY")
    print(f"POLICY_SHA256={hashlib.sha256(policy_encoded).hexdigest()}")
    print(f"PROVENANCE_SHA256={hashlib.sha256(provenance_encoded).hexdigest()}")
    print("MEASUREMENT_VALUES_LOGGED=false")


if __name__ == "__main__":
    main()

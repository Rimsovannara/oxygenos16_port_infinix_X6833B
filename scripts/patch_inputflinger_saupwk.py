#!/usr/bin/env python3
"""Patch OxygenOS 15 lib_inputflingerEx.so to stop 5-15s Power button InputReader hangs.

Root cause proven by live system_server_pre_watchdog dump on Infinix Note 30 (X6833B):
  Every physical Power button event inside InputReader::processEventsLocked() invokes:
    KeyboardInputMapper::processKey()
      -> /system_ext/lib64/lib_inputflingerEx.so: android::saupwkProcessKey(int, bool)
        -> android::getStatbilityHalService()
          -> AServiceManager_getService("vendor.oplus.hardware.stability.oplus_project.IOplusProject/default")
  Because X6833B's stock Infinix vendor does not implement OPlus's IOplusProject HAL,
  AServiceManager_getService() sleeps in usleep() for 5-15 seconds while holding InputReader's
  global mutex — freezing physical Power button presses, blocking android.display, and tripping
  Watchdog's InputManagerService monitor!

Fix:
  Both void android::saupwkProcessKey(int, bool) (_ZN7android16saupwkProcessKeyEib) and
  void android::saupwkIMInit() (_ZN7android12saupwkIMInitEv) return void. Patching the first
  AArch64 instruction of each function to RET (0xd65f03c0) turns both into zero-latency no-ops.
"""

from __future__ import annotations

import struct
from pathlib import Path

AARCH64_RET = 0xD65F03C0
TARGET_SYMBOLS = (
    "_ZN7android16saupwkProcessKeyEib",
    "_ZN7android12saupwkIMInitEv",
)


def _vaddr_to_file_offset(data: bytes, vaddr: int) -> int:
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == 1 and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    raise RuntimeError(f"Could not map vaddr 0x{vaddr:x} into any PT_LOAD segment")


def _find_dynsym_functions(data: bytes, targets: tuple[str, ...]) -> dict[str, tuple[int, int]]:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise RuntimeError("Expected 64-bit little-endian ELF (AArch64)")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise RuntimeError(f"Expected EM_AARCH64 (183), got e_machine={e_machine}")

    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[secs[e_shstrndx][4] : secs[e_shstrndx][4] + secs[e_shstrndx][5]]

    def sname(idx: int) -> str:
        end = shstr.find(b"\x00", idx)
        return shstr[idx:end].decode("utf-8", errors="replace")

    found: dict[str, tuple[int, int]] = {}
    want = set(targets)
    for s in secs:
        if sname(s[0]) not in (".dynsym", ".symtab"):
            continue
        strsec = secs[s[6]]
        stab = data[strsec[4] : strsec[4] + strsec[5]]
        for off in range(s[4], s[4] + s[5], 24):
            st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, off)
            if st_shndx == 0 or st_val == 0:
                continue
            if (st_info & 0xF) != 2:  # STT_FUNC
                continue
            end = stab.find(b"\x00", st_name)
            nm = stab[st_name:end].decode("utf-8", errors="replace")
            if nm in want and nm not in found:
                found[nm] = (_vaddr_to_file_offset(data, st_val), st_size)
    return found


def patch_inputflinger_ex(lib_path: Path) -> list[str]:
    """Patch saupwkProcessKey and saupwkIMInit in lib_inputflingerEx.so to return immediately."""
    if not lib_path.is_file():
        raise FileNotFoundError(f"Missing lib_inputflingerEx.so: {lib_path}")

    raw = bytearray(lib_path.read_bytes())
    funcs = _find_dynsym_functions(bytes(raw), TARGET_SYMBOLS)
    if "_ZN7android16saupwkProcessKeyEib" not in funcs:
        raise RuntimeError(f"Required symbol _ZN7android16saupwkProcessKeyEib not found in {lib_path}")

    patched: list[str] = []
    for sym in TARGET_SYMBOLS:
        if sym not in funcs:
            continue
        file_off, sz = funcs[sym]
        if sz < 4 or file_off + 4 > len(raw):
            raise RuntimeError(f"Invalid function bounds for {sym}: off=0x{file_off:x} sz=0x{sz:x}")
        cur_insn = struct.unpack_from("<I", raw, file_off)[0]
        if cur_insn != AARCH64_RET:
            struct.pack_into("<I", raw, file_off, AARCH64_RET)
            patched.append(f"{sym}@0x{file_off:x}")

    if patched:
        lib_path.write_bytes(bytes(raw))
    return patched


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("lib_path", type=Path)
    ns = ap.parse_args()
    res = patch_inputflinger_ex(ns.lib_path)
    print(f"[patch_inputflinger_saupwk] Patched: {res}")

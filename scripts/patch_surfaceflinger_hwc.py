#!/usr/bin/env python3
"""Patch Android 17 libsurfaceflinger.so for Android 12 HWC 2.3 compatibility.

Android 17 SurfaceFlinger queries HidlComposer::getDisplayConnectionType() via
HWC2::Display::getConnectionType() on Android 12 HWC 2.3 vendors where
mClient_2_4 is null. Returning V2_4::Error::UNSUPPORTED (8) causes SurfaceFlinger's
real-time compositor thread to log ALOGE ~4-5 times per frame (400-600x/sec)
and burn continuous CPU + logd bandwidth.

This patches HidlComposer::getDisplayConnectionType(Display, DisplayConnectionType*)
with a 5-instruction BTI-safe AArch64 sequence that stores DisplayConnectionType::INTERNAL (0)
into *outType (if non-null) and returns V2_4::Error::NONE (0), allowing
HWC2::Display::getConnectionType() to cache Internal once and eliminate all
per-frame error logging and fallback overhead.
"""

import argparse
import hashlib
import struct
from pathlib import Path

TARGET_SYM = (
    "_ZN7android4Hwc212HidlComposer24getDisplayConnectionTypeE"
    "mPNS_8hardware8graphics8composer4V2_415IComposerClient21DisplayConnectionTypeE"
)

# BTI-safe AArch64 sequence (20 bytes):
#   0x00: bti c           ; BTI indirect-branch landing pad (vtable call target)
#   0x04: cbz x2, +8      ; if (outType == nullptr) skip store
#   0x08: str wzr, [x2]   ; *outType = IComposerClient::DisplayConnectionType::INTERNAL (0)
#   0x0c: mov w0, wzr     ; return V2_4::Error::NONE (0)
#   0x10: ret
PATCH_BYTES = struct.pack(
    "<5I",
    0xD503245F,
    0xB4000042,
    0xB900005F,
    0x2A1F03E0,
    0xD65F03C0,
)


def find_symbol_file_offset(data: bytes, symbol_name: str) -> tuple[int, int] | None:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Expected 64-bit little-endian ELF")
    e_machine, = struct.unpack_from("<H", data, 18)
    if e_machine != 183:
        raise ValueError(f"Expected AArch64 ELF (e_machine=183), got {e_machine}")

    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)

    loads: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        p_type, _, p_off, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_off, p_filesz))

    def vaddr_to_foff(vaddr: int) -> int:
        for va, fo, fsz in loads:
            if va <= vaddr < va + fsz:
                return fo + (vaddr - va)
        raise ValueError(f"Virtual address 0x{vaddr:x} not inside any PT_LOAD segment")

    shs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = shs[e_shstrndx][4]

    def read_cstr(off: int) -> str:
        end = data.index(b"\x00", off)
        return data[off:end].decode("utf-8", "replace")

    sections = {read_cstr(shstr_off + sh[0]): sh for sh in shs}
    for sym_sec, str_sec in ((".dynsym", ".dynstr"), (".symtab", ".strtab")):
        if sym_sec not in sections or str_sec not in sections:
            continue
        _, _, _, _, soff, ssz, _, _, _, entsz = sections[sym_sec]
        str_off = sections[str_sec][4]
        for off in range(soff, soff + ssz, entsz):
            st_name, _, _, _, st_val, st_size = struct.unpack_from("<IBBHQQ", data, off)
            if read_cstr(str_off + st_name) == symbol_name and st_val != 0:
                return vaddr_to_foff(st_val), st_size
    return None


def patch_surfaceflinger(lib_path: Path) -> bool:
    raw = bytearray(lib_path.read_bytes())
    loc = find_symbol_file_offset(bytes(raw), TARGET_SYM)
    if loc is None:
        return False
    foff, st_size = loc
    if st_size < len(PATCH_BYTES):
        raise RuntimeError(f"{TARGET_SYM} too small ({st_size} B < {len(PATCH_BYTES)} B)")

    if raw[foff : foff + len(PATCH_BYTES)] == PATCH_BYTES:
        print(f"[patch_surfaceflinger_hwc] Already patched: {lib_path} @ 0x{foff:x}", flush=True)
        return True

    raw[foff : foff + len(PATCH_BYTES)] = PATCH_BYTES
    lib_path.write_bytes(bytes(raw))
    sha = hashlib.sha256(raw).hexdigest()
    print(
        f"[patch_surfaceflinger_hwc] Patched {TARGET_SYM} in {lib_path} "
        f"@ file_off=0x{foff:x} ({st_size} B) -> SHA-256={sha}",
        flush=True,
    )
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("libsurfaceflinger", type=Path)
    args = ap.parse_args()
    if not patch_surfaceflinger(args.libsurfaceflinger):
        raise SystemExit(f"Symbol {TARGET_SYM} not found in {args.libsurfaceflinger}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Patch Android 17 AArch64 and ARM32/Thumb-2 libutils.so to avoid epoll_pwait2 (Linux 5.11+).

On Linux 5.10 GKI kernels (such as Infinix Note 30 X6833B 5.10.209), epoll_pwait2()
returns -ENOSYS ("Function not implemented"), causing RenderThread / system_server /
Provision / apps to abort with "RenderThread Looper POLL_ERROR!".

This script patches BOTH 64-bit (AArch64) and 32-bit (ARM/Thumb-2) libutils.so:
  - android::Looper::pollOnceNs(timespec, int*, int*, void**)
      -> converts timespec to ceiling timeoutMillis and delegates to Looper::pollOnce(...)
  - android::Looper::pollInnerNs(timespec)
      -> converts timespec to ceiling timeoutMillis and tail-calls Looper::pollInner(...)
"""

import struct
import sys
from pathlib import Path

SYM_POLL_ONCE_NS = "_ZN7android6Looper10pollOnceNsE8timespecPiS2_PPv"
SYM_POLL_ONCE = "_ZN7android6Looper8pollOnceEiPiS1_PPv"
SYM_POLL_INNER_NS = "_ZN7android6Looper11pollInnerNsE8timespec"
SYM_POLL_INNER = "_ZN7android6Looper9pollInnerEi"


def vaddr_to_foff(vaddr: int, loads: list[tuple[int, int, int]]) -> int:
    for pv, po, psz in loads:
        if pv <= vaddr < pv + psz:
            return po + (vaddr - pv)
    raise ValueError(f"vaddr {hex(vaddr)} not in any PT_LOAD segment")


# ---------------------------------------------------------------------------
# ELF64 (AArch64)
# ---------------------------------------------------------------------------

def parse_elf64_symbols(data: bytes) -> tuple[dict[str, tuple[int, int]], list[tuple[int, int, int]]]:
    e_machine = struct.unpack_from("<H", data, 18)[0]
    assert e_machine == 183, f"Not AArch64 ELF (e_machine={e_machine})"
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from("<HHHHH", data, 54)

    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))

    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]

    syms: dict[str, tuple[int, int]] = {}
    for _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize in shdrs:
        if sh_type in (2, 11) and sh_entsize > 0:
            str_off, str_sz = shdrs[sh_link][4], shdrs[sh_link][5]
            strtab = data[str_off : str_off + str_sz]
            for j in range(sh_size // sh_entsize):
                soff = sh_offset + j * sh_entsize
                st_name, _, _, _, st_value, st_size = struct.unpack_from("<IBBHQQ", data, soff)
                if st_value != 0 and st_name < len(strtab):
                    end = strtab.find(b"\x00", st_name)
                    name = strtab[st_name:end].decode("utf-8", "replace")
                    syms[name] = (st_value, st_size)
    return syms, loads


def enc_aarch64_b(src_va: int, dst_va: int) -> int:
    delta = dst_va - src_va
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27), f"AArch64 branch out of range: {delta}"
    return 0x14000000 | ((delta >> 2) & 0x03FFFFFF)


def build_aarch64_trampoline(src_va: int, dst_va: int, shift_out_args: bool) -> bytes:
    """Build BTI-safe AArch64 trampoline converting (x1=tv_sec, x2=tv_nsec) -> w1=timeoutMillis."""
    insns = [
        0xD503245F,  # +0x00 bti c
        0xAA020028,  # +0x04 orr x8, x1, x2
        0xB7F80188,  # +0x08 tbnz x8, #63, +0x30 -> +0x38 (.neg)
        0xD2884809,  # +0x0c movz x9, #0x4240
        0xF2A001E9,  # +0x10 movk x9, #0x000f, lsl #16 (1_000_000)
        0xEB09003F,  # +0x14 cmp x1, x9
        0x5400014A,  # +0x18 b.ge +0x28 -> +0x40 (.max)
        0xD2807D0A,  # +0x1c movz x10, #1000
        0x9B0A7C21,  # +0x20 mul x1, x1, x10
        0xD100052B,  # +0x24 sub x11, x9, #1 (999_999)
        0x8B0B0042,  # +0x28 add x2, x2, x11
        0x9AC90842,  # +0x2c udiv x2, x2, x9
        0x8B020021,  # +0x30 add x1, x1, x2
        0x14000005,  # +0x34 b +0x14 -> +0x48 (.tail)
        0x12800001,  # +0x38 movn w1, #0  (w1 = -1)
        0x14000003,  # +0x3c b +0x0c -> +0x48 (.tail)
        0x12B00001,  # +0x40 movn w1, #0x8000, lsl #16 (w1 = 0x7fffffff)
        0xD503201F,  # +0x44 nop
    ]
    if shift_out_args:
        insns.extend([
            0xAA0303E2,  # mov x2, x3
            0xAA0403E3,  # mov x3, x4
            0xAA0503E4,  # mov x4, x5
        ])
    branch_va = src_va + len(insns) * 4
    insns.append(enc_aarch64_b(branch_va, dst_va))
    return b"".join(struct.pack("<I", w) for w in insns)


# ---------------------------------------------------------------------------
# ELF32 (ARM32 / Thumb-2)
# ---------------------------------------------------------------------------

def parse_elf32_symbols(data: bytes) -> tuple[dict[str, tuple[int, int]], list[tuple[int, int, int]]]:
    e_machine = struct.unpack_from("<H", data, 18)[0]
    assert e_machine == 40, f"Not ARM32 ELF (e_machine={e_machine})"
    e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
    e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from("<HHHHH", data, 42)

    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, _, p_filesz, _, _, _ = struct.unpack_from("<IIIIIIII", data, off)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))

    shdrs = [
        struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]

    syms: dict[str, tuple[int, int]] = {}
    for _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize in shdrs:
        if sh_type in (2, 11) and sh_entsize > 0:
            str_off, str_sz = shdrs[sh_link][4], shdrs[sh_link][5]
            strtab = data[str_off : str_off + str_sz]
            for j in range(sh_size // sh_entsize):
                soff = sh_offset + j * sh_entsize
                st_name, st_value, st_size, _, _, _ = struct.unpack_from("<IIIBBH", data, soff)
                if st_value != 0 and st_name < len(strtab):
                    end = strtab.find(b"\x00", st_name)
                    name = strtab[st_name:end].decode("utf-8", "replace")
                    syms[name] = (st_value, st_size)
    return syms, loads


def _t32(hw1: int, hw2: int) -> bytes:
    return struct.pack("<HH", hw1, hw2)


def _enc_t2_branch(src_va: int, dst_va: int, link: bool) -> bytes:
    delta = dst_va - (src_va + 4)
    assert delta % 2 == 0 and -(1 << 24) <= delta < (1 << 24), f"Thumb-2 branch out of range: {delta}"
    s = (delta >> 24) & 1
    i1 = (delta >> 23) & 1
    i2 = (delta >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (delta >> 12) & 0x3FF
    imm11 = (delta >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return _t32(hw1, hw2)


def _enc_t2_movw(rd: int, imm16: int) -> bytes:
    hw1 = 0xF240 | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 0xF)
    hw2 = (((imm16 >> 8) & 0x7) << 12) | (rd << 8) | (imm16 & 0xFF)
    return _t32(hw1, hw2)


def _enc_t2_movt(rd: int, imm16: int) -> bytes:
    hw1 = 0xF2C0 | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 0xF)
    hw2 = (((imm16 >> 8) & 0x7) << 12) | (rd << 8) | (imm16 & 0xFF)
    return _t32(hw1, hw2)


def _enc_t1_bcond(cond: int, src_off: int, dst_off: int) -> bytes:
    delta = dst_off - (src_off + 4)
    assert delta % 2 == 0 and -256 <= delta <= 254
    return struct.pack("<H", 0xD000 | (cond << 8) | ((delta >> 1) & 0xFF))


def _enc_t1_b(src_off: int, dst_off: int) -> bytes:
    delta = dst_off - (src_off + 4)
    assert delta % 2 == 0 and -2048 <= delta <= 2046
    return struct.pack("<H", 0xE000 | ((delta >> 1) & 0x7FF))


def build_thumb2_poll_inner_ns(src_va: int, dst_va: int) -> bytes:
    """Thumb-2 tail-call trampoline: (r0=this, r1=tv_sec, r2=tv_nsec) -> pollInner(this, ms)."""
    out = bytearray()
    out += _t32(0xEA41, 0x0302)        # +0x00 orr.w r3, r1, r2
    out += struct.pack("<H", 0x2B00)   # +0x04 cmp r3, #0
    out += _enc_t1_bcond(0xB, 0x06, 0x34)  # +0x06 blt .neg
    out += _enc_t2_movw(3, 0x4240)     # +0x08 movw r3, #0x4240
    out += _enc_t2_movt(3, 0x000F)     # +0x0c movt r3, #0x000f (1_000_000)
    out += struct.pack("<H", 0x4299)   # +0x10 cmp r1, r3
    out += _enc_t1_bcond(0xA, 0x12, 0x3C)  # +0x12 bge .max
    out += _enc_t2_movw(12, 1000)      # +0x14 movw ip, #1000
    out += _t32(0xFB01, 0xF10C)        # +0x18 mul r1, r1, ip
    out += struct.pack("<H", 0x3B01)   # +0x1c subs r3, #1 (999_999)
    out += struct.pack("<H", 0x18D2)   # +0x1e adds r2, r2, r3
    out += _enc_t2_movw(3, 0xDE83)     # +0x20 movw r3, #0xde83 (magic 0x431bde83 = 2^50 / 1e6)
    out += _enc_t2_movt(3, 0x431B)     # +0x24 movt r3, #0x431b
    out += _t32(0xFBA2, 0x3C03)        # +0x28 umull r3, ip, r2, r3
    out += _t32(0xEB01, 0x419C)        # +0x2c add.w r1, r1, ip, lsr #18
    out += _enc_t2_branch(src_va + len(out), dst_va, link=False)  # +0x30 b.w pollInner
    out += _t32(0xF04F, 0x31FF)        # +0x34 mov.w r1, #-1
    out += _enc_t2_branch(src_va + len(out), dst_va, link=False)  # +0x38 b.w pollInner
    out += _t32(0xF06F, 0x4100)        # +0x3c mvn.w r1, #0x80000000 (INT_MAX)
    out += _enc_t2_branch(src_va + len(out), dst_va, link=False)  # +0x40 b.w pollInner
    return bytes(out)


def build_thumb2_poll_once_ns(src_va: int, dst_va: int) -> bytes:
    """Thumb-2 wrapper: (this, tv_sec, tv_nsec, outFd, [sp]=outEvents, [sp+4]=outData) -> pollOnce."""
    out = bytearray()
    out += struct.pack("<H", 0xB570)   # +0x00 push {r4, r5, r6, lr}
    out += struct.pack("<H", 0xB082)   # +0x02 sub sp, #8
    out += struct.pack("<H", 0x461C)   # +0x04 mov r4, r3 (outFd)
    out += struct.pack("<H", 0x9D06)   # +0x06 ldr r5, [sp, #0x18] (outEvents)
    out += struct.pack("<H", 0x9E07)   # +0x08 ldr r6, [sp, #0x1c] (outData)
    out += struct.pack("<H", 0x9600)   # +0x0a str r6, [sp, #0]
    out += _t32(0xEA41, 0x0302)        # +0x0c orr.w r3, r1, r2
    out += struct.pack("<H", 0x2B00)   # +0x10 cmp r3, #0
    out += _enc_t1_bcond(0xB, 0x12, 0x3E)  # +0x12 blt .neg
    out += _enc_t2_movw(3, 0x4240)     # +0x14 movw r3, #0x4240
    out += _enc_t2_movt(3, 0x000F)     # +0x18 movt r3, #0x000f
    out += struct.pack("<H", 0x4299)   # +0x1c cmp r1, r3
    out += _enc_t1_bcond(0xA, 0x1E, 0x44)  # +0x1e bge .max
    out += _enc_t2_movw(12, 1000)      # +0x20 movw ip, #1000
    out += _t32(0xFB01, 0xF10C)        # +0x24 mul r1, r1, ip
    out += struct.pack("<H", 0x3B01)   # +0x28 subs r3, #1
    out += struct.pack("<H", 0x18D2)   # +0x2a adds r2, r2, r3
    out += _enc_t2_movw(3, 0xDE83)     # +0x2c movw r3, #0xde83
    out += _enc_t2_movt(3, 0x431B)     # +0x30 movt r3, #0x431b
    out += _t32(0xFBA2, 0x3C03)        # +0x34 umull r3, ip, r2, r3
    out += _t32(0xEB01, 0x419C)        # +0x38 add.w r1, r1, ip, lsr #18
    out += _enc_t1_b(0x3C, 0x48)       # +0x3c b .call
    out += _t32(0xF04F, 0x31FF)        # +0x3e mov.w r1, #-1
    out += _enc_t1_b(0x42, 0x48)       # +0x42 b .call
    out += _t32(0xF06F, 0x4100)        # +0x44 mvn.w r1, #0x80000000
    out += struct.pack("<H", 0x4622)   # +0x48 mov r2, r4
    out += struct.pack("<H", 0x462B)   # +0x4a mov r3, r5
    out += _enc_t2_branch(src_va + len(out), dst_va, link=True)   # +0x4c bl pollOnce
    out += struct.pack("<H", 0xB002)   # +0x50 add sp, #8
    out += struct.pack("<H", 0xBD70)   # +0x52 pop {r4, r5, r6, pc}
    return bytes(out)


def patch_libutils(path: Path, out_path: Path | None = None) -> bool:
    data = bytearray(path.read_bytes())
    assert data[:4] == b"\x7fELF" and data[5] == 1, f"{path}: not little-endian ELF"
    elf_class = data[4]

    if elf_class == 2:
        syms, loads = parse_elf64_symbols(bytes(data))
        if SYM_POLL_ONCE_NS not in syms or SYM_POLL_ONCE not in syms:
            print(f"[patch_libutils] {path} (ELF64) does not export pollOnceNs; skipping")
            return False
        targets = [(SYM_POLL_ONCE_NS, SYM_POLL_ONCE, True)]
        if SYM_POLL_INNER_NS in syms and SYM_POLL_INNER in syms:
            targets.append((SYM_POLL_INNER_NS, SYM_POLL_INNER, False))
        for src_name, dst_name, shift in targets:
            src_va, src_sz = syms[src_name]
            dst_va, _ = syms[dst_name]
            code = build_aarch64_trampoline(src_va, dst_va, shift)
            assert len(code) <= src_sz, f"Trampoline ({len(code)} B) > {src_name} ({src_sz} B)"
            foff = vaddr_to_foff(src_va, loads)
            data[foff : foff + len(code)] = code
            print(f"[patch_libutils] AArch64 patched {src_name} @ va={hex(src_va)} -> {dst_name} @ {hex(dst_va)} ({len(code)} B)")

    elif elf_class == 1:
        syms, loads = parse_elf32_symbols(bytes(data))
        if SYM_POLL_ONCE_NS not in syms or SYM_POLL_ONCE not in syms:
            print(f"[patch_libutils] {path} (ELF32) does not export pollOnceNs; skipping")
            return False
        targets = [(SYM_POLL_ONCE_NS, SYM_POLL_ONCE, True)]
        if SYM_POLL_INNER_NS in syms and SYM_POLL_INNER in syms:
            targets.append((SYM_POLL_INNER_NS, SYM_POLL_INNER, False))
        for src_name, dst_name, is_once in targets:
            src_sym, src_sz = syms[src_name]
            dst_sym, _ = syms[dst_name]
            assert (src_sym & 1) == 1 and (dst_sym & 1) == 1, f"Expected Thumb symbols: {hex(src_sym)} -> {hex(dst_sym)}"
            src_va, dst_va = src_sym & ~1, dst_sym & ~1
            code = build_thumb2_poll_once_ns(src_va, dst_va) if is_once else build_thumb2_poll_inner_ns(src_va, dst_va)
            assert len(code) <= src_sz, f"Trampoline ({len(code)} B) > {src_name} ({src_sz} B)"
            foff = vaddr_to_foff(src_va, loads)
            data[foff : foff + len(code)] = code
            print(f"[patch_libutils] Thumb-2 patched {src_name} @ va={hex(src_va)} -> {dst_name} @ {hex(dst_va)} ({len(code)} B)")

    else:
        raise ValueError(f"{path}: unsupported ELF class {elf_class}")

    dest = out_path or path
    dest.write_bytes(data)
    return True


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(f"Usage: {sys.argv[0]} <libutils.so> [out_libutils.so]")
    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else src
    ok = patch_libutils(src, dst)
    sys.exit(0 if ok else 1)

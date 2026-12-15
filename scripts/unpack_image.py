#!/usr/bin/env python3
"""Universal Android partition image unpacker (Sparse / EROFS / EXT4) with full metadata.

Produces identical output layout regardless of whether the donor partition is EROFS or EXT4:
  - <out_dir>/<part>/
  - <out_dir>/config/<part>_fs_config
  - <out_dir>/config/<part>_file_contexts
  - <out_dir>/config/<part>_mount_point

So downstream porting scripts and mkfs.erofs work identically on any OEM donor image.
"""

import argparse
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
from pathlib import Path

SPARSE_MAGIC = 0xED26FF3A
EROFS_MAGIC = 0xE0F5E1E2
EXT4_MAGIC = 0xEF53


def detect_fs_type(img_path: Path) -> str:
    with img_path.open("rb") as f:
        head = f.read(2048)
    if len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == SPARSE_MAGIC:
        return "sparse"
    if len(head) >= 1028 and struct.unpack_from("<I", head, 1024)[0] == EROFS_MAGIC:
        return "erofs"
    if len(head) >= 1082 and struct.unpack_from("<H", head, 1080)[0] == EXT4_MAGIC:
        return "ext4"
    return "unknown"


def read_vfs_caps(path: Path) -> int:
    """Read Linux security.capability xattr (VFS cap v2/v3) into 64-bit permitted bitmask."""
    try:
        raw = os.getxattr(path, "security.capability", follow_symlinks=False)
    except OSError:
        return 0
    if len(raw) >= 20:
        perm0 = struct.unpack_from("<I", raw, 4)[0]
        perm1 = struct.unpack_from("<I", raw, 12)[0]
        return perm0 | (perm1 << 32)
    if len(raw) >= 12:
        return struct.unpack_from("<I", raw, 4)[0]
    return 0


def read_selinux_ctx(path: Path) -> str:
    try:
        raw = os.getxattr(path, "security.selinux", follow_symlinks=False)
        ctx = raw.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        if ctx:
            return ctx
    except OSError:
        pass
    return "u:object_r:system_file:s0"


def unpack_ext4(img_path: Path, part: str, out_dir: Path, owner_uid: int | None = None, owner_gid: int | None = None) -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        uid, gid = os.getuid(), os.getgid()
        subprocess.run(
            [
                "sudo",
                "python3",
                str(Path(__file__).resolve()),
                "--image", str(img_path),
                "--part", part,
                "--out-dir", str(out_dir),
                "--extract-erofs", "/bin/true",
                "--owner-uid", str(uid),
                "--owner-gid", str(gid),
            ],
            check=True,
        )
        return

    part_dir = out_dir / part
    cfg_dir = out_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    if part_dir.exists():
        shutil.rmtree(part_dir)
    part_dir.mkdir(parents=True, exist_ok=True)

    mount_point = "/" if part == "system" else f"/{part}"
    prefix = "" if part == "system" else f"/{part}"

    with tempfile.TemporaryDirectory(prefix=f"mnt_{part}_") as mnt_tmp:
        mnt = Path(mnt_tmp)
        subprocess.run(["mount", "-o", "loop,ro", str(img_path), str(mnt)], check=True)
        try:
            fs_lines: list[str] = []
            fc_lines: list[str] = []

            root_st = os.lstat(mnt)
            root_mode = stat.S_IMODE(root_st.st_mode)
            root_ctx = read_selinux_ctx(mnt)
            fs_lines.append(f"/ {root_st.st_uid} {root_st.st_gid} {root_mode:04o}")
            fc_lines.append(f"/ {root_ctx}")
            if part != "system":
                fs_lines.append(f"/{part} {root_st.st_uid} {root_st.st_gid} {root_mode:04o}")
                fc_lines.append(f"/{part} {root_ctx}")

            ere_special = re.compile(r"([.\\+*?\[\]^$(){}|])")

            # Collect full metadata directly from mounted EXT4 as root (sees 0750 /system/bin & caps!)
            for cur_root, dirs, files in os.walk(mnt, followlinks=False):
                dirs.sort()
                files.sort()
                rel_root = Path(cur_root).relative_to(mnt)
                for name in dirs + files:
                    if rel_root == Path(".") and name == "lost+found":
                        continue
                    sp = Path(cur_root) / name
                    rel = (rel_root / name).as_posix()
                    st = os.lstat(sp)
                    mode = stat.S_IMODE(st.st_mode)
                    caps = read_vfs_caps(sp) if stat.S_ISREG(st.st_mode) else 0
                    key = f"{prefix}/{rel}"
                    if caps:
                        fs_lines.append(f"{key} {st.st_uid} {st.st_gid} {mode:04o} capabilities=0x{caps:x}")
                    else:
                        fs_lines.append(f"{key} {st.st_uid} {st.st_gid} {mode:04o}")
                    fc_pat = "/" + ere_special.sub(r"\\\1", key.lstrip("/"))
                    fc_lines.append(f"{fc_pat} {read_selinux_ctx(sp)}")

            subprocess.run(["cp", "-a", f"{mnt}/.", str(part_dir)], check=True)
            lf = part_dir / "lost+found"
            if lf.exists():
                shutil.rmtree(lf)
        finally:
            subprocess.run(["umount", str(mnt)], check=True)

    (cfg_dir / f"{part}_fs_config").write_text("\n".join(fs_lines) + "\n", encoding="utf-8")
    (cfg_dir / f"{part}_file_contexts").write_text("\n".join(fc_lines) + "\n", encoding="utf-8")
    (cfg_dir / f"{part}_mount_point").write_text(mount_point + "\n", encoding="utf-8")
    if owner_uid is not None and owner_gid is not None:
        subprocess.run(["chown", "-R", f"{owner_uid}:{owner_gid}", str(part_dir), str(cfg_dir)], check=True)
    print(f"[unpack_image] Unpacked EXT4 {part}.img -> {part_dir} ({len(fs_lines)} entries, mp={mount_point})", flush=True)


def unpack_image(img_path: Path, part: str, out_dir: Path, extract_erofs: Path, owner_uid: int | None = None, owner_gid: int | None = None) -> str:
    fs_type = detect_fs_type(img_path)
    tmp_raw: Path | None = None
    src_img = img_path
    if fs_type == "sparse":
        print(f"[unpack_image] {img_path.name} is Android sparse; converting via simg2img...", flush=True)
        tmp_raw = img_path.with_suffix(".raw.img")
        subprocess.run(["simg2img", str(img_path), str(tmp_raw)], check=True)
        src_img = tmp_raw
        fs_type = detect_fs_type(src_img)

    try:
        if fs_type == "erofs":
            out_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run([str(extract_erofs), "-i", str(src_img), "-o", str(out_dir), "-x"], check=True)
            if tmp_raw is not None:
                raw_stem = tmp_raw.stem
                if (out_dir / raw_stem).exists() and raw_stem != part:
                    shutil.move(str(out_dir / raw_stem), str(out_dir / part))
                cfg_dir = out_dir / "config"
                for suffix in ("_fs_config", "_file_contexts", "_mkfs_options"):
                    old = cfg_dir / f"{raw_stem}{suffix}"
                    new = cfg_dir / f"{part}{suffix}"
                    if old.exists():
                        shutil.move(str(old), str(new))
            print(f"[unpack_image] Unpacked EROFS {part}.img -> {out_dir / part}", flush=True)
            return "erofs"
        if fs_type == "ext4":
            unpack_ext4(src_img, part, out_dir, owner_uid=owner_uid, owner_gid=owner_gid)
            return "ext4"
        raise RuntimeError(f"Unsupported or unrecognized filesystem for {img_path}: {fs_type}")
    finally:
        if tmp_raw is not None and tmp_raw.exists():
            tmp_raw.unlink()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True, type=Path)
    ap.add_argument("--part", required=True)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--extract-erofs", required=True, type=Path)
    ap.add_argument("--owner-uid", type=int, default=None)
    ap.add_argument("--owner-gid", type=int, default=None)
    args = ap.parse_args()
    unpack_image(args.image, args.part, args.out_dir, args.extract_erofs, owner_uid=args.owner_uid, owner_gid=args.owner_gid)


if __name__ == "__main__":
    main()

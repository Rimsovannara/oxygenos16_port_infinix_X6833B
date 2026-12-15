#!/usr/bin/env python3
"""Patch OxygenOS 15 services.jar so X6833B IPS LCD backlight works via MediaTek Lights HAL.

Root causes proven by live hardware logs + JADX decompilation of CPH2605 services.jar:
  1. LocalDisplayAdapter$LocalDisplayDevice.loadDisplayDeviceConfig() hardcodes
       this.mBacklightAdapter.setForceSurfaceControl(true);
     forcing all brightness updates (including OFF) through SurfaceControl.setDisplayBrightness(),
     which X6833B's HWC 2.3 ignores — leaving /sys/class/leds/lcd-backlight/brightness frozen at
     bootloader value 819 (so auto screen-off glows light gray and the brightness slider does nothing).
  2. LightsService$LightImpl.setBrightness(float, int) casts the float backlight directly with
     (int) brightness instead of converting OPlus's float scale (-1.0f=OFF, 0.0..0.5=normal slider)
     to standard AOSP ARGB 0xFFBBBBBB for X6833B's 12-bit MediaTek Lights HAL (0..4095).

This patcher:
  - Extracts only the DEX inside services.jar containing both target classes.
  - Disassembles with apktool, applies both surgical smali edits, reassembles the DEX.
  - Rewrites services.jar preserving ZIP_STORED (uncompressed) storage for all .dex entries
    and aligns the JAR with zipalign -f 4 when available.
  - Removes stale precompiled oat/arm64/services.{odex,vdex,art}* and services.jar*.fsv_meta
    so ART loads the patched DEX cleanly without stale AOT or fs-verity mismatch.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

TARGET_CLASS_1 = b"LocalDisplayAdapter$LocalDisplayDevice;"
TARGET_CLASS_2 = b"LightsService$LightImpl;"

LOCAL_DISPLAY_REL = Path("smali/com/android/server/display/LocalDisplayAdapter$LocalDisplayDevice.smali")
LIGHT_IMPL_REL = Path("smali/com/android/server/lights/LightsService$LightImpl.smali")


def patch_local_display_device_smali(text: str) -> str:
    """Flip hardcoded setForceSurfaceControl(true) -> false in loadDisplayDeviceConfig()."""
    m = re.search(
        r"(\.method private loadDisplayDeviceConfig\(\)V.*?\.end method)",
        text,
        flags=re.DOTALL,
    )
    if not m:
        raise RuntimeError("Could not locate loadDisplayDeviceConfig()V in LocalDisplayDevice.smali")

    method = m.group(1)
    pattern = re.compile(
        r"(iget-object (v\d+), p0, Lcom/android/server/display/LocalDisplayAdapter\$LocalDisplayDevice;->"
        r"mBacklightAdapter:Lcom/android/server/display/LocalDisplayAdapter\$BacklightAdapter;\s+)"
        r"const/4 (v\d+), 0x1(\s+"
        r"invoke-virtual \{\2, \3\}, Lcom/android/server/display/LocalDisplayAdapter\$BacklightAdapter;->"
        r"setForceSurfaceControl\(Z\)V)",
        flags=re.DOTALL,
    )
    patched_method, count = pattern.subn(r"\1const/4 \3, 0x0\4", method, count=1)
    if count != 1:
        raise RuntimeError(
            f"Expected 1 hardcoded setForceSurfaceControl(true) in loadDisplayDeviceConfig(), found {count}"
        )
    return text[: m.start(1)] + patched_method + text[m.end(1) :]


def patch_light_impl_smali(text: str) -> str:
    """Convert OPlus float backlight (-1.0=OFF, 0.0..0.5=slider) to AOSP ARGB 0xFFBBBBBB in LightImpl.setBrightness(FI)V."""
    m = re.search(
        r"(\.method public setBrightness\(FI\)V.*?\.end method)",
        text,
        flags=re.DOTALL,
    )
    if not m:
        raise RuntimeError("Could not locate setBrightness(FI)V in LightsService$LightImpl.smali")

    method = m.group(1)
    locals_m = re.search(r"(\.locals )(\d+)", method)
    if not locals_m:
        raise RuntimeError("Could not locate .locals directive in LightImpl.setBrightness(FI)V")
    cur_locals = int(locals_m.group(2))
    new_locals = max(cur_locals, 5)
    patched_method = method[: locals_m.start()] + f".locals {new_locals}" + method[locals_m.end() :]

    cast_rx = re.compile(
        r"([ \t]*)float-to-int (v\d+), p1(\s+invoke-interface \{v0, v1, \2, p2\}, "
        r"Lcom/android/server/lights/ILightsServiceExt;->onSetLight\(III\)V)"
    )
    cm = cast_rx.search(patched_method)
    if not cm:
        raise RuntimeError("Could not locate 'float-to-int vN, p1' -> onSetLight(III)V in LightImpl.setBrightness(FI)V")

    indent = cm.group(1)
    reg = cm.group(2)
    tail = cm.group(3)
    # Pick two scratch registers distinct from v0, v1, reg
    used = {"v0", "v1", reg}
    scratch = [f"v{i}" for i in range(new_locals) if f"v{i}" not in used]
    if len(scratch) < 2:
        raise RuntimeError(f"Insufficient scratch registers in LightImpl.setBrightness(FI)V: used={used}")
    r_tmp1, r_tmp2 = scratch[0], scratch[1]

    replacement = "\n".join(
        [
            f"{indent}# [X6833B-port] Map OPlus float backlight (-1.0=OFF, 0.0..0.5=0..100%) to AOSP ARGB 0xFFBBBBBB",
            f"{indent}const/4 {r_tmp1}, 0x0",
            f"{indent}cmpg-float {reg}, p1, {r_tmp1}",
            f"{indent}if-gtz {reg}, :cond_x6833b_bl_on",
            f"{indent}const/high16 {reg}, -0x1000000",
            f"{indent}goto :cond_x6833b_bl_done",
            "",
            f"{indent}:cond_x6833b_bl_on",
            f"{indent}const {reg}, 0x43ff0000",
            f"{indent}mul-float {reg}, p1, {reg}",
            f"{indent}const/high16 {r_tmp1}, 0x3f000000",
            f"{indent}add-float/2addr {reg}, {r_tmp1}",
            f"{indent}float-to-int {reg}, {reg}",
            f"{indent}const/4 {r_tmp1}, 0x1",
            f"{indent}if-ge {reg}, {r_tmp1}, :cond_x6833b_bl_min_ok",
            f"{indent}move {reg}, {r_tmp1}",
            "",
            f"{indent}:cond_x6833b_bl_min_ok",
            f"{indent}const/16 {r_tmp1}, 0xff",
            f"{indent}if-le {reg}, {r_tmp1}, :cond_x6833b_bl_max_ok",
            f"{indent}move {reg}, {r_tmp1}",
            "",
            f"{indent}:cond_x6833b_bl_max_ok",
            f"{indent}shl-int/lit8 {r_tmp1}, {reg}, 0x10",
            f"{indent}shl-int/lit8 {r_tmp2}, {reg}, 0x8",
            f"{indent}or-int/2addr {r_tmp1}, {r_tmp2}",
            f"{indent}or-int/2addr {reg}, {r_tmp1}",
            f"{indent}const/high16 {r_tmp1}, -0x1000000",
            f"{indent}or-int/2addr {reg}, {r_tmp1}",
            "",
            f"{indent}:cond_x6833b_bl_done",
        ]
    ) + tail

    patched_method = patched_method[: cm.start()] + replacement + patched_method[cm.end() :]
    return text[: m.start(1)] + patched_method + text[m.end(1) :]


def _find_apktool_cmd(apktool_jar: Path | None = None) -> list[str]:
    if apktool_jar and apktool_jar.is_file():
        return ["java", "-jar", str(apktool_jar)]
    exe = shutil.which("apktool")
    if exe:
        return [exe]
    raise RuntimeError("apktool not found in PATH and no apktool_jar supplied")


def _find_zipalign(build_tools_dir: Path | None = None) -> Path | None:
    if build_tools_dir:
        for name in ("zipalign", "zipalign.exe"):
            cand = build_tools_dir / name
            if cand.is_file():
                return cand
    found = shutil.which("zipalign")
    return Path(found) if found else None


def patch_services_jar(
    services_jar: Path,
    *,
    apktool_jar: Path | None = None,
    build_tools_dir: Path | None = None,
    cleanup_oat_and_fsv: bool = True,
) -> dict:
    """Patch services.jar in-place and optionally remove stale oat/arm64/services.* & .fsv_meta."""
    if not services_jar.is_file():
        raise FileNotFoundError(f"Missing services.jar: {services_jar}")

    with zipfile.ZipFile(services_jar, "r") as zf:
        dex_name = None
        dex_bytes = None
        for info in zf.infolist():
            if info.filename.endswith(".dex"):
                data = zf.read(info.filename)
                if TARGET_CLASS_1 in data and TARGET_CLASS_2 in data:
                    dex_name = info.filename
                    dex_bytes = data
                    break
        if dex_name is None or dex_bytes is None:
            raise RuntimeError("Could not find DEX containing LocalDisplayDevice + LightImpl in services.jar")

    apktool_cmd = _find_apktool_cmd(apktool_jar)
    with tempfile.TemporaryDirectory(prefix="x6833b_svcs_") as td:
        td_path = Path(td)
        mini_in = td_path / "target_dex.jar"
        decoded_dir = td_path / "decoded"
        mini_out = td_path / "rebuilt_dex.jar"

        with zipfile.ZipFile(mini_in, "w", compression=zipfile.ZIP_STORED) as zout:
            zout.writestr("classes.dex", dex_bytes)

        subprocess.run(
            [*apktool_cmd, "d", "-r", "-f", "-o", str(decoded_dir), str(mini_in)],
            check=True,
        )

        ld_path = decoded_dir / LOCAL_DISPLAY_REL
        li_path = decoded_dir / LIGHT_IMPL_REL
        ld_path.write_text(patch_local_display_device_smali(ld_path.read_text(encoding="utf-8")), encoding="utf-8")
        li_path.write_text(patch_light_impl_smali(li_path.read_text(encoding="utf-8")), encoding="utf-8")

        subprocess.run(
            [*apktool_cmd, "b", "-f", "-o", str(mini_out), str(decoded_dir)],
            check=True,
        )

        with zipfile.ZipFile(mini_out, "r") as zrebuilt:
            patched_dex = zrebuilt.read("classes.dex")

        tmp_jar = td_path / "services_patched.jar"
        with zipfile.ZipFile(services_jar, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
            for info in zin.infolist():
                data = patched_dex if info.filename == dex_name else zin.read(info.filename)
                comp = zipfile.ZIP_STORED if info.filename.endswith(".dex") else info.compress_type
                zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
                zi.compress_type = comp
                zi.external_attr = info.external_attr
                zout.writestr(zi, data)

        zipalign = _find_zipalign(build_tools_dir)
        final_jar = tmp_jar
        aligned = False
        if zipalign:
            aligned_jar = td_path / "services_aligned.jar"
            subprocess.run([str(zipalign), "-f", "4", str(tmp_jar), str(aligned_jar)], check=True)
            final_jar = aligned_jar
            aligned = True

        shutil.copyfile(final_jar, services_jar)

    removed_artifacts: list[str] = []
    if cleanup_oat_and_fsv:
        fw_dir = services_jar.parent
        candidates = [
            fw_dir / "services.jar.fsv_meta",
            fw_dir / "services.jar.prof.fsv_meta",
            fw_dir / "services.jar.bprof.fsv_meta",
        ]
        oat_arm64 = fw_dir / "oat" / "arm64"
        if oat_arm64.is_dir():
            candidates.extend(sorted(oat_arm64.glob("services.*")))
        for p in candidates:
            if p.is_file() or p.is_symlink():
                p.unlink()
                removed_artifacts.append(p.name)

    return {
        "dex_patched": dex_name,
        "aligned": aligned,
        "removed_stale_artifacts": removed_artifacts,
    }


if __name__ == "__main__":
    import argparse
    import json

    ap = argparse.ArgumentParser()
    ap.add_argument("services_jar", type=Path)
    ap.add_argument("--apktool-jar", type=Path, default=None)
    ap.add_argument("--build-tools", type=Path, default=None)
    ap.add_argument("--no-cleanup", action="store_true")
    ns = ap.parse_args()
    res = patch_services_jar(
        ns.services_jar,
        apktool_jar=ns.apktool_jar,
        build_tools_dir=ns.build_tools,
        cleanup_oat_and_fsv=not ns.no_cleanup,
    )
    print(json.dumps(res, indent=2))

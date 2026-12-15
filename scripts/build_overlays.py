#!/usr/bin/env python3
"""Compile, zipalign, and v2/v3-sign X6833B static RRO overlay APKs for HyperOS 4."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def find_tool(name: str, tools_dir: Path | None = None) -> str:
    candidates = [name]
    if os.name == "nt":
        candidates = [f"{name}.exe", f"{name}.bat", name]
    if tools_dir:
        for c in candidates:
            p = tools_dir / c
            if p.exists():
                return str(p)
    for c in candidates:
        found = shutil.which(c)
        if found:
            return found
    raise FileNotFoundError(f"Required tool not found on PATH: {name}")


def run(cmd: list[str]) -> None:
    print("[build_overlays] $", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def ensure_keystore(ks_path: Path, keytool: str) -> None:
    if ks_path.exists():
        return
    ks_path.parent.mkdir(parents=True, exist_ok=True)
    run([
        keytool, "-genkeypair", "-v",
        "-keystore", str(ks_path),
        "-alias", "x6833b_overlay",
        "-keyalg", "RSA",
        "-keysize", "2048",
        "-validity", "10000",
        "-storepass", "android",
        "-keypass", "android",
        "-dname", "CN=Infinix X6833B HyperOS4 Port, O=X6833B, C=US",
    ])


def build_one_overlay(
    src_dir: Path,
    out_apk: Path,
    framework_res: Path,
    ks_path: Path,
    aapt2: str,
    zipalign: str,
    apksigner: str,
    min_sdk: str = "31",
    target_sdk: str = "35",
) -> None:
    manifest = src_dir / "AndroidManifest.xml"
    res_dir = src_dir / "res"
    assert manifest.exists() and res_dir.exists(), f"Invalid overlay dir: {src_dir}"

    with tempfile.TemporaryDirectory(prefix=f"rro_{src_dir.name}_") as tmp:
        tmp_p = Path(tmp)
        res_zip = tmp_p / "res.zip"
        unaligned = tmp_p / "unaligned.apk"
        aligned = tmp_p / "aligned.apk"

        run([aapt2, "compile", "--dir", str(res_dir), "-o", str(res_zip)])
        run([
            aapt2, "link",
            "-I", str(framework_res),
            "--manifest", str(manifest),
            "--min-sdk-version", min_sdk,
            "--target-sdk-version", target_sdk,
            "-o", str(unaligned),
            str(res_zip),
        ])
        run([zipalign, "-f", "4", str(unaligned), str(aligned)])
        out_apk.parent.mkdir(parents=True, exist_ok=True)
        run([
            apksigner, "sign",
            "--ks", str(ks_path),
            "--ks-key-alias", "x6833b_overlay",
            "--ks-pass", "pass:android",
            "--key-pass", "pass:android",
            "--v1-signing-enabled", "true",
            "--v2-signing-enabled", "true",
            "--v3-signing-enabled", "true",
            "--v4-signing-enabled", "false",
            "--out", str(out_apk),
            str(aligned),
        ])
        idsig = Path(f"{out_apk}.idsig")
        if idsig.exists():
            idsig.unlink()
    print(f"[build_overlays] Built signed RRO -> {out_apk} ({out_apk.stat().st_size} B)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--overlays-dir", required=True, type=Path)
    ap.add_argument("--framework-res", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--tools-dir", type=Path, default=None)
    ap.add_argument("--keystore", type=Path, default=None)
    args = ap.parse_args()

    aapt2 = find_tool("aapt2", args.tools_dir)
    zipalign = find_tool("zipalign", args.tools_dir)
    apksigner = find_tool("apksigner", args.tools_dir)
    keytool = find_tool("keytool")

    ks_path = args.keystore or (args.out_dir / ".overlay_keystore.jks")
    ensure_keystore(ks_path, keytool)

    built = []
    for sub in sorted(args.overlays_dir.iterdir()):
        if sub.is_dir() and (sub / "AndroidManifest.xml").exists():
            out_apk = args.out_dir / f"{sub.name}.apk"
            build_one_overlay(
                sub, out_apk, args.framework_res, ks_path, aapt2, zipalign, apksigner
            )
            built.append(out_apk.name)
    if not args.keystore and ks_path.exists():
        ks_path.unlink()
    print(f"[build_overlays] Done: {built}", flush=True)


if __name__ == "__main__":
    main()

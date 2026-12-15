#!/usr/bin/env python3
"""Unit tests for the Official OxygenOS 16 / ColorOS 16 -> Infinix Note 30 (X6833B) port pipeline."""

import sys
import tempfile
import unittest
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR / "scripts"))

import port_oxygenos16 as po16


class TestOxygenOS16Port(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        (self.work / "system" / "system" / "bin").mkdir(parents=True)
        (self.work / "system" / "system" / "etc" / "init" / "hw").mkdir(parents=True)
        (self.work / "system" / "system" / "etc" / "selinux" / "mapping").mkdir(parents=True)
        (self.work / "product" / "etc" / "selinux").mkdir(parents=True)
        (self.work / "system_ext" / "etc" / "vintf").mkdir(parents=True)
        (self.work / "system_ext" / "etc" / "selinux").mkdir(parents=True)
        (self.work / "my_product" / "product_overlay" / "etc" / "permissions").mkdir(parents=True)
        (self.work / "my_bigball" / "del-app" / "SponsorApp").mkdir(parents=True)
        (self.work / "config").mkdir(parents=True)

        (self.work / "system" / "system" / "build.prop").write_text("ro.vendor.radio.5g=1\n", encoding="utf-8")
        (self.work / "product" / "etc" / "build.prop").write_text("ro.product.product.device=CPH2719\n", encoding="utf-8")
        (self.work / "my_product" / "build.prop").write_text(
            "ro.mediatek.platform=MT6897\nro.oplus.feature.test=true\n", encoding="utf-8"
        )
        (self.work / "my_product" / "product_overlay" / "etc" / "permissions" / "cam.xml").write_text(
            "<? xml version=\"1.0\"?><permissions/>", encoding="utf-8"
        )
        (self.work / "my_bigball" / "del-app" / "SponsorApp" / "app.apk").write_bytes(b"PK")
        (self.work / "system_ext" / "etc" / "vintf" / "manifest.xml").write_text(
            "<manifest version=\"1.0\" type=\"framework\">\n</manifest>\n", encoding="utf-8"
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_debloat_and_my_partition_merge(self) -> None:
        stats: dict = {}
        po16.apply_debloat(self.work, REPO_DIR / "config" / "debloat.txt", stats)
        self.assertFalse((self.work / "my_bigball" / "del-app" / "SponsorApp").exists())
        merged = po16.merge_oplus_my_partitions(self.work, stats)
        self.assertIn("my_product", merged)
        self.assertTrue((self.work / "system" / "my_product" / "build.prop").is_file())
        my_prop = (self.work / "system" / "my_product" / "build.prop").read_text(encoding="utf-8")
        self.assertIn("# X6833B-disabled: ro.mediatek.platform=MT6897", my_prop)
        po16.merge_my_product_overlay(self.work, stats)
        cam_xml = (self.work / "product" / "etc" / "permissions" / "cam.xml").read_text(encoding="utf-8")
        self.assertTrue(cam_xml.startswith("<?xml"))

    def test_props_and_selinux_mapping(self) -> None:
        stats: dict = {}
        po16.patch_props(self.work, stats, is_64bit_only=True, performance_build=True)
        sys_txt = (self.work / "system" / "system" / "build.prop").read_text(encoding="utf-8")
        self.assertIn("ro.zygote=zygote64", sys_txt)
        self.assertIn("ro.nfc.get_caps_supported=false", sys_txt)
        po16.patch_selinux_mapping_31(self.work, REPO_DIR, stats)
        self.assertTrue((self.work / "system" / "system" / "etc" / "selinux" / "mapping" / "31.0.cil").exists())


if __name__ == "__main__":
    unittest.main()

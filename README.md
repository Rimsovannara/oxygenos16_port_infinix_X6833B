# Official OxygenOS 16 / ColorOS 16 Port — Infinix Note 30 (`X6833B`)

[![Download Latest Release](https://img.shields.io/github/v/release/Rimsovannara/oxygenos16_port_infinix_X6833B?label=Download%20OxygenOS%2016&style=for-the-badge&color=EB0028)](https://github.com/Rimsovannara/oxygenos16_port_infinix_X6833B/releases/latest)
[![Build Status](https://img.shields.io/github/actions/workflow/status/Rimsovannara/oxygenos16_port_infinix_X6833B/Build%20OxygenOS16%20Port.yml?style=for-the-badge&label=CI%20Build)](https://github.com/Rimsovannara/oxygenos16_port_infinix_X6833B/actions)

100% clean **Official OxygenOS 16 (Android 16)** port from **OnePlus Nord CE 5 (`CPH2719` / MediaTek)** for **Infinix Note 30 (`X6833B` / `MT6789`)**, fetched directly from official OPLUS OTA servers via `oplus-ota` with zero third-party repacks.

---

## ROM Details

| Item | Value |
| :--- | :--- |
| **Target** | Infinix Note 30 (`X6833B`, `MT6789`) |
| **Donor** | Official OnePlus Nord CE 5 (`CPH2719_16.0.5.1301EX01`, Global) |
| **Android** | Android 16 (OxygenOS 16 `V16.0.0`, SDK 36) |
| **Base Vendor** | Stock XOS 14 (`VNDK 31`, Linux `5.10.209`) |
| **Partitions** | `system` (+ `my_*`), `product`, `system_ext` |
| **GApps** | Full Official GMS + Play Store included (`glo`/`eu`/`in`) |
| **Status** | Live-verified on `X6833B` (`sys.boot_completed=1`, SELinux Enforcing, 120 Hz, 0–4095 backlight, Power sleep/wake, Wi-Fi, BT, 64MP+16MP Camera, Widevine DRM) |

---

## Quick Flash Guide

1. Download all split `.zip.000`–`.zip.002` parts from [**Releases**](https://github.com/Rimsovannara/oxygenos16_port_infinix_X6833B/releases/latest) and join them (`cat *.zip.* > OxygenOS16-X6833B.zip` or 7-Zip).
2. Boot **OrangeFox / PBRP / SHRP / TWRP**.
3. Flash the ZIP (updates `system`, `product`, `system_ext` on the active slot only — stock `vendor` and `boot` are untouched).
4. First install: **Wipe → Format Data → `yes`**.
5. Tap **Reboot → System**. *(Tip: on MultiBoot first boot, press Power OFF → ON once if touch needs `NVT-ts` wake.)*

---

<details>
<summary><b>Technical Adaptations for X6833B (MT6789 / Linux 5.10)</b></summary>

- **Live Official OPLUS OTA Fetch:** Resolves fresh signed official OTA packages directly from OPLUS servers via `oplus-ota` (supports Global/EU/IN OxygenOS 16 and CN ColorOS 16).
- **Native `/my_*` Root Integration:** Merges all OPLUS `my_*` partitions as real root directories inside `system.img` and merges `my_product/product_overlay` into `product/` for `OplusCamera` SDK compatibility.
- **Linux `5.10.209` Compatibility:** Patches `libutils.so` (`epoll_pwait2` → `epoll_pwait`), patches `libsurfaceflinger.so` (HWC 2.3), injects official `com.android.vndk.v31.apex`, and applies SELinux `31.0.cil` + `genfscon` + context reconciliation.
- **OPLUS Hardware Fixes:** Applies `lib_inputflingerEx.so` Power-button hang fix, `services.jar` IPS LCD backlight patch, signed `X6833BFrameworkResOverlay.apk` (12-bit IPS LCD curve, AOD off), `460 DPI`, true 120 Hz pacing, and NXP HIDL 1.2 NFC fix.

</details>

---

*Ported, maintained, and live-verified on real `X6833B` hardware by **RimSovannra**.*

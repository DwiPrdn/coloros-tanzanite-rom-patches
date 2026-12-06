# ColorOS 17 Porting ROM Patches (`tanzanite` / MediaTek MT6789)

Collection of binary, APK/DEX, JAR, RRO, and SELinux Enforcing patch builders created for porting **ColorOS 17** onto **Redmi Note 14 4G (`tanzanite`, MT6789)** without source trees.

---

## Included Tools (`scripts/`)

| Script | Target Artifact | Problem Solved |
|---|---|---|
| [`scripts/patch_display_adaptor_aod.py`](scripts/patch_display_adaptor_aod.py) | `vendor/bin/hw/vendor.xia.display.adaptor-V6@3.0-service` | **Workshop / Panoramic AOD & Green-Tint Fix**: Patches ARM64 `IDisplayPanelFeature::getDisplayPanelFeatureValue(217 / 0xd9)` on [ryanistr/OPlus-Brightness-Adaptor](https://github.com/ryanistr/OPlus-Brightness-Adaptor/) to return `[0x0E]` (`SmoothTransition` + `Panoramic` + `PanoramicAllDay`, `gotoDozeWithOff = true`). Pair with `ro.vendor.mtk_aod_support=0` to avoid green-screen hardware MTK AOD doze artifacts while keeping ColorOS smooth lockscreen transitions. |
| [`scripts/patch_display_overlay.py`](scripts/patch_display_overlay.py) | `my_product/overlay/android_framework_res_overlay.display.product.24813.apk` | **Display Cutout / Rounded Corner / StatusBar Height RRO**: Rewrites Donor punch-hole cutout (`38x141` -> `28x104`), corner radius (`143px` -> `108px`), portrait status bar height (`104px`), and landscape height (`32dp` / `96px @ 480dpi`), repacking 4-byte-aligned `resources.arsc` (`STORED`) with APK Signature Scheme v1 + v2 + v3 (RSA-2048 + SHA-256). |
| [`scripts/patch_micam_preview_nr.py`](scripts/patch_micam_preview_nr.py) | `MiuiCamera.apk` (`classes2.dex`) | **MiuiCamera Preview Noise-Reduction Lag Fix**: Bytecode-patches `MiCamera2.resumePreview` (`Lca/m0;.G0`) to force `CaptureRequest.NOISE_REDUCTION_MODE = OFF (0)` on repeating preview requests when not recording video, eliminating MT6789 viewfinder stutter while keeping video NR and still-capture NR intact. |
| [`scripts/build_miui_cameraopt.py`](scripts/build_miui_cameraopt.py) | `system_ext/framework/miui-cameraopt.jar` | **MiuiCamera Feature Bridge (`FeatureParser` / `DeviceFeatures`)**: Compiles a minimal standalone `miui-cameraopt.jar` directly from stock `redmi_stock/product/etc/device_features/tanzanite.xml` so ported MIUI/Leica Camera runs natively on ColorOS `system_ext` without HyperOS framework dependencies. |
| [`scripts/build_redmi_enforcing_selinux.py`](scripts/build_redmi_enforcing_selinux.py) | `vendor/etc/selinux/vendor_sepolicy.cil` | **SELinux Enforcing Policy Builder**: Combines stock Redmi HyperOS 2 (`31.0`) `vendor_sepolicy.cil` with surgical ColorOS 17 Oplus HAL + bridge rules and verifies full policy compilation cleanly via `secilc`. |

---

## Implementation Guide

> **Note:** Edit the `ROOT` / `SRC` / `KEY_DIR` constants at the top of the script you run to point to your local ROM kitchen / extracted partitions and NDK `llvm-objdump` / `llvm-readelf`.

### 1. AOD Smooth Transition + No Green-Screen Fix
1. Set your `SRC` path to `vendor/bin/hw/vendor.xia.display.adaptor-V6@3.0-service` and `OBJDUMP`/`READELF` to NDK r27c tools, then run:
   ```bash
   python3 scripts/patch_display_adaptor_aod.py
   ```
2. Replace `/vendor/bin/hw/vendor.xia.display.adaptor-V6@3.0-service` (`0755`) with the `.patched` output.
3. Add `ro.vendor.mtk_aod_support=0` in `vendor/build.prop` / `odm/etc/build.prop` so SurfaceFlinger/MTK HWC disables broken hardware MTK AOD doze while keeping ColorOS Workshop/Panoramic AOD active.

### 2. Cutout / Status Bar / Rounded Corner Overlay (`RRO`)
1. Install Python dependency: `pip install cryptography`.
2. Point `src` in `patch_display_overlay.py` to your donor `android_framework_res_overlay.display.product.*.apk`, then run:
   ```bash
   python3 scripts/patch_display_overlay.py
   ```
3. Push the signed output APK back to `/my_product/overlay/` (`0644`) and ensure `/my_product/etc/permissions/` or overlay config doesn't block its package signature update (or add your cert / platform key).

### 3. MiuiCamera Preview NR + `miui-cameraopt.jar`
1. Generate `miui-cameraopt.jar` from your stock `tanzanite.xml` (`DeviceFeatures`):
   ```bash
   python3 scripts/build_miui_cameraopt.py
   ```
   Copy output to `/system_ext/framework/miui-cameraopt.jar` (`0644`).
2. To apply `patch_micam_preview_nr.py`, place your RSA-2048 PEM key + DER cert at `KEY_PEM` / `CERT_DER` (or generate via `patch_display_overlay.py`), set `SRC_APK` / `OUT_APK`, and run:
   ```bash
   python3 scripts/patch_micam_preview_nr.py
   ```

### 4. SELinux Enforcing Policy Build
1. Inspect paths at top of `scripts/build_redmi_enforcing_selinux.py` (`redmi_stock`, `stock_cos`, `modified_cos`), adjust as needed for your workspace, and run:
   ```bash
   python3 scripts/build_redmi_enforcing_selinux.py
   ```
   The script emits `vendor_sepolicy.cil` and compiles with `secilc` to catch any missing types or duplicate declarations before flashing.

---

## Troubleshooting

| Script / Fix | Symptom | Root Cause | Solution |
|---|---|---|---|
| `patch_display_adaptor_aod.py` | Screen turns green / garbled during Always-On Display (AOD) | Kernel/HWC MTK hardware AOD doze (`mtk_aod_support=1`) incompatible with ColorOS SmoothTransition | Ensure `ro.vendor.mtk_aod_support=0` is set alongside the patched binary so `gotoDozeWithOff = true` (`[0x0E]`) cleanly uses black frame/doze off. |
| `patch_display_adaptor_aod.py` | Assertion error on instruction offset | Different donor build version of `vendor.xia.display.adaptor-V6@3.0-service` | Inspect `llvm-objdump -d` around `getDisplayPanelFeatureValue` and update target offset/branch check in `patch_display_adaptor_aod.py`. |
| `patch_display_overlay.py` | Overlay APK ignored by `PackageManager` (`INSTALL_FAILED_INVALID_APK` / wrong resources alignment) | `resources.arsc` compressed or not 4-byte aligned, OR donor RRO certificate mismatch on `/data` | Never re-zip with standard `zip`; use the built-in writer (`STORED` + 4-byte alignment + v2/v3 signing) and clear `/data/system/overlays.xml` + `/data/resource-cache/` on first install. |
| `patch_micam_preview_nr.py` | Script aborts on `CODE_OFF` / DEX check | Different `MiuiCamera.apk` version where `Lca/m0;.G0` moved | Locate `resumePreview` (`NOISE_REDUCTION_MODE`) in your target `classes*.dex` with `baksmali`/`dexdump` and update `CODE_OFF`. |
| `build_miui_cameraopt.py` | `MiuiCamera` crashes on launch with `NoClassDefFoundError` | `miui-cameraopt.jar` missing from `BOOTCLASSPATH` or `/system_ext/framework/` permissions | Verify `ro.boot.product.hardware.sku` / `BOOTCLASSPATH` / `SYSTEMSERVERCLASSPATH` or Meta-inf / SELinux context (`u:object_r:system_file:s0`). |
| `build_redmi_enforcing_selinux.py` | `secilc` error (`unknown type` / `duplicate declaration`) or bootloop | Mismatch between `plat_sepolicy` API level (`31.0` vs newer) or missing `file_contexts` | Run `secilc` with your exact `mapping/31.0*.cil` set, fix missing type declarations, and capture first boot `dmesg \| grep avc` via permissive test or UART/pstore. |

---

## Credits

- **OPlus Display / Brightness Adaptor (`vendor.xia.display.adaptor-V6@3.0-service`)**: Original implementation by [@ryanistr](https://github.com/ryanistr) — [OPlus-Brightness-Adaptor](https://github.com/ryanistr/OPlus-Brightness-Adaptor/).

---

## License

GPL-3.0 — see [LICENSE](LICENSE).

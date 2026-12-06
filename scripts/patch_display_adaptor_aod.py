#!/usr/bin/env python3
"""
Surgical ARM64 patch for vendor.xia.display.adaptor-V6@3.0-service
(upstream OPlus Brightness/Display Adaptor by ryanistr:
 https://github.com/ryanistr/OPlus-Brightness-Adaptor/):

Make IDisplayPanelFeature::getDisplayPanelFeatureValue(217 / 0xd9) return [0x0E]
so ColorOS 17 SmoothTransitionController enables:
  - bit 1 (0x02): isSupportSmoothTransition (Workshop AOD / Lockscreen clock sync & smooth transition)
  - bit 2 (0x04): isSupportPanoramicByPanelFeature (Panoramic / Full-screen AOD)
  - bit 3 (0x08): isSupportPanoramicAllDayByPanelFeature (All-day Panoramic AOD)
  - bit 0 (0x00): gotoDozeWithOff = true (safe with ro.vendor.mtk_aod_support=0)

SET 217 continues to return Status::ok(0) without overwriting GET 217 capabilities.
"""
import struct, sys, shutil, subprocess, os

SRC = "/home/dwiprdn/Downloads/MIO-KITCHEN-4.2.1-linux/modified_cos/vendor/bin/hw/vendor.xia.display.adaptor-V6@3.0-service"
DST = "/home/dwiprdn/.gemini/antigravity-cli/brain/d13a77ce-bbce-4652-984e-30e29680583c/scratch/vendor.xia.display.adaptor-V6@3.0-service.patched"
OBJDUMP = "/home/dwiprdn/.gemini/antigravity-cli/brain/d13a77ce-bbce-4652-984e-30e29680583c/scratch/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objdump"
READELF = "/home/dwiprdn/.gemini/antigravity-cli/brain/d13a77ce-bbce-4652-984e-30e29680583c/scratch/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"

def enc_b_cond(pc, target, cond):
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20), f"b.cond out of range: {diff}"
    imm19 = (diff >> 2) & 0x7ffff
    return 0x54000000 | (imm19 << 5) | cond

def enc_b(pc, target):
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 27) <= diff < (1 << 27), f"b out of range: {diff}"
    imm26 = (diff >> 2) & 0x3ffffff
    return 0x14000000 | imm26

def enc_cmp_w_imm(rn, imm12):
    # SUBS WZR, Wn, #imm12
    assert 0 <= imm12 <= 0xfff
    return 0x7100001f | (imm12 << 10) | (rn << 5)

def enc_movz_w(rd, imm16):
    # MOVZ Wd, #imm16
    assert 0 <= imm16 <= 0xffff
    return 0x52800000 | (imm16 << 5) | rd

def main():
    val = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x0E
    data = bytearray(open(SRC, "rb").read())

    # Parse ELF64 program headers to find R E LOAD segment
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    rx_ph_off = None
    rx_p_offset = rx_p_vaddr = rx_p_filesz = rx_p_memsz = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1 and (p_flags & 1): # PT_LOAD + PF_X
            rx_ph_off = off
            rx_p_offset, rx_p_vaddr, rx_p_filesz, rx_p_memsz = p_offset, p_vaddr, p_filesz, p_memsz
            print(f"Found RX PT_LOAD[{i}]: off=0x{p_offset:x} va=0x{p_vaddr:x} filesz=0x{p_filesz:x} memsz=0x{p_memsz:x}")
            break
    assert rx_ph_off is not None
    vma_delta = rx_p_vaddr - rx_p_offset
    assert vma_delta == 0x1000, f"Unexpected vma_delta 0x{vma_delta:x}"

    # Verify original instruction at VA 0x358fc (file 0x348fc): b.ne 0x35a5c -> 0x54000b01
    hook_va = 0x358fc
    hook_fo = hook_va - vma_delta
    orig_insn = struct.unpack_from("<I", data, hook_fo)[0]
    assert orig_insn == 0x54000b01, f"Unexpected insn at 0x{hook_va:x}: 0x{orig_insn:08x}"

    # Cave at end of RX PT_LOAD: VA 0x81a70 (file 0x80a70), size 16 bytes
    cave_va = rx_p_vaddr + rx_p_filesz
    cave_fo = rx_p_offset + rx_p_filesz
    assert cave_va == 0x81a70 and cave_fo == 0x80a70
    assert data[cave_fo:cave_fo+16] == b"\x00" * 16, f"Cave not zero: {data[cave_fo:cave_fo+16].hex()}"

    # Patch 1: Extend RX PT_LOAD filesz & memsz by 0x10 (still <= next PT_LOAD at file 0x80a80 / VA 0x82a80)
    struct.pack_into("<QQ", data, rx_ph_off + 32, rx_p_filesz + 0x10, rx_p_memsz + 0x10)

    # Patch 2: Redirect b.ne at 0x358fc -> 0x81a70
    struct.pack_into("<I", data, hook_fo, enc_b_cond(hook_va, cave_va, 1)) # cond 1 = NE

    # Patch 3: Write 4-instruction handler at 0x81a70:
    #   81a70: cmp  w23, #0xd9
    #   81a74: b.ne 0x35a5c
    #   81a78: mov  w23, #val
    #   81a7c: b    0x359f4
    insns = [
        enc_cmp_w_imm(23, 0xd9),
        enc_b_cond(cave_va + 4, 0x35a5c, 1),
        enc_movz_w(23, val),
        enc_b(cave_va + 12, 0x359f4),
    ]
    struct.pack_into("<4I", data, cave_fo, *insns)

    open(DST, "wb").write(data)
    os.chmod(DST, 0o755)
    print(f"Wrote patched binary to {DST} (feature 217 -> 0x{val:02x})")

    # Verify with llvm-objdump
    print("--- Verify hook site (0x358f0..0x35904) ---")
    print(subprocess.check_output([OBJDUMP, "-d", "--start-address=0x358f0", "--stop-address=0x35904", DST], text=True))
    print("--- Verify cave (0x81a70..0x81a80) ---")
    # Note: cave is just past .plt section end so objdump -d may only disassemble sections; verify with -D or check section header
    # Let's disassemble raw instructions via llvm-mc or update .plt? Better: inspect with objdump -D or python check!
    print("Cave machine words:", [f"0x{x:08x}" for x in insns])

if __name__ == "__main__":
    main()

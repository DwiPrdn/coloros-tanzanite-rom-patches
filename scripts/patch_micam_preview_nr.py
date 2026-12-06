#!/usr/bin/env python3
"""Patch MiuiCamera.apk (classes2.dex) to set CaptureRequest.NOISE_REDUCTION_MODE = OFF (0)
on repeating preview requests in MiCamera2.resumePreview (Lca/m0;.G0) when not recording video.
Leaves video recording (j0 == true) and all still captures (TEMPLATE_STILL_CAPTURE) untouched.
"""
import hashlib
import os
import shutil
import struct
import sys
import zipfile
import zlib
from cryptography.hazmat.primitives import serialization

SCRATCH = "/home/dwiprdn/.gemini/antigravity-cli/brain/d13a77ce-bbce-4652-984e-30e29680583c/scratch"
sys.path.insert(0, SCRATCH)
from patch_display_overlay import sign_apk_v2_v3

SRC_APK = os.path.join(SCRATCH, "MiuiCamera_patched.apk")
OUT_APK = os.path.join(SCRATCH, "MiuiCamera_nr_patched.apk")
KEY_PEM = os.path.join(SCRATCH, "apk_keys/micam_port_rsa2048.pem")
CERT_DER = os.path.join(SCRATCH, "apk_keys/micam_port_cert.der")

# Verified indices in classes2.dex (asserted dynamically below)
CODE_OFF = 0x2174C0  # Lca/m0;.G0()I

def read_uleb128(data, off):
    res, shift = 0, 0
    while True:
        b = data[off]; off += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, off

def load_dex_tables(data):
    s_cnt, s_off = struct.unpack_from("<II", data, 56)
    t_cnt, t_off = struct.unpack_from("<II", data, 64)
    p_cnt, p_off = struct.unpack_from("<II", data, 72)
    f_cnt, f_off = struct.unpack_from("<II", data, 80)
    m_cnt, m_off = struct.unpack_from("<II", data, 88)
    strings = []
    for i in range(s_cnt):
        so = struct.unpack_from("<I", data, s_off + i * 4)[0]
        _, p = read_uleb128(data, so)
        strings.append(data[p:data.index(0, p)].decode("utf-8", "replace"))
    types = [strings[struct.unpack_from("<I", data, t_off + i * 4)[0]] for i in range(t_cnt)]
    fields = []
    for i in range(f_cnt):
        ci, ti, ni = struct.unpack_from("<HHI", data, f_off + i * 8)
        fields.append((types[ci], types[ti], strings[ni]))
    protos = []
    for i in range(p_cnt):
        _, ret_i, params_off = struct.unpack_from("<III", data, p_off + i * 12)
        params = []
        if params_off:
            pc = struct.unpack_from("<I", data, params_off)[0]
            for j in range(pc):
                params.append(types[struct.unpack_from("<H", data, params_off + 4 + j * 2)[0]])
        protos.append(("".join(params), types[ret_i]))
    methods = []
    for i in range(m_cnt):
        ci, pi, ni = struct.unpack_from("<HHI", data, m_off + i * 8)
        methods.append((types[ci], strings[ni], protos[pi]))
    return strings, types, fields, methods

def encode_invoke(op, mid, regs):
    # format 35c: [cnt<<12 | vG<<8 | op] [mid] [vF<<12 | vE<<8 | vD<<4 | vC]
    cnt = len(regs)
    r = list(regs) + [0] * (5 - cnt)
    w0 = (cnt << 12) | (r[4] << 8) | op
    w1 = mid
    w2 = (r[3] << 12) | (r[2] << 8) | (r[1] << 4) | r[0]
    return [w0, w1, w2]

def main():
    with zipfile.ZipFile(SRC_APK, "r") as zin:
        dex2 = bytearray(zin.read("classes2.dex"))
        info = zin.getinfo("classes2.dex")
        assert info.compress_type == 0, "Expected STORED classes2.dex"

    strings, types, fields, methods = load_dex_tables(dex2)

    # Resolve & verify all required DEX indices
    t_key = types.index("Landroid/hardware/camera2/CaptureRequest$Key;")
    t_cr = types.index("Landroid/hardware/camera2/CaptureRequest;")
    t_str = types.index("Ljava/lang/String;")
    t_ba = types.index("[B")

    f_A = fields.index(("Lca/m0;", "Landroid/hardware/camera2/CaptureRequest$Builder;", "A"))
    f_B = fields.index(("Lca/m0;", "Landroid/hardware/camera2/CaptureRequest;", "B"))
    f_j0 = fields.index(("Lca/m0;", "Z", "j0"))

    m_build = methods.index(("Landroid/hardware/camera2/CaptureRequest$Builder;", "build", ("", "Landroid/hardware/camera2/CaptureRequest;")))
    m_set = methods.index(("Landroid/hardware/camera2/CaptureRequest$Builder;", "set", ("Landroid/hardware/camera2/CaptureRequest$Key;Ljava/lang/Object;", "V")))
    m_getdf = methods.index(("Ljava/lang/Class;", "getDeclaredField", ("Ljava/lang/String;", "Ljava/lang/reflect/Field;")))
    m_fget = methods.index(("Ljava/lang/reflect/Field;", "get", ("Ljava/lang/Object;", "Ljava/lang/Object;")))
    m_ival = methods.index(("Ljava/lang/Integer;", "valueOf", ("I", "Ljava/lang/Integer;")))
    m_sinit = methods.index(("Ljava/lang/String;", "<init>", ("[B", "V")))

    print(f"Verified indices: t_key={t_key} t_cr={t_cr} t_str={t_str} t_ba={t_ba} f_A={f_A} f_B={f_B} f_j0={f_j0}")
    print(f"  m_build={m_build} m_set={m_set} m_getdf={m_getdf} m_fget={m_fget} m_ival={m_ival} m_sinit={m_sinit}")

    # Verify method header and original instructions at 306..313 and 395..398
    regs, ins_sz, outs_sz, tries_sz, dbg_off, insns_size = struct.unpack_from("<HHHHII", dex2, CODE_OFF)
    assert (regs, ins_sz, outs_sz, tries_sz, insns_size) == (12, 1, 4, 3, 531), f"Unexpected header: {(regs, ins_sz, outs_sz, tries_sz, insns_size)}"
    insns_base = CODE_OFF + 16
    w306 = struct.unpack_from("<8H", dex2, insns_base + 306 * 2)
    assert w306[0] == ((11 << 12) | (6 << 8) | 0x54) and w306[1] == f_A, f"Unexpected @306: {[hex(x) for x in w306]}"
    w395 = struct.unpack_from("<2H", dex2, insns_base + 395 * 2)
    assert (w395[0] & 0xFF) == 0x1A and strings[w395[1]] == "MiCamera2", f"Unexpected @395: {[hex(x) for x in w395]}"

    # Build patch block 1: PCs 306..337 (exact 32 code units)
    b1 = []
    # 306..307: iget-object v6, v11, Lca/m0;.A
    b1 += [(11 << 12) | (6 << 8) | 0x54, f_A]
    # 308..309: iget-boolean v7, v11, Lca/m0;.j0
    b1 += [(11 << 12) | (7 << 8) | 0x55, f_j0]
    # 310..311: if-nez v7, :332  (op 0x39, offset = 332 - 310 = +22)
    b1 += [(7 << 8) | 0x39, 22]
    # 312..319: 8 reachable nops
    b1 += [0x0000] * 8
    # 320..321: goto/16 :396 (op 0x29, offset = 396 - 320 = +76)
    b1 += [0x0029, 76]
    # 322..323: check-cast v7, CaptureRequest$Key (op 0x1f)
    b1 += [(7 << 8) | 0x1F, t_key]
    # 324: const/4 v8, 0  (NOISE_REDUCTION_MODE_OFF = 0)
    b1 += [(0 << 12) | (8 << 8) | 0x12]
    # 325..327: invoke-static {v8}, Integer.valueOf(I)Integer (op 0x71)
    b1 += encode_invoke(0x71, m_ival, [8])
    # 328: move-result-object v8 (op 0x0c)
    b1 += [(8 << 8) | 0x0C]
    # 329..331: invoke-virtual {v6, v7, v8}, Builder.set(Key, Object)V (op 0x6e)
    b1 += encode_invoke(0x6E, m_set, [6, 7, 8])
    # 332..334: invoke-virtual {v6}, Builder.build()CaptureRequest (op 0x6e)
    b1 += encode_invoke(0x6E, m_build, [6])
    # 335: move-result-object v6 (op 0x0c)
    b1 += [(6 << 8) | 0x0C]
    # 336..337: iput-object v6, v11, Lca/m0;.B (op 0x5b)
    b1 += [(11 << 12) | (6 << 8) | 0x5B, f_B]
    assert len(b1) == 32, f"b1 len={len(b1)}"

    # Build patch block 2: PCs 395..435 (exact 41 code units)
    b2 = []
    # 395: goto :436 (op 0x28, offset = 436 - 395 = +41)
    b2 += [(41 << 8) | 0x28]
    # 396..397: const/16 v7, 20 (op 0x13)
    b2 += [(7 << 8) | 0x13, 20]
    # 398..399: new-array v7, v7, [B (op 0x23: vB<<12 | vA<<8 | 0x23)
    b2 += [(7 << 12) | (7 << 8) | 0x23, t_ba]
    # 400..402: fill-array-data v7, :422 (op 0x26, signed 32-bit offset = 422 - 400 = +22)
    b2 += [(7 << 8) | 0x26, 22, 0]
    # 403..404: new-instance v8, Ljava/lang/String; (op 0x22)
    b2 += [(8 << 8) | 0x22, t_str]
    # 405..407: invoke-direct {v8, v7}, String.<init>([B)V (op 0x70)
    b2 += encode_invoke(0x70, m_sinit, [8, 7])
    # 408..409: const-class v7, CaptureRequest (op 0x1c)
    b2 += [(7 << 8) | 0x1C, t_cr]
    # 410..412: invoke-virtual {v7, v8}, Class.getDeclaredField(String)Field (op 0x6e)
    b2 += encode_invoke(0x6E, m_getdf, [7, 8])
    # 413: move-result-object v7 (op 0x0c)
    b2 += [(7 << 8) | 0x0C]
    # 414: const/4 v8, 0 (null for static Field.get)
    b2 += [(0 << 12) | (8 << 8) | 0x12]
    # 415..417: invoke-virtual {v7, v8}, Field.get(Object)Object (op 0x6e)
    b2 += encode_invoke(0x6E, m_fget, [7, 8])
    # 418: move-result-object v7 (op 0x0c)
    b2 += [(7 << 8) | 0x0C]
    # 419: reachable nop
    b2 += [0x0000]
    # 420..421: goto/16 :322 (offset = 322 - 420 = -98)
    b2 += [0x0029, (-98) & 0xFFFF]
    # 422..435: fill-array-data payload (even PC 422, 14 units): "NOISE_REDUCTION_MODE"
    key_name = b"NOISE_REDUCTION_MODE"
    assert len(key_name) == 20
    payload = [0x0300, 1, 20, 0] + list(struct.unpack("<10H", key_name))
    assert len(payload) == 14
    b2 += payload
    assert len(b2) == 41, f"b2 len={len(b2)}"

    # Write into dex2
    struct.pack_into(f"<{len(b1)}H", dex2, insns_base + 306 * 2, *b1)
    struct.pack_into(f"<{len(b2)}H", dex2, insns_base + 395 * 2, *b2)

    # Recompute DEX SHA-1 (12..32 over 32..) and Adler-32 (8..12 over 12..)
    sha1 = hashlib.sha1(dex2[32:]).digest()
    dex2[12:32] = sha1
    adler = zlib.adler32(dex2[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", dex2, 8, adler)
    print(f"Patched classes2.dex checksum={hex(adler)} sha1={sha1.hex()[:16]}...")

    # Patch classes2.dex in-place inside a copy of SRC_APK, preserving 4096-byte alignment, then re-sign v2/v3
    raw = bytearray(open(SRC_APK, "rb").read())
    lh = info.header_offset
    assert raw[lh:lh + 4] == b"PK\x03\x04"
    fname_len, extra_len = struct.unpack_from("<HH", raw, lh + 26)
    data_off = lh + 30 + fname_len + extra_len
    assert len(dex2) == info.file_size
    raw[data_off:data_off + len(dex2)] = dex2

    # Update CRC-32 in local file header and central directory header for classes2.dex
    new_crc = zlib.crc32(dex2) & 0xFFFFFFFF
    struct.pack_into("<I", raw, lh + 14, new_crc)
    # Locate central directory entry for classes2.dex
    eocd_pos = raw.rfind(b"PK\x05\x06")
    assert eocd_pos > 0
    cd_size, cd_off = struct.unpack_from("<II", raw, eocd_pos + 12)
    pos = cd_off
    found_cd = False
    while pos < cd_off + cd_size:
        assert raw[pos:pos + 4] == b"PK\x01\x02"
        fn_l, ex_l, cm_l = struct.unpack_from("<HHH", raw, pos + 28)
        name = raw[pos + 46:pos + 46 + fn_l].decode("utf-8", "replace")
        if name == "classes2.dex":
            struct.pack_into("<I", raw, pos + 16, new_crc)
            found_cd = True
            break
        pos += 46 + fn_l + ex_l + cm_l
    assert found_cd, "classes2.dex central directory entry not found"

    # Strip old APK Signing Block (between last entry end and cd_off) before re-signing if needed
    # sign_apk_v2_v3 expects unsigned zip (or replaces existing APK Sig Block cleanly) - check!
    priv_key = serialization.load_pem_private_key(open(KEY_PEM, "rb").read(), password=None)
    cert_bytes = open(CERT_DER, "rb").read()
    # Strip existing APK Sig Block 42 if present so sign_apk_v2_v3 inserts a fresh single block
    if cd_off >= 24 and raw[cd_off - 16:cd_off] == b"APK Sig Block 42":
        blk_size = struct.unpack_from("<Q", raw, cd_off - 24)[0]
        blk_start = cd_off - blk_size - 8
        assert blk_start >= 0
        delta = cd_off - blk_start
        del raw[blk_start:cd_off]
        eocd_pos = raw.rfind(b"PK\x05\x06")
        struct.pack_into("<I", raw, eocd_pos + 16, cd_off - delta)
        print(f"Stripped old APK Sig Block ({delta} bytes)")

    signed = sign_apk_v2_v3(bytes(raw), priv_key, cert_bytes)
    with open(OUT_APK, "wb") as f:
        f.write(signed)
    print(f"Wrote signed APK: {OUT_APK} ({len(signed)} bytes, crc32={hex(new_crc)})")

if __name__ == "__main__":
    main()

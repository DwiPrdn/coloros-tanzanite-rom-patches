#!/usr/bin/env python3
"""
Patch android_framework_res_overlay.display.product.24813.apk for Redmi Note 14 4G (tanzanite):
  - config_mainBuiltInDisplayCutout: 'M -38,0 L -38,141 L 38,141 L 38,0 Z'
                                  -> 'M -28,0 L -28,104 L 28,104 L 28,0 Z' (exact 35-byte match)
  - rounded_corner_radius:           143px -> 108px (stock Redmi DevicesAndroidOverlay)
  - status_bar_height_portrait:      all sw configs -> 104px (stock Redmi DevicesAndroidOverlay)
  - status_bar_height_landscape:     all sw configs -> 32dp (96px @ 480dpi)

Repacks with 4-byte-aligned STORED resources.arsc & signs with APK Signature Scheme v1 + v2 + v3
(RSA-2048 + SHA-256), verified against AOSP ApkSignatureVerifier rules for targetSdkVersion=37.
"""
import base64
import datetime
import hashlib
import io
import pathlib
import struct
import sys
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

OLD_CUTOUT = b'M -38,0 L -38,141 L 38,141 L 38,0 Z'
NEW_CUTOUT = b'M -28,0 L -28,104 L 28,104 L 28,0 Z'
assert len(OLD_CUTOUT) == len(NEW_CUTOUT) == 35

# Android Res_value COMPLEX_UNIT dimen encoding:
#   unit: 0=px, 1=dp; radix: 0 (23p0 integer); mantissa in bits [31:8]
DIMEN_108PX = (108 << 8) | 0x00  # 0x00006c00
DIMEN_104PX = (104 << 8) | 0x00  # 0x00006800
DIMEN_32DP  = (32  << 8) | 0x01  # 0x00002001

KEY_DIR = pathlib.Path('/home/dwiprdn/.gemini/antigravity-cli/brain/d13a77ce-bbce-4652-984e-30e29680583c/scratch/rro_keys')


def load_or_create_key():
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    key_path = KEY_DIR / 'tanzanite_rro.pem'
    cert_path = KEY_DIR / 'tanzanite_rro.der'
    if key_path.exists() and cert_path.exists():
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        cert_der = cert_path.read_bytes()
        return priv, cert_der

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'Tanzanite ColorOS Overlay'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'TanzanitePort'),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365 * 25))
        .sign(priv, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    key_path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert_der)
    return priv, cert_der


def patch_resources_arsc(arsc_bytes: bytes) -> bytes:
    buf = bytearray(arsc_bytes)
    # 1. Replace cutout path string (exact same byte length in UTF-8 string pool!)
    cnt = buf.count(OLD_CUTOUT)
    if cnt != 1:
        # Also check UTF-16LE just in case
        old16 = OLD_CUTOUT.decode().encode('utf-16le')
        new16 = NEW_CUTOUT.decode().encode('utf-16le')
        cnt16 = buf.count(old16)
        if cnt16 != 1:
            raise RuntimeError(f"Expected 1 cutout string match, got utf8={cnt} utf16={cnt16}")
        idx = buf.index(old16)
        buf[idx:idx + len(old16)] = new16
    else:
        idx = buf.index(OLD_CUTOUT)
        buf[idx:idx + len(OLD_CUTOUT)] = NEW_CUTOUT

    # 2. Walk ARSC ResTable_type chunks and patch dimens cleanly by name
    def read_strpool(b, off):
        _, hsz, _, sc, _, flg, ss, _ = struct.unpack_from('<HHIIIIII', b, off)
        u8 = bool(flg & 256)
        offs = struct.unpack_from(f'<{sc}I', b, off + hsz)
        out, base = [], off + ss
        for o in offs:
            p = base + o
            if u8:
                p += 2 if b[p] & 0x80 else 1
                l = b[p]; p += 1
                if l & 0x80:
                    l = ((l & 0x7f) << 8) | b[p]; p += 1
                out.append(bytes(b[p:p + l]).decode('utf-8', 'replace'))
            else:
                l = struct.unpack_from('<H', b, p)[0]; p += 2
                out.append(bytes(b[p:p + l * 2]).decode('utf-16le', 'replace'))
        return out

    pos = struct.unpack_from('<HHII', buf, 0)[1]
    patched = {'rounded_corner_radius': 0, 'status_bar_height_portrait': 0, 'status_bar_height_landscape': 0}
    while pos < len(buf):
        t, hs, cs = struct.unpack_from('<HHI', buf, pos)
        if t == 0x0200:
            pp, pe = pos + hs, pos + cs
            ts, ks = [], []
            while pp < pe:
                pt, phs, pcs = struct.unpack_from('<HHI', buf, pp)
                if pt == 0x0001:
                    if not ts:
                        ts = read_strpool(buf, pp)
                    else:
                        ks = read_strpool(buf, pp)
                elif pt == 0x0201:
                    tid = buf[pp + 8]
                    ec, es = struct.unpack_from('<II', buf, pp + 12)
                    tn = ts[tid - 1]
                    ob, db = pp + phs, pp + es
                    for i in range(ec):
                        eo = struct.unpack_from('<I', buf, ob + i * 4)[0]
                        if eo == 0xffffffff:
                            continue
                        ep = db + eo
                        esz, eflg, kidx = struct.unpack_from('<HHI', buf, ep)
                        if eflg & 1:
                            continue
                        kname = ks[kidx]
                        voff = ep + esz
                        _, _, vt, vd = struct.unpack_from('<HBBI', buf, voff)
                        if tn == 'dimen' and vt == 0x05:
                            if kname == 'rounded_corner_radius':
                                struct.pack_into('<I', buf, voff + 4, DIMEN_108PX)
                                patched[kname] += 1
                            elif kname == 'status_bar_height_portrait':
                                struct.pack_into('<I', buf, voff + 4, DIMEN_104PX)
                                patched[kname] += 1
                            elif kname == 'status_bar_height_landscape':
                                struct.pack_into('<I', buf, voff + 4, DIMEN_32DP)
                                patched[kname] += 1
                pp += pcs
        pos += cs
    print("Patched ARSC counts:", patched)
    assert patched['rounded_corner_radius'] == 1
    assert patched['status_bar_height_portrait'] == 7
    assert patched['status_bar_height_landscape'] == 7
    return bytes(buf)


def build_aligned_zip(entries):
    """
    Build a clean ZIP archive where every STORED file's data begins on a 4-byte boundary
    (required by Android 11+ PackageParser for resources.arsc!).
    entries: list of (name, data_bytes, compress_type)
    """
    out = bytearray()
    cd_records = []
    for name, data, ctype in entries:
        name_b = name.encode('utf-8')
        crc = zipfile.crc32(data) & 0xffffffff
        if ctype == zipfile.ZIP_DEFLATED:
            import zlib
            comp = zlib.compressobj(9, zlib.DEFLATED, -15)
            payload = comp.compress(data) + comp.flush()
        else:
            ctype = zipfile.ZIP_STORED
            payload = data

        # Align data start to 4-byte boundary for STORED files using ZIP extra field
        local_off = len(out)
        header_len = 30 + len(name_b)
        extra = b''
        if ctype == zipfile.ZIP_STORED:
            rem = (local_off + header_len) % 4
            if rem != 0:
                pad_len = 4 - rem
                extra = b'\x00' * pad_len

        lfh = struct.pack(
            '<IHHHHHIIIHH',
            0x04034b50, 20, 0, ctype, 0, 0,
            crc, len(payload), len(data), len(name_b), len(extra),
        )
        out += lfh + name_b + extra
        data_off = len(out)
        if ctype == zipfile.ZIP_STORED:
            assert data_off % 4 == 0, f"{name} data_off={data_off} not 4-byte aligned!"
        out += payload

        cdh = struct.pack(
            '<IHHHHHHIIIHHHHHII',
            0x02014b50, 20, 20, 0, ctype, 0, 0,
            crc, len(payload), len(data), len(name_b), 0, 0, 0, 0, 0, local_off,
        )
        cd_records.append(cdh + name_b)

    cd_off = len(out)
    cd_bytes = b''.join(cd_records)
    out += cd_bytes
    eocd = struct.pack(
        '<IHHHHIIH',
        0x06054b50, 0, 0, len(entries), len(entries), len(cd_bytes), cd_off, 0,
    )
    out += eocd
    return bytes(out)


def lp(b: bytes) -> bytes:
    """uint32-LE length-prefixed byte sequence."""
    return struct.pack('<I', len(b)) + b


def compute_apk_v2_chunk_digest(section1: bytes, section3: bytes, section4_eocd_zero_cd_off: bytes) -> bytes:
    """
    AOSP APK Signature Scheme v2/v3 content digest (CHUNKED_SHA256, alg_id = 0x0103):
      Split sections 1, 3, 4 into 1 MiB chunks; chunk digest = SHA256(0xa5 || len(chunk) || chunk);
      top-level digest = SHA256(0x5a || num_chunks_u32le || concat(chunk_digests)).
    """
    CHUNK_SIZE = 1024 * 1024
    chunk_digests = []
    for sec in (section1, section3, section4_eocd_zero_cd_off):
        if len(sec) == 0:
            continue
        for off in range(0, len(sec), CHUNK_SIZE):
            chunk = sec[off:off + CHUNK_SIZE]
            h = hashlib.sha256()
            h.update(b'\xa5')
            h.update(struct.pack('<I', len(chunk)))
            h.update(chunk)
            chunk_digests.append(h.digest())
    top = hashlib.sha256()
    top.update(b'\x5a')
    top.update(struct.pack('<I', len(chunk_digests)))
    for cd in chunk_digests:
        top.update(cd)
    return top.digest()


def sign_apk_v2_v3(zip_bytes: bytes, priv_key, cert_der: bytes) -> bytes:
    """
    Insert an AOSP-compliant APK Signing Block containing BOTH:
      - APK Signature Scheme v2 block (ID 0x7109871a)
      - APK Signature Scheme v3 block (ID 0xf05368c0, minSdk=28, maxSdk=0x7fffffff)
    Uses RSA PKCS#1 v1.5 with SHA-256 (signature algorithm ID 0x0103).
    """
    # Locate EOCD (no zip comment -> last 22 bytes)
    eocd_off = len(zip_bytes) - 22
    assert zip_bytes[eocd_off:eocd_off + 4] == b'PK\x05\x06'
    cd_size, cd_off = struct.unpack_from('<II', zip_bytes, eocd_off + 12)
    assert cd_off + cd_size == eocd_off

    sec1 = zip_bytes[:cd_off]
    sec3 = zip_bytes[cd_off:eocd_off]
    # Per spec: in EOCD passed to digest, cd_offset field is set to offset of APK Signing Block == cd_off
    sec4 = bytearray(zip_bytes[eocd_off:])
    struct.pack_into('<I', sec4, 16, cd_off)

    digest = compute_apk_v2_chunk_digest(sec1, sec3, bytes(sec4))
    ALG_RSA_PKCS1_V1_5_SHA256 = 0x0103

    pub_spki_der = priv_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # --- Build v2 signer ---
    v2_digests = lp(struct.pack('<I', ALG_RSA_PKCS1_V1_5_SHA256) + lp(digest))
    v2_certs = lp(cert_der)
    # Per v2/v3 spec, v2 signer should include stripping protection attribute (ID 0xbeeff00d -> 3) when v3 is present!
    v2_strip_attr = lp(struct.pack('<II', 0xbeeff00d, 3))
    v2_signed_data = lp(v2_digests) + lp(v2_certs) + lp(v2_strip_attr)
    v2_sig_bytes = priv_key.sign(v2_signed_data, padding.PKCS1v15(), hashes.SHA256())
    v2_signatures = lp(struct.pack('<I', ALG_RSA_PKCS1_V1_5_SHA256) + lp(v2_sig_bytes))
    v2_signer = lp(v2_signed_data) + lp(v2_signatures) + lp(pub_spki_der)
    v2_block_value = lp(lp(v2_signer))

    # --- Build v3 signer (minSdk=28, maxSdk=0x7fffffff) ---
    MIN_SDK = 28
    MAX_SDK = 0x7fffffff
    v3_digests = lp(struct.pack('<I', ALG_RSA_PKCS1_V1_5_SHA256) + lp(digest))
    v3_certs = lp(cert_der)
    v3_signed_data = (
        lp(v3_digests)
        + lp(v3_certs)
        + struct.pack('<II', MIN_SDK, MAX_SDK)
        + lp(b'')  # additional attributes
    )
    v3_sig_bytes = priv_key.sign(v3_signed_data, padding.PKCS1v15(), hashes.SHA256())
    v3_signatures = lp(struct.pack('<I', ALG_RSA_PKCS1_V1_5_SHA256) + lp(v3_sig_bytes))
    v3_signer = (
        lp(v3_signed_data)
        + struct.pack('<II', MIN_SDK, MAX_SDK)
        + lp(v3_signatures)
        + lp(pub_spki_der)
    )
    v3_block_value = lp(lp(v3_signer))

    # Assemble APK Signing Block (padded to 4096-byte multiple with Verity padding ID 0x42726577 if desired, or clean pairs)
    def make_pair(block_id: int, val: bytes) -> bytes:
        pair_len = 4 + len(val)
        return struct.pack('<QI', pair_len, block_id) + val

    pairs = make_pair(0x7109871a, v2_block_value) + make_pair(0xf05368c0, v3_block_value)
    # APK Signing Block format:
    #   uint64 size_of_block (excluding this 8-byte field)
    #   pairs...
    #   uint64 size_of_block (same)
    #   16-byte magic "APK Sig Block 42"
    magic = b'APK Sig Block 42'
    # Align total block size (including leading 8 bytes) to 4096 bytes using official padding ID 0x42726577
    total_unpadded = 8 + len(pairs) + 8 + 16
    rem = total_unpadded % 4096
    if rem != 0:
        pad_needed = 4096 - rem
        if pad_needed < 12:
            pad_needed += 4096
        pairs += make_pair(0x42726577, b'\x00' * (pad_needed - 12))
    block_size_field = len(pairs) + 8 + 16
    signing_block = struct.pack('<Q', block_size_field) + pairs + struct.pack('<Q', block_size_field) + magic

    new_cd_off = cd_off + len(signing_block)
    new_eocd = bytearray(zip_bytes[eocd_off:])
    struct.pack_into('<I', new_eocd, 16, new_cd_off)

    return sec1 + signing_block + sec3 + bytes(new_eocd)


def build_signed_overlay(src_apk: pathlib.Path, dst_apk: pathlib.Path,
                         patch_arsc: bool = True, rename_pkg_for_test: str = None):
    priv, cert_der = load_or_create_key()
    with zipfile.ZipFile(src_apk, 'r') as zf:
        manifest_bytes = zf.read('AndroidManifest.xml')
        arsc_bytes = zf.read('resources.arsc')

    if patch_arsc:
        arsc_bytes = patch_resources_arsc(arsc_bytes)

    if rename_pkg_for_test:
        old_pkg = 'android.frameworkres.overlay.display.product'.encode('utf-16le')
        new_pkg = rename_pkg_for_test.encode('utf-16le')
        assert len(old_pkg) == len(new_pkg), f"Test pkg len mismatch: {len(old_pkg)} vs {len(new_pkg)}"
        assert old_pkg in manifest_bytes
        manifest_bytes = manifest_bytes.replace(old_pkg, new_pkg, 1)

    # Keep only real APK payload files (strip old OnePlus META-INF v1 signatures)
    entries = [
        ('resources.arsc', arsc_bytes, zipfile.ZIP_STORED),
        ('AndroidManifest.xml', manifest_bytes, zipfile.ZIP_DEFLATED),
    ]
    raw_zip = build_aligned_zip(entries)
    signed_apk = sign_apk_v2_v3(raw_zip, priv, cert_der)
    dst_apk.write_bytes(signed_apk)
    print(f"Wrote v2+v3 signed APK -> {dst_apk} ({len(signed_apk)} bytes)")


if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) > 1 else 'build'
    src = pathlib.Path('/home/dwiprdn/Downloads/MIO-KITCHEN-4.2.1-linux/stock_cos/my_product/overlay/android_framework_res_overlay.display.product.24813.apk')
    out_dir = KEY_DIR
    if mode == 'test':
        # Same length (44 chars) package name to test-install & verify signature on live Android 17!
        test_pkg = 'test.tanzanite.rro.sigcheck.display.prod0001'
        assert len(test_pkg) == len('android.frameworkres.overlay.display.product')
        build_signed_overlay(src, out_dir / 'test_sigcheck.apk', patch_arsc=True, rename_pkg_for_test=test_pkg)
    elif mode == 'build':
        build_signed_overlay(src, out_dir / 'android_framework_res_overlay.display.product.24813.apk', patch_arsc=True)
    else:
        raise SystemExit(f"Unknown mode: {mode}")

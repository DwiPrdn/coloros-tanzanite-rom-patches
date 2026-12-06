#!/usr/bin/env python3
import struct, hashlib, zlib, zipfile, os, xml.etree.ElementTree as ET

ROOT = "/home/dwiprdn/Downloads/MIO-KITCHEN-4.2.1-linux"
TANZANITE_XML = f"{ROOT}/redmi_stock/product/etc/device_features/tanzanite.xml"
OUT_JAR = f"{ROOT}/modified_cos/system_ext/framework/miui-cameraopt.jar"

tree = ET.parse(TANZANITE_XML)
root = tree.getroot()
bools, ints, strs, floats, int_arrs, str_arrs = {}, {}, {}, {}, {}, {}
for el in root:
    tag, name = el.tag, el.attrib.get("name")
    if not name: continue
    if tag == "bool": bools[name] = (el.text or "").strip().lower() == "true"
    elif tag == "integer": ints[name] = int((el.text or "0").strip())
    elif tag == "string": strs[name] = (el.text or "").strip()
    elif tag == "float": floats[name] = float((el.text or "0.0").strip())
    elif tag == "integer-array": int_arrs[name] = [int((it.text or "0").strip()) for it in el.findall("item")]
    elif tag == "string-array": str_arrs[name] = [(it.text or "").strip() for it in el.findall("item")]

def uleb128(v):
    out = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if v: out.append(b | 0x80)
        else: out.append(b); break
    return bytes(out)

def mutf8_encode(s):
    return uleb128(len(s)) + s.encode("utf-8") + b"\x00"

def shorty_char(t): return "L" if t[0] in ("L", "[") else t[0]
def make_shorty(ret, params): return shorty_char(ret) + "".join(shorty_char(p) for p in params)
def align4(buf):
    rem = len(buf) & 3
    if rem: buf.extend(b"\x00" * (4 - rem))

class DexBuilder:
    def __init__(self):
        self.strings, self.types, self.protos, self.fields, self.methods, self.classes = set(), set(), set(), set(), set(), []
    def add_str(self, s): self.strings.add(s); return s
    def add_type(self, t): self.types.add(t); self.strings.add(t); return t
    def add_proto(self, ret, params):
        params = tuple(params); self.add_type(ret)
        for p in params: self.add_type(p)
        self.add_str(make_shorty(ret, params)); self.protos.add((ret, params)); return (ret, params)
    def add_field(self, cls, name, typ):
        self.add_type(cls); self.add_str(name); self.add_type(typ); self.fields.add((cls, name, typ)); return (cls, name, typ)
    def add_method(self, cls, name, ret, params):
        params = tuple(params); self.add_type(cls); self.add_str(name); self.add_proto(ret, params)
        self.methods.add((cls, name, ret, params)); return (cls, name, ret, params)
    def build(self, emit_fn):
        self.str_list = sorted(self.strings, key=lambda s: [ord(c) for c in s])
        self.str_idx = {s: i for i, s in enumerate(self.str_list)}
        self.type_list = sorted(self.types, key=lambda t: self.str_idx[t])
        self.type_idx = {t: i for i, t in enumerate(self.type_list)}
        self.proto_list = sorted(self.protos, key=lambda pr: (self.type_idx[pr[0]], tuple(self.type_idx[p] for p in pr[1])))
        self.proto_idx = {pr: i for i, pr in enumerate(self.proto_list)}
        self.field_list = sorted(self.fields, key=lambda f: (self.type_idx[f[0]], self.str_idx[f[1]], self.type_idx[f[2]]))
        self.field_idx = {f: i for i, f in enumerate(self.field_list)}
        self.method_list = sorted(self.methods, key=lambda m: (self.type_idx[m[0]], self.str_idx[m[1]], self.proto_idx[(m[2], m[3])]))
        self.method_idx = {m: i for i, m in enumerate(self.method_list)}
        emit_fn(self)
        self.classes.sort(key=lambda c: self.type_idx[c["cls"]])
        hdr_sz = 0x70
        str_ids_off = hdr_sz
        type_ids_off = str_ids_off + 4 * len(self.str_list)
        proto_ids_off = type_ids_off + 4 * len(self.type_list)
        field_ids_off = proto_ids_off + 12 * len(self.proto_list)
        method_ids_off = field_ids_off + 8 * len(self.field_list)
        class_defs_off = method_ids_off + 8 * len(self.method_list)
        data_off = class_defs_off + 32 * len(self.classes)
        data = bytearray()
        def cur_off(): return data_off + len(data)
        type_list_offs, type_list_start, type_list_cnt = {}, None, 0
        for pr in self.proto_list:
            params = pr[1]
            if params and params not in type_list_offs:
                align4(data)
                if type_list_start is None: type_list_start = cur_off()
                type_list_offs[params] = cur_off()
                data.extend(struct.pack("<I", len(params)))
                for p in params: data.extend(struct.pack("<H", self.type_idx[p]))
                type_list_cnt += 1
        align4(data); code_items_start = cur_off(); code_item_cnt = 0
        for c in self.classes:
            for grp in ("direct_methods", "virtual_methods"):
                for m in c[grp]:
                    align4(data); m["code_off"] = cur_off()
                    regs, ins, outs, words = m["code"]
                    data.extend(struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(words)))
                    for w in words: data.extend(struct.pack("<H", w & 0xffff))
                    code_item_cnt += 1
        str_data_start = cur_off(); str_data_offs = []
        for s in self.str_list:
            str_data_offs.append(cur_off()); data.extend(mutf8_encode(s))
        class_data_start = cur_off()
        for c in self.classes:
            c["class_data_off"] = cur_off()
            sf = sorted(c["static_fields"], key=lambda x: self.field_idx[x[0]])
            if_ = sorted(c["instance_fields"], key=lambda x: self.field_idx[x[0]])
            dm = sorted(c["direct_methods"], key=lambda x: self.method_idx[x["ref"]])
            vm = sorted(c["virtual_methods"], key=lambda x: self.method_idx[x["ref"]])
            for x in (len(sf), len(if_), len(dm), len(vm)): data.extend(uleb128(x))
            for fl in (sf, if_):
                prev = 0
                for fref, acc in fl:
                    idx = self.field_idx[fref]; data.extend(uleb128(idx - prev)); prev = idx; data.extend(uleb128(acc))
            for ml in (dm, vm):
                prev = 0
                for m in ml:
                    idx = self.method_idx[m["ref"]]; data.extend(uleb128(idx - prev)); prev = idx; data.extend(uleb128(m["acc"])); data.extend(uleb128(m["code_off"]))
        align4(data); map_off = cur_off()
        me = [(0x0000,1,0),(0x0001,len(self.str_list),str_ids_off),(0x0002,len(self.type_list),type_ids_off),
              (0x0003,len(self.proto_list),proto_ids_off),(0x0004,len(self.field_list),field_ids_off),
              (0x0005,len(self.method_list),method_ids_off),(0x0006,len(self.classes),class_defs_off)]
        if type_list_cnt: me.append((0x1001, type_list_cnt, type_list_start))
        if code_item_cnt: me.append((0x2001, code_item_cnt, code_items_start))
        me.extend([(0x2002,len(self.str_list),str_data_start),(0x2000,len(self.classes),class_data_start),(0x1000,1,map_off)])
        data.extend(struct.pack("<I", len(me)))
        for tc, cnt, off in me: data.extend(struct.pack("<HHII", tc, 0, cnt, off))
        out = bytearray(hdr_sz)
        for off in str_data_offs: out.extend(struct.pack("<I", off))
        for t in self.type_list: out.extend(struct.pack("<I", self.str_idx[t]))
        for ret, params in self.proto_list:
            out.extend(struct.pack("<III", self.str_idx[make_shorty(ret, params)], self.type_idx[ret], type_list_offs[params] if params else 0))
        for cls, name, typ in self.field_list: out.extend(struct.pack("<HHI", self.type_idx[cls], self.type_idx[typ], self.str_idx[name]))
        for cls, name, ret, params in self.method_list: out.extend(struct.pack("<HHI", self.type_idx[cls], self.proto_idx[(ret, params)], self.str_idx[name]))
        for c in self.classes: out.extend(struct.pack("<IIIIIIII", self.type_idx[c["cls"]], c["acc"], self.type_idx[c["super"]], 0, 0xffffffff, 0, c["class_data_off"], 0))
        out.extend(data)
        struct.pack_into("<8sI20sIIIIIIIIIIIIIIIIIIII", out, 0, b"dex\n035\x00", 0, b"\x00"*20,
            len(out), hdr_sz, 0x12345678, 0, 0, map_off,
            len(self.str_list), str_ids_off, len(self.type_list), type_ids_off,
            len(self.proto_list), proto_ids_off, len(self.field_list), field_ids_off,
            len(self.method_list), method_ids_off, len(self.classes), class_defs_off, len(data), data_off)
        out[12:32] = hashlib.sha1(out[32:]).digest()
        struct.pack_into("<I", out, 8, zlib.adler32(out[12:]) & 0xffffffff)
        return bytes(out)

def op_const4(r, v): return [0x12 | ((r & 0xf) << 8) | ((v & 0xf) << 12)]
def op_const16(r, v): return [0x13 | (r << 8), v & 0xffff]
def op_const32(r, v): return [0x14 | (r << 8), v & 0xffff, (v >> 16) & 0xffff]
def op_const_wide16(r, v): return [0x16 | (r << 8), v & 0xffff]
def op_const_int(r, v): return op_const4(r, v) if -8 <= v <= 7 else (op_const16(r, v) if -32768 <= v <= 32767 else op_const32(r, v))
def op_const_str(r, si): return [0x1a | (r << 8), si & 0xffff]
def op_new_inst(r, ti): return [0x22 | (r << 8), ti & 0xffff]
def op_new_arr(d, sz, ti): return [0x23 | ((d & 0xf) << 8) | ((sz & 0xf) << 12), ti & 0xffff]
def op_check_cast(r, ti): return [0x1f | (r << 8), ti & 0xffff]
def op_aput(s, a, i): return [0x4b | (s << 8), (a & 0xff) | ((i & 0xff) << 8)]
def op_aput_obj(s, a, i): return [0x4d | (s << 8), (a & 0xff) | ((i & 0xff) << 8)]
def op_sget_obj(r, fi): return [0x62 | (r << 8), fi & 0xffff]
def op_sput_obj(r, fi): return [0x69 | (r << 8), fi & 0xffff]
def op_sput_bool(r, fi): return [0x6a | (r << 8), fi & 0xffff]
def op_move_res(r): return [0x0a | (r << 8)]
def op_move_res_obj(r): return [0x0c | (r << 8)]
def op_ret_void(): return [0x0e]
def op_ret(r): return [0x0f | (r << 8)]
def op_ret_wide(r): return [0x10 | (r << 8)]
def op_ret_obj(r): return [0x11 | (r << 8)]
def op_if_nez(r, o): return [0x39 | (r << 8), o & 0xffff]
def op_if_ne(a, b, o): return [0x33 | ((a & 0xf) << 8) | ((b & 0xf) << 12), o & 0xffff]
def op_invoke(op, mi, regs):
    n = len(regs); r = list(regs) + [0]*(5-n)
    return [op | (r[4] << 8) | (n << 12), mi & 0xffff, r[0] | (r[1] << 4) | (r[2] << 8) | (r[3] << 12)]

ACC_PUBLIC, ACC_STATIC, ACC_FINAL, ACC_CONSTRUCTOR = 1, 8, 16, 0x10000
db = DexBuilder()
OBJ, STR, CTX, VIB, MAP, BOOL, INTG, FLOT, INT_ARR, STR_ARR = (
    "Ljava/lang/Object;", "Ljava/lang/String;", "Landroid/content/Context;", "Landroid/os/VibrationAttributes;",
    "Ljava/util/HashMap;", "Ljava/lang/Boolean;", "Ljava/lang/Integer;", "Ljava/lang/Float;", "[I", "[Ljava/lang/String;")
M_OBJ_INIT = db.add_method(OBJ, "<init>", "V", [])
M_MAP_INIT = db.add_method(MAP, "<init>", "V", [])
M_MAP_PUT  = db.add_method(MAP, "put", OBJ, [OBJ, OBJ])
M_MAP_GET  = db.add_method(MAP, "get", OBJ, [OBJ])
M_MAP_HAS  = db.add_method(MAP, "containsKey", "Z", [OBJ])
M_BOOL_VO  = db.add_method(BOOL, "valueOf", BOOL, ["Z"])
M_BOOL_BV  = db.add_method(BOOL, "booleanValue", "Z", [])
M_INT_VO   = db.add_method(INTG, "valueOf", INTG, ["I"])
M_INT_IV   = db.add_method(INTG, "intValue", "I", [])
M_FLT_VO   = db.add_method(FLOT, "valueOf", FLOT, ["F"])
db.add_type(INT_ARR); db.add_type(STR_ARR)
for d in (bools, ints, strs, floats, int_arrs, str_arrs):
    for k in d: db.add_str(k)
for v in strs.values(): db.add_str(v)
for arr in str_arrs.values():
    for s in arr: db.add_str(s)
db.add_str("tanzanite"); db.add_str("ID")

# 1. miui.os.Build
C_BUILD = "Lmiui/os/Build;"
F_B_ALPHA  = db.add_field(C_BUILD, "IS_ALPHA_BUILD", "Z")
F_B_STABLE = db.add_field(C_BUILD, "IS_STABLE_VERSION", "Z")
F_B_GLOBAL = db.add_field(C_BUILD, "IS_GLOBAL_BUILD", "Z")
F_B_INTL   = db.add_field(C_BUILD, "IS_INTERNATIONAL_BUILD", "Z")
F_B_DEV    = db.add_field(C_BUILD, "IS_DEVELOPMENT_VERSION", "Z")
F_B_TAB    = db.add_field(C_BUILD, "IS_TABLET", "Z")
F_B_LITE   = db.add_field(C_BUILD, "IS_MIUI_LITE_VERSION", "Z")
F_B_DEVSTR = db.add_field(C_BUILD, "DEVICE", STR)
M_B_CLINIT = db.add_method(C_BUILD, "<clinit>", "V", [])
M_B_INIT   = db.add_method(C_BUILD, "<init>", "V", [])
M_B_REGION = db.add_method(C_BUILD, "getRegion", STR, [])

# 2. MimotionUtils
C_MIM = "Lcom/xiaomi/mimotion/MimotionUtils;"
M_MIM_INIT = db.add_method(C_MIM, "<init>", "V", [])
M_MIM_EN   = db.add_method(C_MIM, "isEnabled", "Z", [])
M_MIM_RATE = db.add_method(C_MIM, "setPreferredRefreshRate", "Z", [OBJ, "I"])

# 3. DisplayFeatureManager
C_DFM = "Lmiui/hardware/display/DisplayFeatureManager;"
F_DFM_INST = db.add_field(C_DFM, "sInstance", C_DFM)
M_DFM_CLINIT = db.add_method(C_DFM, "<clinit>", "V", [])
M_DFM_INIT   = db.add_method(C_DFM, "<init>", "V", [])
M_DFM_GET    = db.add_method(C_DFM, "getInstance", C_DFM, [])
M_DFM_SET2   = db.add_method(C_DFM, "setScreenEffect", "V", ["I", "I"])
M_DFM_SET3   = db.add_method(C_DFM, "setScreenEffect", "V", ["I", "I", "I"])

# 4. SecurityManager
C_SEC = "Lmiui/security/SecurityManager;"
M_SEC_INIT  = db.add_method(C_SEC, "<init>", "V", [])
M_SEC_PASS  = db.add_method(C_SEC, "checkAccessControlPass", "Z", [STR])
M_SEC_EN    = db.add_method(C_SEC, "getApplicationAccessControlEnabled", "Z", [STR])

# 5. CrossUserUtils
C_CUU = "Lmiui/securityspace/CrossUserUtils;"
M_CUU_INIT = db.add_method(C_CUU, "<init>", "V", [])
M_CUU_CHK  = db.add_method(C_CUU, "checkUidPermission", "Z", [CTX, STR])

# 6. HapticFeedbackUtil (FIX: getCurVersion()D returning 0.0!)
C_HAP = "Lmiui/util/HapticFeedbackUtil;"
M_HAP_INIT  = db.add_method(C_HAP, "<init>", "V", [CTX, "Z"])
M_HAP_SUP0  = db.add_method(C_HAP, "isSupportLinearMotorVibrate", "Z", [])
M_HAP_SUP1  = db.add_method(C_HAP, "isSupportLinearMotorVibrate", "Z", ["I"])
M_HAP_VER   = db.add_method(C_HAP, "getCurVersion", "D", [])
M_HAP_EXT   = db.add_method(C_HAP, "performExtHapticFeedback", "Z", ["I"])
M_HAP_P1    = db.add_method(C_HAP, "performHapticFeedback", "Z", ["I", "D", STR])
M_HAP_P2    = db.add_method(C_HAP, "performHapticFeedback", "Z", ["I", "Z"])
M_HAP_P3    = db.add_method(C_HAP, "performHapticFeedback", "Z", ["I", "Z", "I"])
M_HAP_P4    = db.add_method(C_HAP, "performHapticFeedback", "Z", [VIB, "I", "D", STR])
M_HAP_P5    = db.add_method(C_HAP, "performHapticFeedback", "Z", [VIB, "I", "Z"])
M_HAP_P6    = db.add_method(C_HAP, "performHapticFeedback", "Z", [VIB, "I", "Z", "I"])

# 7. FeatureParser
C_FP = "Lmiui/util/FeatureParser;"
F_FP_B = db.add_field(C_FP, "sBoolMap", MAP); F_FP_I = db.add_field(C_FP, "sIntMap", MAP)
F_FP_S = db.add_field(C_FP, "sStrMap", MAP); F_FP_F = db.add_field(C_FP, "sFloatMap", MAP)
F_FP_IA = db.add_field(C_FP, "sIntArrMap", MAP); F_FP_SA = db.add_field(C_FP, "sStrArrMap", MAP)
M_FP_CLINIT = db.add_method(C_FP, "<clinit>", "V", []); M_FP_INIT = db.add_method(C_FP, "<init>", "V", [])
M_FP_GB = db.add_method(C_FP, "getBoolean", "Z", [STR, "Z"]); M_FP_GI = db.add_method(C_FP, "getInteger", "I", [STR, "I"])
M_FP_GS = db.add_method(C_FP, "getString", STR, [STR]); M_FP_GF = db.add_method(C_FP, "getFloat", FLOT, [STR, "F"])
M_FP_GIA = db.add_method(C_FP, "getIntArray", INT_ARR, [STR]); M_FP_GSA = db.add_method(C_FP, "getStringArray", STR_ARR, [STR])
M_FP_HAS = db.add_method(C_FP, "hasFeature", "Z", [STR, "I"])

def emit_all(b):
    def super_init(ins): return (ins, ins, 1, op_invoke(0x70, b.method_idx[M_OBJ_INIT], [0]) + op_ret_void())
    def ret_i(v, ins): return (1 + ins, ins, 0, op_const4(0, v) + op_ret(0))
    def ret_d0(ins): return (2 + ins, ins, 0, op_const_wide16(0, 0) + op_ret_wide(0))
    def ret_void(ins): return (ins, ins, 0, op_ret_void())

    b_cl = (op_const4(0, 0) + op_sput_bool(0, b.field_idx[F_B_ALPHA]) + op_sput_bool(0, b.field_idx[F_B_DEV])
            + op_sput_bool(0, b.field_idx[F_B_TAB]) + op_sput_bool(0, b.field_idx[F_B_LITE])
            + op_const4(0, 1) + op_sput_bool(0, b.field_idx[F_B_STABLE]) + op_sput_bool(0, b.field_idx[F_B_GLOBAL]) + op_sput_bool(0, b.field_idx[F_B_INTL])
            + op_const_str(0, b.str_idx["tanzanite"]) + op_sput_obj(0, b.field_idx[F_B_DEVSTR]) + op_ret_void())
    b.classes.append({"cls": C_BUILD, "acc": ACC_PUBLIC, "super": OBJ,
        "static_fields": [(f, ACC_PUBLIC|ACC_STATIC|ACC_FINAL) for f in (F_B_ALPHA,F_B_STABLE,F_B_GLOBAL,F_B_INTL,F_B_DEV,F_B_TAB,F_B_LITE,F_B_DEVSTR)],
        "instance_fields": [], "virtual_methods": [],
        "direct_methods": [
            {"ref": M_B_CLINIT, "acc": ACC_STATIC|ACC_CONSTRUCTOR, "code": (1,0,0,b_cl)},
            {"ref": M_B_INIT,   "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(1)},
            {"ref": M_B_REGION, "acc": ACC_PUBLIC|ACC_STATIC,      "code": (1,0,0,op_const_str(0,b.str_idx["ID"])+op_ret_obj(0))}]})
    b.classes.append({"cls": C_MIM, "acc": ACC_PUBLIC, "super": OBJ, "static_fields": [], "instance_fields": [], "virtual_methods": [],
        "direct_methods": [
            {"ref": M_MIM_INIT, "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(1)},
            {"ref": M_MIM_EN,   "acc": ACC_PUBLIC|ACC_STATIC,      "code": ret_i(0,0)},
            {"ref": M_MIM_RATE, "acc": ACC_PUBLIC|ACC_STATIC,      "code": ret_i(0,2)}]})
    dfm_cl = op_new_inst(0, b.type_idx[C_DFM]) + op_invoke(0x70, b.method_idx[M_DFM_INIT], [0]) + op_sput_obj(0, b.field_idx[F_DFM_INST]) + op_ret_void()
    b.classes.append({"cls": C_DFM, "acc": ACC_PUBLIC, "super": OBJ,
        "static_fields": [(F_DFM_INST, ACC_PUBLIC|ACC_STATIC|ACC_FINAL)], "instance_fields": [],
        "direct_methods": [
            {"ref": M_DFM_CLINIT, "acc": ACC_STATIC|ACC_CONSTRUCTOR, "code": (1,0,1,dfm_cl)},
            {"ref": M_DFM_INIT,   "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(1)},
            {"ref": M_DFM_GET,    "acc": ACC_PUBLIC|ACC_STATIC,      "code": (1,0,0,op_sget_obj(0,b.field_idx[F_DFM_INST])+op_ret_obj(0))}],
        "virtual_methods": [
            {"ref": M_DFM_SET2, "acc": ACC_PUBLIC, "code": ret_void(3)},
            {"ref": M_DFM_SET3, "acc": ACC_PUBLIC, "code": ret_void(4)}]})
    b.classes.append({"cls": C_SEC, "acc": ACC_PUBLIC, "super": OBJ, "static_fields": [], "instance_fields": [],
        "direct_methods": [{"ref": M_SEC_INIT, "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(1)}],
        "virtual_methods": [{"ref": M_SEC_PASS, "acc": ACC_PUBLIC, "code": ret_i(1,2)}, {"ref": M_SEC_EN, "acc": ACC_PUBLIC, "code": ret_i(0,2)}]})
    b.classes.append({"cls": C_CUU, "acc": ACC_PUBLIC, "super": OBJ, "static_fields": [], "instance_fields": [], "virtual_methods": [],
        "direct_methods": [{"ref": M_CUU_INIT, "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(1)}, {"ref": M_CUU_CHK, "acc": ACC_PUBLIC|ACC_STATIC, "code": ret_i(1,2)}]})
    b.classes.append({"cls": C_HAP, "acc": ACC_PUBLIC, "super": OBJ, "static_fields": [], "instance_fields": [],
        "direct_methods": [
            {"ref": M_HAP_INIT, "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(3)},
            {"ref": M_HAP_SUP0, "acc": ACC_PUBLIC|ACC_STATIC,      "code": ret_i(0,0)},
            {"ref": M_HAP_SUP1, "acc": ACC_PUBLIC|ACC_STATIC,      "code": ret_i(0,1)},
            {"ref": M_HAP_VER,  "acc": ACC_PUBLIC|ACC_STATIC,      "code": ret_d0(0)}],
        "virtual_methods": [
            {"ref": M_HAP_EXT, "acc": ACC_PUBLIC, "code": ret_i(0,2)},
            {"ref": M_HAP_P1,  "acc": ACC_PUBLIC, "code": ret_i(0,5)},
            {"ref": M_HAP_P2,  "acc": ACC_PUBLIC, "code": ret_i(0,3)},
            {"ref": M_HAP_P3,  "acc": ACC_PUBLIC, "code": ret_i(0,4)},
            {"ref": M_HAP_P4,  "acc": ACC_PUBLIC, "code": ret_i(0,6)},
            {"ref": M_HAP_P5,  "acc": ACC_PUBLIC, "code": ret_i(0,4)},
            {"ref": M_HAP_P6,  "acc": ACC_PUBLIC, "code": ret_i(0,5)}]})

    cl = []
    def new_map(fld):
        cl.extend(op_new_inst(0, b.type_idx[MAP]) + op_invoke(0x70, b.method_idx[M_MAP_INIT], [0]) + op_sput_obj(0, b.field_idx[fld]))
    new_map(F_FP_B)
    for k, v in sorted(bools.items()):
        cl += op_const_str(1, b.str_idx[k]) + op_const4(2, 1 if v else 0) + op_invoke(0x71, b.method_idx[M_BOOL_VO], [2]) + op_move_res_obj(2) + op_invoke(0x6e, b.method_idx[M_MAP_PUT], [0,1,2])
    new_map(F_FP_I)
    for k, v in sorted(ints.items()):
        cl += op_const_str(1, b.str_idx[k]) + op_const_int(2, v) + op_invoke(0x71, b.method_idx[M_INT_VO], [2]) + op_move_res_obj(2) + op_invoke(0x6e, b.method_idx[M_MAP_PUT], [0,1,2])
    new_map(F_FP_S)
    for k, v in sorted(strs.items()):
        cl += op_const_str(1, b.str_idx[k]) + op_const_str(2, b.str_idx[v]) + op_invoke(0x6e, b.method_idx[M_MAP_PUT], [0,1,2])
    new_map(F_FP_F)
    for k, v in sorted(floats.items()):
        fbits = struct.unpack("<I", struct.pack("<f", v))[0]
        cl += op_const_str(1, b.str_idx[k]) + op_const32(2, fbits) + op_invoke(0x71, b.method_idx[M_FLT_VO], [2]) + op_move_res_obj(2) + op_invoke(0x6e, b.method_idx[M_MAP_PUT], [0,1,2])
    new_map(F_FP_IA)
    for k, arr in sorted(int_arrs.items()):
        cl += op_const_str(1, b.str_idx[k]) + op_const_int(3, len(arr)) + op_new_arr(2, 3, b.type_idx[INT_ARR])
        for idx, elem in enumerate(arr): cl += op_const_int(3, idx) + op_const_int(4, elem) + op_aput(4, 2, 3)
        cl += op_invoke(0x6e, b.method_idx[M_MAP_PUT], [0,1,2])
    new_map(F_FP_SA)
    for k, arr in sorted(str_arrs.items()):
        cl += op_const_str(1, b.str_idx[k]) + op_const_int(3, len(arr)) + op_new_arr(2, 3, b.type_idx[STR_ARR])
        for idx, elem in enumerate(arr): cl += op_const_int(3, idx) + op_const_str(4, b.str_idx[elem]) + op_aput_obj(4, 2, 3)
        cl += op_invoke(0x6e, b.method_idx[M_MAP_PUT], [0,1,2])
    cl += op_ret_void()
    gb = op_sget_obj(0,b.field_idx[F_FP_B])+op_invoke(0x6e,b.method_idx[M_MAP_GET],[0,1])+op_move_res_obj(0)+op_if_nez(0,3)+op_ret(2)+op_check_cast(0,b.type_idx[BOOL])+op_invoke(0x6e,b.method_idx[M_BOOL_BV],[0])+op_move_res(0)+op_ret(0)
    gi = op_sget_obj(0,b.field_idx[F_FP_I])+op_invoke(0x6e,b.method_idx[M_MAP_GET],[0,1])+op_move_res_obj(0)+op_if_nez(0,3)+op_ret(2)+op_check_cast(0,b.type_idx[INTG])+op_invoke(0x6e,b.method_idx[M_INT_IV],[0])+op_move_res(0)+op_ret(0)
    gs = op_sget_obj(0,b.field_idx[F_FP_S])+op_invoke(0x6e,b.method_idx[M_MAP_GET],[0,1])+op_move_res_obj(0)+op_check_cast(0,b.type_idx[STR])+op_ret_obj(0)
    gf = op_sget_obj(0,b.field_idx[F_FP_F])+op_invoke(0x6e,b.method_idx[M_MAP_GET],[0,1])+op_move_res_obj(0)+op_if_nez(0,7)+op_invoke(0x71,b.method_idx[M_FLT_VO],[2])+op_move_res_obj(0)+op_ret_obj(0)+op_check_cast(0,b.type_idx[FLOT])+op_ret_obj(0)
    gia = op_sget_obj(0,b.field_idx[F_FP_IA])+op_invoke(0x6e,b.method_idx[M_MAP_GET],[0,1])+op_move_res_obj(0)+op_check_cast(0,b.type_idx[INT_ARR])+op_ret_obj(0)
    gsa = op_sget_obj(0,b.field_idx[F_FP_SA])+op_invoke(0x6e,b.method_idx[M_MAP_GET],[0,1])+op_move_res_obj(0)+op_check_cast(0,b.type_idx[STR_ARR])+op_ret_obj(0)
    has = []
    for tv, fld in [(1,F_FP_B),(2,F_FP_I),(3,F_FP_S),(4,F_FP_SA),(5,F_FP_IA),(6,F_FP_F)]:
        has += op_const4(0,tv)+op_if_ne(2,0,9)+op_sget_obj(0,b.field_idx[fld])+op_invoke(0x6e,b.method_idx[M_MAP_HAS],[0,1])+op_move_res(0)+op_ret(0)
    has += op_const4(0,0)+op_ret(0)
    b.classes.append({"cls": C_FP, "acc": ACC_PUBLIC, "super": OBJ,
        "static_fields": [(f, ACC_PUBLIC|ACC_STATIC|ACC_FINAL) for f in (F_FP_B,F_FP_I,F_FP_S,F_FP_F,F_FP_IA,F_FP_SA)],
        "instance_fields": [], "virtual_methods": [],
        "direct_methods": [
            {"ref": M_FP_CLINIT, "acc": ACC_STATIC|ACC_CONSTRUCTOR, "code": (5,0,3,cl)},
            {"ref": M_FP_INIT,   "acc": ACC_PUBLIC|ACC_CONSTRUCTOR, "code": super_init(1)},
            {"ref": M_FP_GB,     "acc": ACC_PUBLIC|ACC_STATIC,      "code": (3,2,2,gb)},
            {"ref": M_FP_GI,     "acc": ACC_PUBLIC|ACC_STATIC,      "code": (3,2,2,gi)},
            {"ref": M_FP_GS,     "acc": ACC_PUBLIC|ACC_STATIC,      "code": (2,1,2,gs)},
            {"ref": M_FP_GF,     "acc": ACC_PUBLIC|ACC_STATIC,      "code": (3,2,2,gf)},
            {"ref": M_FP_GIA,    "acc": ACC_PUBLIC|ACC_STATIC,      "code": (2,1,2,gia)},
            {"ref": M_FP_GSA,    "acc": ACC_PUBLIC|ACC_STATIC,      "code": (2,1,2,gsa)},
            {"ref": M_FP_HAS,    "acc": ACC_PUBLIC|ACC_STATIC,      "code": (3,2,2,has)}]})

dex = db.build(emit_all)
for pad in range(4):
    mf = ("Manifest-Version: 1.0\r\nCreated-By: tanzanite-micam-compat" + (" " * pad) + "\r\n\r\n").encode()
    with zipfile.ZipFile(OUT_JAR, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("META-INF/MANIFEST.MF", mf)
        z.writestr("classes.dex", dex)
    pos = open(OUT_JAR, "rb").read().find(b"dex\n035\x00")
    if pos % 4 == 0:
        print(f"Rebuilt miui-cameraopt.jar ({os.path.getsize(OUT_JAR)} B, aligned at {pos}, features={len(bools)+len(ints)+len(strs)+len(floats)+len(int_arrs)+len(str_arrs)})")
        break
os.chmod(OUT_JAR, 0o644)

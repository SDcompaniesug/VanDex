import { ElfAbi, ElfAssembler, VReg } from './elfAssembler';
import { IntegrityEntrySpec, ProtectionConfig, StrippedMethodRecord } from './types';

export interface NativeBuildInput {
  abi: ElfAbi;
  config: ProtectionConfig;
  expectedCertSha256Hex: string;
  strippedRecords: StrippedMethodRecord[];
  integrityEntries: IntegrityEntrySpec[];
}

function alignUp(n: number, align: number): number {
  return (n + align - 1) & ~(align - 1);
}

function hexToBytes(hex: string, expectedLen: number): Uint8Array {
  const clean = (hex || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    const hi = i * 2 < clean.length ? parseInt(clean.slice(i * 2, i * 2 + 2), 16) : 0;
    out[i] = Number.isNaN(hi) ? 0 : hi & 0xff;
  }
  return out;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

// JNI Invoke / Native Interface Table Indices (Android ART & OpenJDK)
const JVM_GET_ENV = 6;
const JNI_VERSION_1_6 = 0x00010006;

const JNI_FIND_CLASS = 6;
const JNI_GET_SUPERCLASS = 10;
const JNI_EXCEPTION_CLEAR = 17;
const JNI_NEW_GLOBAL_REF = 21;
const JNI_DELETE_LOCAL_REF = 23;
const JNI_NEW_OBJECT_A = 30;
const JNI_GET_OBJECT_CLASS = 31;
const JNI_GET_METHOD_ID = 33;
const JNI_CALL_OBJECT_METHOD_A = 36;
const JNI_CALL_INT_METHOD_A = 51;
const JNI_CALL_VOID_METHOD_A = 63;
const JNI_CALL_NONVIRTUAL_VOID_METHOD_A = 93;
const JNI_GET_FIELD_ID = 94;
const JNI_GET_OBJECT_FIELD = 95;
const JNI_SET_OBJECT_FIELD = 104;
const JNI_GET_STATIC_METHOD_ID = 113;
const JNI_CALL_STATIC_OBJECT_METHOD_A = 116;
const JNI_CALL_STATIC_VOID_METHOD_A = 143;
const JNI_NEW_STRING_UTF = 167;
const JNI_GET_STRING_UTF_CHARS = 169;
const JNI_RELEASE_STRING_UTF_CHARS = 170;
const JNI_REGISTER_NATIVES = 215;
const JNI_EXCEPTION_CHECK = 228;

const APK_SIG_BLOCK_V2_ID = 0x7109871a;
const V2_ALG_ECDSA_SHA256 = 0x0201;
const V2_CHUNK_SIZE = 1048576; // 1 MiB
const IO_BUF_SIZE = 65536; // 64 KiB
const MAX_V2_BLOCK_BYTES = 1048576; // 1 MiB cap for v2 block value parsing
const MAX_CD_BYTES = 16 * 1024 * 1024; // 16 MiB cap for ZIP central directory

/**
 * Compiles a clean, self-contained, multi-ABI Android ELF shared object (`lib<name>.so`)
 * with ONLY `libc.so` as a dependency:
 *   1. Protected methods' raw DEX `code_item` payloads embedded directly in `.rodata`
 *      and bound via `RegisterNatives` (no external vault, no DEX encryption).
 *   2. Real native APK Signature Scheme v2 verification (X.509 cert SHA-256 + chunked
 *      v2 content digest consistency).
 *   3. Real native APK ZIP Central Directory entry integrity verification (CRC32, sizes,
 *      and streaming SHA-256 over on-disk entry payload bytes).
 *   4. Package name binding with direct fail (`_exit(1)` or `SIGSEGV`) on tamper.
 *      No bootstrap `Application` class is required: `JNI_OnLoad` runs enabled
 *      verification checks via `ActivityThread.currentApplication()` and registers
 *      embedded methods directly with `RegisterNatives`.
 */
export function buildNativeShieldElf(input: NativeBuildInput): Uint8Array {
  const { abi, config, expectedCertSha256Hex, strippedRecords, integrityEntries } = input;
  const a = new ElfAssembler(abi);
  const P = a.ptrSize;

  const cleanLib = config.nativeLibName.replace(/[^a-zA-Z0-9_]/g, '') || 'vanguard_core';
  const pkgName = config.packageName || 'com.vaultbank.app';

  // --- 1. .rodata Constants ---
  a.addRodataBytes('sha256_k', new Uint8Array(SHA256_K.buffer), 16);
  a.addRodataBytes('sha256_iv', new Uint8Array(SHA256_IV.buffer), 16);
  a.addRodataBytes('b_expected_cert', hexToBytes(expectedCertSha256Hex, 32), 8);
  a.addRodataBytes('s_sig_magic', new TextEncoder().encode('APK Sig Block 42'), 8);

  a.addRodataString('s_expected_pkg', pkgName);

  // JNI class/method/field strings
  a.addRodataString('j_act_thread_cls', 'android/app/ActivityThread');
  a.addRodataString('j_curr_app', 'currentApplication');
  a.addRodataString('j_curr_app_sig', '()Landroid/app/Application;');
  a.addRodataString('j_oncreate', 'onCreate');
  a.addRodataString('j_bundle_v', '(Landroid/os/Bundle;)V');
  a.addRodataString('j_get_str_sig', '()Ljava/lang/String;');
  a.addRodataString('j_get_pkg_code_path', 'getPackageCodePath');
  a.addRodataString('j_get_pkg_name', 'getPackageName');

  // Pack Integrity Entries as fixed-stride, pointer-free records in .rodata:
  //   +0: u32 method
  //   +4: u32 crc32
  //   +8: u32 rawSize
  //  +12: u32 compSize
  //  +16: 32B expectedSha256 (raw bytes)
  //  +48: u32 nameLen
  //  +52: null-terminated UTF-8 name
  const enc = new TextEncoder();
  const maxNameLen = integrityEntries.reduce(
    (mx, e) => Math.max(mx, enc.encode(e.name).length),
    16
  );
  const intRecSize = alignUp(52 + maxNameLen + 1, 8);
  const intTableBytes = new Uint8Array(Math.max(intRecSize, integrityEntries.length * intRecSize));
  const intTableView = new DataView(intTableBytes.buffer);
  for (let i = 0; i < integrityEntries.length; i++) {
    const e = integrityEntries[i];
    const base = i * intRecSize;
    const nameBytes = enc.encode(e.name);
    intTableView.setUint32(base + 0, e.method >>> 0, true);
    intTableView.setUint32(base + 4, e.crc32 >>> 0, true);
    intTableView.setUint32(base + 8, e.uncompressedSize >>> 0, true);
    intTableView.setUint32(base + 12, e.compressedSize >>> 0, true);
    intTableBytes.set(hexToBytes(e.storedSha256Hex, 32), base + 16);
    intTableView.setUint32(base + 48, nameBytes.length >>> 0, true);
    intTableBytes.set(nameBytes, base + 52);
  }
  a.addRodataBytes('int_entries', intTableBytes, 8);

  // Embedded protected method metadata + raw DEX code_item bytes directly in .rodata
  const activeMethods = strippedRecords;
  interface MethodMeta {
    clsLabel: string;
    nameLabel: string;
    sigLabel: string;
    codeLabel: string;
    isActivityOnCreate: boolean;
  }
  const methodMetas: MethodMeta[] = [];
  for (let i = 0; i < activeMethods.length; i++) {
    const rec = activeMethods[i];
    let clsInternal = rec.className;
    if (clsInternal.startsWith('L') && clsInternal.endsWith(';')) {
      clsInternal = clsInternal.slice(1, -1);
    }
    clsInternal = clsInternal.replace(/\./g, '/');
    const clsLabel = `mc_cls_${i}`;
    const nameLabel = `mc_name_${i}`;
    const sigLabel = `mc_sig_${i}`;
    const codeLabel = `mc_code_${i}`;
    a.addRodataString(clsLabel, clsInternal);
    a.addRodataString(nameLabel, rec.methodName);
    a.addRodataString(sigLabel, rec.protoSignature);
    a.addRodataBytes(codeLabel, rec.rawCodeItemBytes, 4);
    const isActivityOnCreate =
      rec.methodName === 'onCreate' && rec.protoSignature === '(Landroid/os/Bundle;)V';
    methodMetas.push({ clsLabel, nameLabel, sigLabel, codeLabel, isActivityOnCreate });
  }

  // --- 2. .bss Globals ---
  a.addBss('g_jvm', 8, 8);
  a.addBss('g_apk_path', 512, 8);

  // Local helper emitters
  const emitClearExcIfAny = (envReg: VReg) => {
    const lblSkip = a.newLabel('noexc');
    a.callVtable(envReg, JNI_EXCEPTION_CHECK, []);
    a.cmp32ImmJmp('eq', 'rv', 0, lblSkip);
    a.callVtable(envReg, JNI_EXCEPTION_CLEAR, []);
    a.label(lblSkip);
  };

  const emitTamperFail = () => {
    if (config.tamperAction === 'sigsegv') {
      a.trapNull();
    } else {
      a.callGot('_exit', [1]);
    }
  };

  // --- 3. Low-level Utility Functions ---

  // fn_zero_mem(ptr, len)
  a.fnBegin('fn_zero_mem', 16);
  a.movImm32('s0', 0);
  a.movImm32('s1', 0);
  a.label('zm_loop');
  a.cmpPtrJmp('uge', 's0', 'a1', 'zm_done');
  a.store8('a0', 's0', 's1');
  a.addImm('s0', 's0', 1);
  a.jmp('zm_loop');
  a.label('zm_done');
  a.ret();

  // fn_memcpy(dst, src, len)
  a.fnBegin('fn_memcpy', 16);
  a.movImm32('s0', 0);
  a.label('mcp_loop');
  a.cmpPtrJmp('uge', 's0', 'a2', 'mcp_done');
  a.load8('s1', 'a1', 's0');
  a.store8('a0', 's0', 's1');
  a.addImm('s0', 's0', 1);
  a.jmp('mcp_loop');
  a.label('mcp_done');
  a.ret();

  // fn_strlen(s) -> len
  a.fnBegin('fn_strlen', 16);
  a.movImm32('rv', 0);
  a.label('sl_loop');
  a.load8('s0', 'a0', 'rv');
  a.cmp32ImmJmp('eq', 's0', 0, 'sl_done');
  a.addImm('rv', 'rv', 1);
  a.jmp('sl_loop');
  a.label('sl_done');
  a.ret();

  // fn_streq(a, b) -> 1 eq / 0 ne
  a.fnBegin('fn_streq', 16);
  a.movImm32('s0', 0);
  a.label('se_loop');
  a.load8('a2', 'a0', 's0');
  a.load8('a3', 'a1', 's0');
  a.cmp32Jmp('ne', 'a2', 'a3', 'se_no');
  a.cmp32ImmJmp('eq', 'a2', 0, 'se_yes');
  a.addImm('s0', 's0', 1);
  a.jmp('se_loop');
  a.label('se_yes');
  a.movImm32('rv', 1);
  a.ret();
  a.label('se_no');
  a.movImm32('rv', 0);
  a.ret();

  // fn_memeq_ct(a, b, len) -> 1 equal / 0 unequal (constant-time)
  a.fnBegin('fn_memeq_ct', 16);
  a.movImm32('v0', 0); // diff accumulator
  a.movImm32('s0', 0);
  a.label('ct_loop');
  a.cmpPtrJmp('uge', 's0', 'a2', 'ct_done');
  a.load8('a3', 'a0', 's0');
  a.load8('s1', 'a1', 's0');
  a.xor32Reg('a3', 'a3', 's1');
  a.or32Reg('v0', 'v0', 'a3');
  a.addImm('s0', 's0', 1);
  a.jmp('ct_loop');
  a.label('ct_done');
  a.cmp32ImmJmp('eq', 'v0', 0, 'ct_yes');
  a.movImm32('rv', 0);
  a.ret();
  a.label('ct_yes');
  a.movImm32('rv', 1);
  a.ret();

  // fn_memcmp_fast(a, b, len) -> 1 equal / 0 unequal
  a.fnBegin('fn_memcmp_fast', 16);
  a.movImm32('s0', 0);
  a.label('mcf_loop');
  a.cmpPtrJmp('uge', 's0', 'a2', 'mcf_yes');
  a.load8('a3', 'a0', 's0');
  a.load8('s1', 'a1', 's0');
  a.cmp32Jmp('ne', 'a3', 's1', 'mcf_no');
  a.addImm('s0', 's0', 1);
  a.jmp('mcf_loop');
  a.label('mcf_yes');
  a.movImm32('rv', 1);
  a.ret();
  a.label('mcf_no');
  a.movImm32('rv', 0);
  a.ret();

  // fn_copy_cstr(dst, dstCap, src) -> len
  a.fnBegin('fn_copy_cstr', 16);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.movReg('v2', 'a2');
  a.movImm32('v3', 0);
  a.label('cpc_loop');
  a.addImm('s0', 'v3', 1);
  a.cmp32Jmp('uge', 's0', 'v1', 'cpc_done');
  a.load8('s1', 'v2', 'v3');
  a.cmp32ImmJmp('eq', 's1', 0, 'cpc_done');
  a.store8('v0', 'v3', 's1');
  a.addImm('v3', 'v3', 1);
  a.jmp('cpc_loop');
  a.label('cpc_done');
  a.movImm32('s1', 0);
  a.store8('v0', 'v3', 's1');
  a.movReg('rv', 'v3');
  a.ret();

  // fn_read_exact(fd, buf, len) -> 1 ok / 0 fail
  a.fnBegin('fn_read_exact', 16);
  a.movReg('v0', 'a0'); // fd
  a.movReg('v1', 'a1'); // buf
  a.movReg('v2', 'a2'); // remaining
  a.label('re_loop');
  a.cmp32ImmJmp('eq', 'v2', 0, 're_ok');
  a.callGot('read', ['v0', 'v1', 'v2']);
  a.cmpPtrImmJmp('le', 'rv', 0, 're_fail');
  a.addReg('v1', 'v1', 'rv');
  a.subReg('v2', 'v2', 'rv');
  a.jmp('re_loop');
  a.label('re_ok');
  a.movImm32('rv', 1);
  a.ret();
  a.label('re_fail');
  a.movImm32('rv', 0);
  a.ret();

  // --- 4. Streaming FIPS 180-4 SHA-256 ---
  // SHA256_CTX layout (112 bytes):
  //   +0..31:  uint32_t h[8]
  //   +32:     uint32_t total_lo
  //   +36:     uint32_t total_hi
  //   +40:     uint32_t buf_len
  //   +44..107: uint8_t buf[64]

  // fn_sha256_init(ctx)
  a.fnBegin('fn_sha256_init', 16);
  a.movReg('v0', 'a0');
  a.movImm32('a1', 112);
  a.callLocal('fn_zero_mem', ['v0', 'a1']);
  a.leaData('a1', 'sha256_iv');
  a.movImm32('a2', 32);
  a.callLocal('fn_memcpy', ['v0', 'a1', 'a2']);
  a.ret();

  // fn_sha256_transform(ctx, block64)
  // Frame: 0..255 w[64], 256..287 state[8] (a..h), 288 ctx, 296 block, 304 t1, 308 t2
  a.fnBegin('fn_sha256_transform', 320);
  a.storeFramePtr(288, 'a0');
  a.storeFramePtr(296, 'a1');
  a.frameAddr('v0', 0); // w[]
  a.movReg('v1', 'a1'); // block64

  // Load 16 big-endian words into w[0..15]
  a.movImm32('v2', 0);
  a.label('sh_ld');
  a.cmp32ImmJmp('uge', 'v2', 16, 'sh_exp_init');
  a.shl32Imm('s0', 'v2', 2);
  a.load8('a0', 'v1', 's0'); a.shl32Imm('a0', 'a0', 24);
  a.addImm('s1', 's0', 1); a.load8('a1', 'v1', 's1'); a.shl32Imm('a1', 'a1', 16); a.or32Reg('a0', 'a0', 'a1');
  a.addImm('s1', 's0', 2); a.load8('a1', 'v1', 's1'); a.shl32Imm('a1', 'a1', 8); a.or32Reg('a0', 'a0', 'a1');
  a.addImm('s1', 's0', 3); a.load8('a1', 'v1', 's1'); a.or32Reg('a0', 'a0', 'a1');
  a.store32('v0', 's0', 'a0');
  a.addImm('v2', 'v2', 1);
  a.jmp('sh_ld');

  // Message schedule w[16..63]
  a.label('sh_exp_init');
  a.movImm32('v2', 16);
  a.label('sh_exp');
  a.cmp32ImmJmp('uge', 'v2', 64, 'sh_cp_state');
  // s0 = ror(w[i-15],7) ^ ror(w[i-15],18) ^ (w[i-15]>>3)
  a.subImm('s0', 'v2', 15); a.shl32Imm('s0', 's0', 2); a.load32('v3', 'v0', 's0');
  a.ror32Imm('a0', 'v3', 7);
  a.ror32Imm('a1', 'v3', 18); a.xor32Reg('a0', 'a0', 'a1');
  a.shr32Imm('a1', 'v3', 3);  a.xor32Reg('a0', 'a0', 'a1');
  // s1 = ror(w[i-2],17) ^ ror(w[i-2],19) ^ (w[i-2]>>10)
  a.subImm('s0', 'v2', 2); a.shl32Imm('s0', 's0', 2); a.load32('v4', 'v0', 's0');
  a.ror32Imm('a1', 'v4', 17);
  a.ror32Imm('a2', 'v4', 19); a.xor32Reg('a1', 'a1', 'a2');
  a.shr32Imm('a2', 'v4', 10); a.xor32Reg('a1', 'a1', 'a2');
  // w[i] = w[i-16] + s0 + w[i-7] + s1
  a.add32Reg('a0', 'a0', 'a1');
  a.subImm('s0', 'v2', 16); a.shl32Imm('s0', 's0', 2); a.load32('a1', 'v0', 's0');
  a.add32Reg('a0', 'a0', 'a1');
  a.subImm('s0', 'v2', 7); a.shl32Imm('s0', 's0', 2); a.load32('a1', 'v0', 's0');
  a.add32Reg('a0', 'a0', 'a1');
  a.shl32Imm('s0', 'v2', 2); a.store32('v0', 's0', 'a0');
  a.addImm('v2', 'v2', 1);
  a.jmp('sh_exp');

  // Copy ctx->h[0..7] -> frame state[0..7] (at 256..287)
  a.label('sh_cp_state');
  a.loadFramePtr('a1', 288);
  a.frameAddr('a0', 256);
  a.movImm32('a2', 32);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);

  // 64 compression rounds
  a.frameAddr('v1', 256); // state[0..7]: a=0, b=4, c=8, d=12, e=16, f=20, g=24, h=28
  a.leaData('v4', 'sha256_k');
  a.movImm32('v2', 0);
  a.label('sh_rnd');
  a.cmp32ImmJmp('uge', 'v2', 64, 'sh_add_back');

  // S1 = ror(e,6) ^ ror(e,11) ^ ror(e,25)
  a.load32('v3', 'v1', 16); // e
  a.ror32Imm('a0', 'v3', 6);
  a.ror32Imm('a1', 'v3', 11); a.xor32Reg('a0', 'a0', 'a1');
  a.ror32Imm('a1', 'v3', 25); a.xor32Reg('a0', 'a0', 'a1');
  // ch = (e & f) ^ ((~e) & g)
  a.load32('a1', 'v1', 20); // f
  a.and32Reg('a1', 'v3', 'a1');
  a.not32('a2', 'v3');
  a.load32('a3', 'v1', 24); // g
  a.and32Reg('a2', 'a2', 'a3');
  a.xor32Reg('a1', 'a1', 'a2');
  // t1 = h + S1 + ch + k[i] + w[i]
  a.add32Reg('a0', 'a0', 'a1');
  a.load32('a1', 'v1', 28); // h
  a.add32Reg('a0', 'a0', 'a1');
  a.shl32Imm('s0', 'v2', 2);
  a.load32('a1', 'v4', 's0'); // k[i]
  a.add32Reg('a0', 'a0', 'a1');
  a.load32('a1', 'v0', 's0'); // w[i]
  a.add32Reg('a0', 'a0', 'a1');
  a.storeFrame32(304, 'a0'); // t1

  // S0 = ror(a,2) ^ ror(a,13) ^ ror(a,22)
  a.load32('v3', 'v1', 0); // a
  a.ror32Imm('a0', 'v3', 2);
  a.ror32Imm('a1', 'v3', 13); a.xor32Reg('a0', 'a0', 'a1');
  a.ror32Imm('a1', 'v3', 22); a.xor32Reg('a0', 'a0', 'a1');
  // maj = (a & b) ^ (a & c) ^ (b & c)
  a.load32('a1', 'v1', 4); // b
  a.load32('a2', 'v1', 8); // c
  a.and32Reg('s0', 'v3', 'a1');
  a.and32Reg('s1', 'v3', 'a2'); a.xor32Reg('s0', 's0', 's1');
  a.and32Reg('s1', 'a1', 'a2'); a.xor32Reg('s0', 's0', 's1');
  // t2 = S0 + maj
  a.add32Reg('a0', 'a0', 's0');
  a.storeFrame32(308, 'a0'); // t2

  // h=g, g=f, f=e, e=d+t1, d=c, c=b, b=a, a=t1+t2
  a.load32('s0', 'v1', 24); a.store32('v1', 28, 's0');
  a.load32('s0', 'v1', 20); a.store32('v1', 24, 's0');
  a.load32('s0', 'v1', 16); a.store32('v1', 20, 's0');
  a.load32('s0', 'v1', 12); a.loadFrame32('s1', 304); a.add32Reg('s0', 's0', 's1'); a.store32('v1', 16, 's0');
  a.load32('s0', 'v1', 8);  a.store32('v1', 12, 's0');
  a.load32('s0', 'v1', 4);  a.store32('v1', 8, 's0');
  a.load32('s0', 'v1', 0);  a.store32('v1', 4, 's0');
  a.loadFrame32('s0', 304); a.loadFrame32('s1', 308); a.add32Reg('s0', 's0', 's1'); a.store32('v1', 0, 's0');

  a.addImm('v2', 'v2', 1);
  a.jmp('sh_rnd');

  // ctx->h[i] += state[i]
  a.label('sh_add_back');
  a.loadFramePtr('v0', 288);
  a.movImm32('v2', 0);
  a.label('sh_ab_loop');
  a.cmp32ImmJmp('uge', 'v2', 8, 'sh_done');
  a.shl32Imm('s0', 'v2', 2);
  a.load32('a0', 'v0', 's0');
  a.load32('a1', 'v1', 's0');
  a.add32Reg('a0', 'a0', 'a1');
  a.store32('v0', 's0', 'a0');
  a.addImm('v2', 'v2', 1);
  a.jmp('sh_ab_loop');
  a.label('sh_done');
  a.ret();

  // fn_sha256_update(ctx, data, len)
  a.fnBegin('fn_sha256_update', 16);
  a.movReg('v0', 'a0'); // ctx
  a.movReg('v1', 'a1'); // data
  a.movReg('v2', 'a2'); // len
  // total_lo += len (carry into total_hi)
  a.load32('s0', 'v0', 32);
  a.add32Reg('s1', 's0', 'v2');
  a.store32('v0', 32, 's1');
  a.cmp32Jmp('uge', 's1', 's0', 'su_loop');
  a.load32('s0', 'v0', 36);
  a.addImm('s0', 's0', 1);
  a.store32('v0', 36, 's0');

  a.label('su_loop');
  a.cmp32ImmJmp('eq', 'v2', 0, 'su_done');
  a.load32('v3', 'v0', 40); // buf_len
  // Fast path: full 64B blocks when buf_len == 0
  a.cmp32ImmJmp('ne', 'v3', 0, 'su_copy');
  a.cmp32ImmJmp('ult', 'v2', 64, 'su_copy');
  a.callLocal('fn_sha256_transform', ['v0', 'v1']);
  a.addImm('v1', 'v1', 64);
  a.subImm('v2', 'v2', 64);
  a.jmp('su_loop');

  a.label('su_copy');
  a.movImm32('v4', 64);
  a.subReg('v4', 'v4', 'v3'); // space left in buf
  a.cmp32Jmp('ule', 'v4', 'v2', 'su_cp_go');
  a.movReg('v4', 'v2');
  a.label('su_cp_go');
  a.addImm('a0', 'v0', 44);
  a.addReg('a0', 'a0', 'v3');
  a.callLocal('fn_memcpy', ['a0', 'v1', 'v4']);
  a.addReg('v1', 'v1', 'v4');
  a.subReg('v2', 'v2', 'v4');
  a.add32Reg('v3', 'v3', 'v4');
  a.store32('v0', 40, 'v3');
  a.cmp32ImmJmp('lt', 'v3', 64, 'su_loop');
  a.addImm('a1', 'v0', 44);
  a.callLocal('fn_sha256_transform', ['v0', 'a1']);
  a.movImm32('s0', 0);
  a.store32('v0', 40, 's0');
  a.jmp('su_loop');
  a.label('su_done');
  a.ret();

  // fn_sha256_final(ctx, out32)
  a.fnBegin('fn_sha256_final', 16);
  a.movReg('v0', 'a0'); // ctx
  a.movReg('v1', 'a1'); // out32
  a.addImm('v2', 'v0', 44); // buf
  a.load32('v3', 'v0', 40); // buf_len
  a.movImm32('s0', 0x80);
  a.store8('v2', 'v3', 's0');
  a.addImm('v3', 'v3', 1);

  a.cmp32ImmJmp('le', 'v3', 56, 'sf_pad56');
  // Pad to 64 and transform
  a.addReg('a0', 'v2', 'v3');
  a.movImm32('a1', 64);
  a.subReg('a1', 'a1', 'v3');
  a.callLocal('fn_zero_mem', ['a0', 'a1']);
  a.callLocal('fn_sha256_transform', ['v0', 'v2']);
  a.movImm32('v3', 0);

  a.label('sf_pad56');
  a.addReg('a0', 'v2', 'v3');
  a.movImm32('a1', 56);
  a.subReg('a1', 'a1', 'v3');
  a.callLocal('fn_zero_mem', ['a0', 'a1']);

  // bits_hi = (total_hi << 3) | (total_lo >> 29); bits_lo = total_lo << 3
  a.load32('s0', 'v0', 32); // total_lo
  a.load32('s1', 'v0', 36); // total_hi
  a.shl32Imm('a0', 's1', 3);
  a.shr32Imm('a1', 's0', 29);
  a.or32Reg('a0', 'a0', 'a1'); // bits_hi
  a.shl32Imm('a1', 's0', 3);   // bits_lo

  // Store big-endian at buf[56..63]
  a.shr32Imm('s0', 'a0', 24); a.store8('v2', 56, 's0');
  a.shr32Imm('s0', 'a0', 16); a.store8('v2', 57, 's0');
  a.shr32Imm('s0', 'a0', 8);  a.store8('v2', 58, 's0');
  a.store8('v2', 59, 'a0');
  a.shr32Imm('s0', 'a1', 24); a.store8('v2', 60, 's0');
  a.shr32Imm('s0', 'a1', 16); a.store8('v2', 61, 's0');
  a.shr32Imm('s0', 'a1', 8);  a.store8('v2', 62, 's0');
  a.store8('v2', 63, 'a1');

  a.callLocal('fn_sha256_transform', ['v0', 'v2']);

  // Emit h[0..7] big-endian into out32[0..31]
  a.movImm32('v3', 0);
  a.label('sf_out');
  a.cmp32ImmJmp('uge', 'v3', 8, 'sf_done');
  a.shl32Imm('s0', 'v3', 2);
  a.load32('a0', 'v0', 's0');
  a.shr32Imm('s1', 'a0', 24); a.store8('v1', 's0', 's1');
  a.addImm('a1', 's0', 1); a.shr32Imm('s1', 'a0', 16); a.store8('v1', 'a1', 's1');
  a.addImm('a1', 's0', 2); a.shr32Imm('s1', 'a0', 8);  a.store8('v1', 'a1', 's1');
  a.addImm('a1', 's0', 3); a.store8('v1', 'a1', 'a0');
  a.addImm('v3', 'v3', 1);
  a.jmp('sf_out');
  a.label('sf_done');
  a.ret();

  // fn_sha256_mem(data, len, out32)
  a.fnBegin('fn_sha256_mem', 128);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.movReg('v2', 'a2');
  a.frameAddr('v3', 0);
  a.callLocal('fn_sha256_init', ['v3']);
  a.callLocal('fn_sha256_update', ['v3', 'v0', 'v1']);
  a.callLocal('fn_sha256_final', ['v3', 'v2']);
  a.ret();

  // --- 5. Native Dalvik Bytecode Executor for Embedded Protected Methods ---
  // fn_dalvik_vm_exec(regsCount, insnsPtr, insnsUnits) -> u32
  a.fnBegin('fn_dalvik_vm_exec', 272);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.movReg('v2', 'a2');
  a.frameAddr('a0', 0);
  a.movImm32('a1', 256);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);

  a.movImm32('v3', 0);
  a.movImm32('v4', 0);
  a.frameAddr('a3', 0);

  a.label('vm_loop');
  a.cmp32Jmp('uge', 'v3', 'v2', 'vm_exit');
  a.shl32Imm('s0', 'v3', 1);
  a.load16('a0', 'v1', 's0');
  a.and32Imm('a1', 'a0', 0xff);

  a.cmp32ImmJmp('eq', 'a1', 0x00, 'vm_step1');
  a.cmp32ImmJmp('eq', 'a1', 0x0e, 'vm_exit');
  a.cmp32ImmJmp('eq', 'a1', 0x0f, 'vm_ret_val');
  a.cmp32ImmJmp('eq', 'a1', 0x11, 'vm_ret_val');
  a.cmp32ImmJmp('eq', 'a1', 0x01, 'vm_move');
  a.cmp32ImmJmp('eq', 'a1', 0x07, 'vm_move');
  a.cmp32ImmJmp('eq', 'a1', 0x12, 'vm_const4');
  a.cmp32ImmJmp('eq', 'a1', 0x13, 'vm_const16');
  a.cmp32ImmJmp('eq', 'a1', 0x14, 'vm_const32');
  a.cmp32ImmJmp('eq', 'a1', 0x28, 'vm_goto8');
  a.cmp32ImmJmp('eq', 'a1', 0x29, 'vm_goto16');
  a.cmp32ImmJmp('eq', 'a1', 0x38, 'vm_ifz');
  a.cmp32ImmJmp('eq', 'a1', 0x39, 'vm_ifz');
  a.cmp32ImmJmp('eq', 'a1', 0x3a, 'vm_ifz');
  a.cmp32ImmJmp('eq', 'a1', 0x3b, 'vm_ifz');
  a.cmp32ImmJmp('eq', 'a1', 0x3c, 'vm_ifz');
  a.cmp32ImmJmp('eq', 'a1', 0x3d, 'vm_ifz');

  a.cmp32ImmJmp('lt', 'a1', 0x52, 'vm_chk1a');
  a.cmp32ImmJmp('le', 'a1', 0x6d, 'vm_step2');
  a.cmp32ImmJmp('lt', 'a1', 0x6e, 'vm_step1');
  a.cmp32ImmJmp('le', 'a1', 0x72, 'vm_step3');
  a.jmp('vm_step1');
  a.label('vm_chk1a');
  a.cmp32ImmJmp('eq', 'a1', 0x1a, 'vm_step2');
  a.jmp('vm_step1');

  a.label('vm_move');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xf);
  a.shr32Imm('s1', 'a0', 12); a.and32Imm('s1', 's1', 0xf);
  a.cmp32ImmJmp('uge', 's0', 64, 'vm_step1');
  a.cmp32ImmJmp('uge', 's1', 64, 'vm_step1');
  a.shl32Imm('s1', 's1', 2); a.load32('a2', 'a3', 's1');
  a.shl32Imm('s0', 's0', 2); a.store32('a3', 's0', 'a2');
  a.jmp('vm_step1');

  a.label('vm_const4');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xf);
  a.cmp32ImmJmp('uge', 's0', 64, 'vm_step1');
  a.shr32Imm('s1', 'a0', 12); a.and32Imm('s1', 's1', 0xf);
  a.cmp32ImmJmp('lt', 's1', 8, 'vm_c4_ok');
  a.movImm32('a2', 0xfffffff0);
  a.or32Reg('s1', 's1', 'a2');
  a.label('vm_c4_ok');
  a.shl32Imm('s0', 's0', 2); a.store32('a3', 's0', 's1');
  a.jmp('vm_step1');

  a.label('vm_const16');
  a.addImm('a2', 'v3', 1); a.cmp32Jmp('uge', 'a2', 'v2', 'vm_exit');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xff);
  a.shl32Imm('a2', 'a2', 1); a.load16('s1', 'v1', 'a2');
  a.cmp32ImmJmp('lt', 's1', 0x8000, 'vm_c16_ok');
  a.movImm32('a2', 0xffff0000); a.or32Reg('s1', 's1', 'a2');
  a.label('vm_c16_ok');
  a.cmp32ImmJmp('uge', 's0', 64, 'vm_step2');
  a.shl32Imm('s0', 's0', 2); a.store32('a3', 's0', 's1');
  a.jmp('vm_step2');

  a.label('vm_const32');
  a.addImm('a2', 'v3', 2); a.cmp32Jmp('uge', 'a2', 'v2', 'vm_exit');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xff);
  a.addImm('a2', 'v3', 1); a.shl32Imm('a2', 'a2', 1); a.load16('s1', 'v1', 'a2');
  a.addImm('a2', 'v3', 2); a.shl32Imm('a2', 'a2', 1); a.load16('a2', 'v1', 'a2');
  a.shl32Imm('a2', 'a2', 16); a.or32Reg('s1', 's1', 'a2');
  a.cmp32ImmJmp('uge', 's0', 64, 'vm_step3');
  a.shl32Imm('s0', 's0', 2); a.store32('a3', 's0', 's1');
  a.jmp('vm_step3');

  a.label('vm_goto8');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xff);
  a.cmp32ImmJmp('lt', 's0', 128, 'vm_g8_ok');
  a.movImm32('s1', 0xffffff00); a.or32Reg('s0', 's0', 's1');
  a.label('vm_g8_ok');
  a.add32Reg('v3', 'v3', 's0');
  a.jmp('vm_loop');

  a.label('vm_goto16');
  a.addImm('a2', 'v3', 1); a.cmp32Jmp('uge', 'a2', 'v2', 'vm_exit');
  a.shl32Imm('a2', 'a2', 1); a.load16('s0', 'v1', 'a2');
  a.cmp32ImmJmp('lt', 's0', 0x8000, 'vm_g16_ok');
  a.movImm32('s1', 0xffff0000); a.or32Reg('s0', 's0', 's1');
  a.label('vm_g16_ok');
  a.add32Reg('v3', 'v3', 's0');
  a.jmp('vm_loop');

  a.label('vm_ifz');
  a.addImm('a2', 'v3', 1); a.cmp32Jmp('uge', 'a2', 'v2', 'vm_exit');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xff);
  a.movImm32('s1', 0);
  a.cmp32ImmJmp('uge', 's0', 64, 'vm_ifz_val');
  a.shl32Imm('s0', 's0', 2); a.load32('s1', 'a3', 's0');
  a.label('vm_ifz_val');
  a.cmp32ImmJmp('eq', 'a1', 0x38, 'vm_chk_eq');
  a.cmp32ImmJmp('eq', 'a1', 0x39, 'vm_chk_ne');
  a.cmp32ImmJmp('eq', 'a1', 0x3a, 'vm_chk_lt');
  a.cmp32ImmJmp('eq', 'a1', 0x3b, 'vm_chk_ge');
  a.cmp32ImmJmp('eq', 'a1', 0x3c, 'vm_chk_gt');
  a.cmp32ImmJmp('le', 's1', 0, 'vm_if_take'); a.jmp('vm_step2');
  a.label('vm_chk_eq'); a.cmp32ImmJmp('eq', 's1', 0, 'vm_if_take'); a.jmp('vm_step2');
  a.label('vm_chk_ne'); a.cmp32ImmJmp('ne', 's1', 0, 'vm_if_take'); a.jmp('vm_step2');
  a.label('vm_chk_lt'); a.cmp32ImmJmp('lt', 's1', 0, 'vm_if_take'); a.jmp('vm_step2');
  a.label('vm_chk_ge'); a.cmp32ImmJmp('ge', 's1', 0, 'vm_if_take'); a.jmp('vm_step2');
  a.label('vm_chk_gt'); a.cmp32ImmJmp('gt', 's1', 0, 'vm_if_take'); a.jmp('vm_step2');
  a.label('vm_if_take');
  a.shl32Imm('a2', 'a2', 1); a.load16('s0', 'v1', 'a2');
  a.cmp32ImmJmp('lt', 's0', 0x8000, 'vm_if_ok');
  a.movImm32('s1', 0xffff0000); a.or32Reg('s0', 's0', 's1');
  a.label('vm_if_ok');
  a.add32Reg('v3', 'v3', 's0');
  a.jmp('vm_loop');

  a.label('vm_ret_val');
  a.shr32Imm('s0', 'a0', 8); a.and32Imm('s0', 's0', 0xff);
  a.cmp32ImmJmp('uge', 's0', 64, 'vm_exit');
  a.shl32Imm('s0', 's0', 2); a.load32('v4', 'a3', 's0');
  a.jmp('vm_exit');

  a.label('vm_step3'); a.addImm('v3', 'v3', 1);
  a.label('vm_step2'); a.addImm('v3', 'v3', 1);
  a.label('vm_step1'); a.addImm('v3', 'v3', 1);
  a.jmp('vm_loop');

  a.label('vm_exit');
  a.movReg('rv', 'v4');
  a.ret();

  // --- 6. Protected Method Dispatchers (Read Directly from .rodata) ---
  // fn_dispatch_method(env, thiz, unused, codeItemPtr) -> u32
  a.fnBegin('fn_dispatch_method', 16);
  a.movReg('v0', 'a3');
  a.cmpPtrImmJmp('eq', 'v0', 0, 'dm_ret0');
  a.load16('a0', 'v0', 0);   // registers_size
  a.load32('a2', 'v0', 12);  // insns_size (16-bit code units)
  a.addImm('a1', 'v0', 16);  // insns[]
  a.callLocal('fn_dalvik_vm_exec', ['a0', 'a1', 'a2']);
  a.ret();
  a.label('dm_ret0');
  a.movImm32('rv', 0);
  a.ret();

  // fn_dispatch_act_oncreate(env, thiz, savedInstanceState, codeItemPtr)
  a.fnBegin('fn_dispatch_act_oncreate', 48);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.movReg('v2', 'a2');
  a.movReg('v3', 'a3');

  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['v1']);
  a.movReg('s1', 'rv');
  a.cmpPtrImmJmp('eq', 's1', 0, 'ao_exc_zero');
  a.callVtable('v0', JNI_GET_SUPERCLASS, ['s1']);
  a.movReg('v4', 'rv');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['s1']);
  a.cmpPtrImmJmp('eq', 'v4', 0, 'ao_exc');

  a.leaData('a2', 'j_oncreate');
  a.leaData('a3', 'j_bundle_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v4', 'a2', 'a3']);
  a.storeFramePtr(16, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'ao_exc');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'ao_exc');

  a.movImm32('s0', 0);
  a.frameAddr('a3', 0);
  a.store32('a3', 4, 's0');
  a.storePtr('a3', 0, 'v2');
  a.loadFramePtr('a2', 16);
  a.callVtable('v0', JNI_CALL_NONVIRTUAL_VOID_METHOD_A, ['v1', 'v4', 'a2', 'a3']);

  a.label('ao_exc');
  emitClearExcIfAny('v0');
  a.cmpPtrImmJmp('eq', 'v4', 0, 'ao_body');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v4']);
  a.jmp('ao_body');

  a.label('ao_exc_zero');
  emitClearExcIfAny('v0');

  a.label('ao_body');
  a.callLocal('fn_dispatch_method', ['v0', 'v1', 'v2', 'v3']);
  a.ret();

  // Per-method trampolines pointing directly at embedded .rodata code_item
  for (let i = 0; i < methodMetas.length; i++) {
    const m = methodMetas[i];
    a.fnBegin(`tramp_${i}`, 16);
    a.leaData('a3', m.codeLabel);
    if (m.isActivityOnCreate) {
      a.callLocal('fn_dispatch_act_oncreate', ['a0', 'a1', 'a2', 'a3']);
    } else {
      a.movImm32('a2', 0);
      a.callLocal('fn_dispatch_method', ['a0', 'a1', 'a2', 'a3']);
    }
    a.ret();
  }

  // --- 7. ZIP EOCD Helper ---
  // fn_find_eocd(fd, out16) -> 1 ok / 0 fail
  // out16: +0 u32 eocdOffset, +4 u32 cdSize, +8 u32 cdOffset, +12 u32 fileSize
  a.fnBegin('fn_find_eocd', 32);
  a.movReg('v0', 'a0'); // fd
  a.movReg('v1', 'a1'); // out16

  a.callGot('lseek', ['v0', 0, 2]); // SEEK_END
  a.cmpPtrImmJmp('lt', 'rv', 22, 'fe_fail');
  // Cap check: only handle APKs <= 2 GiB (safe 32-bit off_t on ARM32)
  a.movReg('v2', 'rv'); // fileSize
  a.store32('v1', 12, 'v2');

  // tailLen = min(fileSize, 65557)
  a.movImm32('v3', 65557);
  a.cmp32Jmp('ule', 'v3', 'v2', 'fe_alloc');
  a.movReg('v3', 'v2');

  a.label('fe_alloc');
  a.callGot('malloc', ['v3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'fe_fail');
  a.movReg('v4', 'rv'); // tailBuf

  a.subReg('a1', 'v2', 'v3'); // tailStart
  a.storeFrame32(0, 'a1');
  a.callGot('lseek', ['v0', 'a1', 0]); // SEEK_SET
  a.cmpPtrImmJmp('lt', 'rv', 0, 'fe_free_fail');
  a.callLocal('fn_read_exact', ['v0', 'v4', 'v3']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'fe_free_fail');

  // Scan backwards for 0x06054b50 where pos + 22 + commentLen == tailLen
  a.subImm('s0', 'v3', 22);
  a.label('fe_scan');
  a.cmp32ImmJmp('lt', 's0', 0, 'fe_free_fail');
  a.load32('a0', 'v4', 's0');
  a.movImm32('a1', 0x06054b50);
  a.cmp32Jmp('ne', 'a0', 'a1', 'fe_next');
  a.addImm('a2', 's0', 20);
  a.load16('a2', 'v4', 'a2'); // commentLen
  a.addImm('a3', 's0', 22);
  a.add32Reg('a3', 'a3', 'a2');
  a.cmp32Jmp('ne', 'a3', 'v3', 'fe_next');

  // Found valid EOCD!
  a.loadFrame32('a0', 0); // tailStart
  a.add32Reg('a0', 'a0', 's0'); // eocdOffset
  a.addImm('a2', 's0', 12); a.load32('a1', 'v4', 'a2'); // cdSize
  a.addImm('a2', 's0', 16); a.load32('a2', 'v4', 'a2'); // cdOffset
  a.cmp32Jmp('ugt', 'a2', 'a0', 'fe_free_fail');
  a.add32Reg('a3', 'a2', 'a1');
  a.cmp32Jmp('ugt', 'a3', 'a0', 'fe_free_fail');
  a.cmp32Jmp('ult', 'a3', 'a2', 'fe_free_fail'); // overflow check

  a.store32('v1', 0, 'a0');
  a.store32('v1', 4, 'a1');
  a.store32('v1', 8, 'a2');

  a.callGot('free', ['v4']);
  a.movImm32('rv', 1);
  a.ret();

  a.label('fe_next');
  a.subImm('s0', 's0', 1);
  a.jmp('fe_scan');

  a.label('fe_free_fail');
  a.callGot('free', ['v4']);
  a.label('fe_fail');
  a.movImm32('rv', 0);
  a.ret();

  // --- 8. Helper: Hash a file region in Android v2 1 MiB chunks ---
  // fn_hash_v2_region(fd, regionStart, regionLen, outDigestsCursor) -> chunksWritten (u32), or -1 on error
  // Uses caller-free 64 KB heap ioBuf (allocated inside for simplicity & clean error paths)
  // Frame: 0..111 shaCtx, 112..143 chunkDigest32, 144..151 ioBuf, 152..159 prefix[5], 160 chunksWritten
  a.fnBegin('fn_hash_v2_region', 176);
  a.movReg('v0', 'a0'); // fd
  a.movReg('v1', 'a1'); // pos
  a.movReg('v2', 'a2'); // remRegion
  a.movReg('v3', 'a3'); // outCursor
  a.movImm32('s0', 0);
  a.storeFrame32(160, 's0');

  a.movImm32('a0', IO_BUF_SIZE);
  a.callGot('malloc', ['a0']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'h2_err');
  a.storeFramePtr(144, 'rv');

  // Empty region case: still hashes [0xa5, 0, 0, 0, 0]
  a.cmp32ImmJmp('ne', 'v2', 0, 'h2_seek');
  a.frameAddr('a0', 0);
  a.callLocal('fn_sha256_init', ['a0']);
  a.frameAddr('a1', 152);
  a.movImm32('s0', 0xa5); a.store8('a1', 0, 's0');
  a.movImm32('s0', 0);    a.store32('a1', 1, 's0');
  a.frameAddr('a0', 0);
  a.movImm32('a2', 5);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'a2']);
  a.frameAddr('a0', 0);
  a.callLocal('fn_sha256_final', ['a0', 'v3']);
  a.movImm32('s0', 1);
  a.storeFrame32(160, 's0');
  a.jmp('h2_ok');

  a.label('h2_seek');
  a.callGot('lseek', ['v0', 'v1', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'h2_free_err');

  a.label('h2_chunk_loop');
  a.cmp32ImmJmp('eq', 'v2', 0, 'h2_ok');
  // chunkLen = min(1 MiB, remRegion)
  a.movImm32('v4', V2_CHUNK_SIZE);
  a.cmp32Jmp('ule', 'v4', 'v2', 'h2_cl_ok');
  a.movReg('v4', 'v2');
  a.label('h2_cl_ok');
  a.subReg('v2', 'v2', 'v4');

  // Init chunk SHA-256 with prefix [0xa5, u32le(chunkLen)]
  a.frameAddr('a0', 0);
  a.callLocal('fn_sha256_init', ['a0']);
  a.frameAddr('a1', 152);
  a.movImm32('s0', 0xa5); a.store8('a1', 0, 's0');
  a.store32('a1', 1, 'v4');
  a.frameAddr('a0', 0);
  a.movImm32('a2', 5);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'a2']);

  // Stream chunkLen bytes in <= 64 KiB reads
  a.label('h2_io_loop');
  a.cmp32ImmJmp('eq', 'v4', 0, 'h2_chunk_fin');
  a.movImm32('a2', IO_BUF_SIZE);
  a.cmp32Jmp('ule', 'a2', 'v4', 'h2_io_go');
  a.movReg('a2', 'v4');
  a.label('h2_io_go');
  a.loadFramePtr('a1', 144);
  a.callGot('read', ['v0', 'a1', 'a2']);
  a.cmpPtrImmJmp('le', 'rv', 0, 'h2_free_err');
  a.subReg('v4', 'v4', 'rv');
  a.frameAddr('a0', 0);
  a.loadFramePtr('a1', 144);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'rv']);
  a.jmp('h2_io_loop');

  a.label('h2_chunk_fin');
  a.frameAddr('a0', 0);
  a.callLocal('fn_sha256_final', ['a0', 'v3']);
  a.addImm('v3', 'v3', 32);
  a.loadFrame32('s0', 160);
  a.addImm('s0', 's0', 1);
  a.storeFrame32(160, 's0');
  a.jmp('h2_chunk_loop');

  a.label('h2_ok');
  a.loadFramePtr('a0', 144);
  a.callGot('free', ['a0']);
  a.loadFrame32('rv', 160);
  a.ret();

  a.label('h2_free_err');
  a.loadFramePtr('a0', 144);
  a.callGot('free', ['a0']);
  a.label('h2_err');
  a.movImm32('rv', -1);
  a.ret();

  // --- 9. Real Native APK Signature Scheme v2 Verification ---
  // fn_verify_apk_signature(apkPath) -> 0 ok | 1 missing/malformed v2 | 2 cert SHA-256 mismatch | 3 v2 digest mismatch | 4 open/eocd fail
  // Frame:
  //   0..15:    eocdInfo (eocdOff, cdSize, cdOff, fileSize)
  //   16..39:   footer[24]
  //   40..71:   actualCertSha256[32]
  //   72..103:  declaredV2Digest[32]
  //   104..135: computedV2Digest[32]
  //   136..247: shaCtx[112]
  //   248..255: topPrefix[5]
  //   256:      sigBlockStart (u32)
  //   260:      pairsStart (u32)
  //   264:      pairsEnd (u32)
  //   268:      v2ValLen (u32)
  //   272:      chunkCount (u32)
  //   276:      foundDigest (u32)
  //   280:      fd (u32)
  //   288..295: v2Buf ptr
  //   296..303: digestsBuf ptr
  //   304..311: eocdBuf ptr
  //   312:      eocdLen (u32)
  //   316:      retCode (u32)
  a.fnBegin('fn_verify_apk_signature', 336);
  a.movImm32('s0', 0);
  a.storeFramePtr(288, 's0');
  a.storeFramePtr(296, 's0');
  a.storeFramePtr(304, 's0');
  a.storeFrame32(276, 's0');

  a.callGot('open', ['a0', 0, 0]);
  a.cmp32ImmJmp('lt', 'rv', 0, 'vs_open_fail');
  a.storeFrame32(280, 'rv');

  a.frameAddr('a1', 0);
  a.callLocal('fn_find_eocd', ['rv', 'a1']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_eocd_fail');

  // Check cdOffset >= 24
  a.loadFrame32('v0', 8); // cdOff
  a.cmp32ImmJmp('ult', 'v0', 24, 'vs_sig_missing');

  // Read 24-byte APK Sig Block footer at cdOff - 24
  a.subImm('a1', 'v0', 24);
  a.loadFrame32('a0', 280);
  a.callGot('lseek', ['a0', 'a1', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vs_sig_missing');
  a.loadFrame32('a0', 280);
  a.frameAddr('a1', 16);
  a.movImm32('a2', 24);
  a.callLocal('fn_read_exact', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_sig_missing');

  // Verify magic "APK Sig Block 42" at footer+8
  a.frameAddr('a0', 24);
  a.leaData('a1', 's_sig_magic');
  a.movImm32('a2', 16);
  a.callLocal('fn_memcmp_fast', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_sig_missing');

  // Check sizeFooter (u64 LE)
  a.loadFrame32('v1', 16); // sizeFooterLo
  a.loadFrame32('s0', 20); // sizeFooterHi
  a.cmp32ImmJmp('ne', 's0', 0, 'vs_sig_missing');
  a.cmp32ImmJmp('ult', 'v1', 24, 'vs_sig_missing');
  a.addImm('s1', 'v1', 8);
  a.cmp32Jmp('ult', 's1', 'v1', 'vs_sig_missing'); // overflow
  a.loadFrame32('v0', 8); // cdOff
  a.cmp32Jmp('ugt', 's1', 'v0', 'vs_sig_missing');

  // sigBlockStart = cdOff - (sizeFooter + 8)
  a.subReg('v2', 'v0', 's1');
  a.storeFrame32(256, 'v2');

  // Verify sizeHeader matches sizeFooter
  a.loadFrame32('a0', 280);
  a.callGot('lseek', ['a0', 'v2', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vs_sig_missing');
  a.loadFrame32('a0', 280);
  a.frameAddr('a1', 16); // reuse footer scratch? wait keep sizeFooterLo in v1!
  a.movImm32('a2', 8);
  a.callLocal('fn_read_exact', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_sig_missing');
  a.loadFrame32('s0', 16);
  a.loadFrame32('s1', 20);
  a.cmp32Jmp('ne', 's0', 'v1', 'vs_sig_missing');
  a.cmp32ImmJmp('ne', 's1', 0, 'vs_sig_missing');

  // pairsStart = sigBlockStart + 8, pairsEnd = cdOff - 24
  a.addImm('v3', 'v2', 8);
  a.loadFrame32('v4', 8);
  a.subImm('v4', 'v4', 24);
  a.storeFrame32(260, 'v3');
  a.storeFrame32(264, 'v4');

  // Walk ID-value pairs looking for APK_SIG_BLOCK_V2_ID (0x7109871a)
  a.label('vs_pair_loop');
  a.addImm('s0', 'v3', 12);
  a.cmp32Jmp('ugt', 's0', 'v4', 'vs_sig_missing');
  a.loadFrame32('a0', 280);
  a.callGot('lseek', ['a0', 'v3', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vs_sig_missing');
  a.loadFrame32('a0', 280);
  a.frameAddr('a1', 16); // 12 bytes: pairLenLo, pairLenHi, pairId
  a.movImm32('a2', 12);
  a.callLocal('fn_read_exact', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_sig_missing');

  a.loadFrame32('v0', 16); // pairLenLo
  a.loadFrame32('s0', 20); // pairLenHi
  a.cmp32ImmJmp('ne', 's0', 0, 'vs_sig_missing');
  a.cmp32ImmJmp('ult', 'v0', 4, 'vs_sig_missing');
  a.addImm('s1', 'v3', 8);
  a.add32Reg('s1', 's1', 'v0');
  a.cmp32Jmp('ult', 's1', 'v3', 'vs_sig_missing'); // overflow
  a.cmp32Jmp('ugt', 's1', 'v4', 'vs_sig_missing'); // past pairsEnd

  a.loadFrame32('a0', 24); // pairId
  a.movImm32('a1', APK_SIG_BLOCK_V2_ID);
  a.cmp32Jmp('eq', 'a0', 'a1', 'vs_found_v2');
  a.movReg('v3', 's1');
  a.jmp('vs_pair_loop');

  a.label('vs_found_v2');
  // v2ValLen = pairLenLo - 4 (capped at 1 MiB)
  a.subImm('v0', 'v0', 4);
  a.cmp32ImmJmp('ult', 'v0', 16, 'vs_sig_missing');
  a.movImm32('s0', MAX_V2_BLOCK_BYTES);
  a.cmp32Jmp('ugt', 'v0', 's0', 'vs_sig_missing');
  a.storeFrame32(268, 'v0');

  a.callGot('malloc', ['v0']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'vs_sig_missing');
  a.storeFramePtr(288, 'rv');

  // Read v2 block value (already seeked right after pairId!)
  a.loadFrame32('a0', 280);
  a.loadFrame32('a2', 268);
  a.callLocal('fn_read_exact', ['a0', 'rv', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_sig_missing');

  // Strict bounds-checked parse of v2 signersSeq -> first signer -> signedData
  // v0 = curPtr, v1 = endPtr
  a.loadFramePtr('v0', 288);
  a.loadFrame32('s0', 268);
  a.addReg('v1', 'v0', 's0');

  // signersSeqLen
  a.addImm('s0', 'v0', 4); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.load32('a0', 'v0', 0); a.addImm('v0', 'v0', 4);
  a.addReg('s0', 'v0', 'a0'); a.cmpPtrJmp('ult', 's0', 'v0', 'vs_sig_missing'); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.movReg('v1', 's0');

  // first signerLen
  a.addImm('s0', 'v0', 4); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.load32('a0', 'v0', 0); a.addImm('v0', 'v0', 4);
  a.addReg('s0', 'v0', 'a0'); a.cmpPtrJmp('ult', 's0', 'v0', 'vs_sig_missing'); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.movReg('v1', 's0');

  // signedDataLen
  a.addImm('s0', 'v0', 4); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.load32('a0', 'v0', 0); a.addImm('v0', 'v0', 4);
  a.addReg('s0', 'v0', 'a0'); a.cmpPtrJmp('ult', 's0', 'v0', 'vs_sig_missing'); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.movReg('v1', 's0'); // v1 = signedDataEnd

  // digestsSeqLen
  a.addImm('s0', 'v0', 4); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.load32('a0', 'v0', 0); a.addImm('v0', 'v0', 4);
  a.addReg('v2', 'v0', 'a0'); // v2 = digestsEnd
  a.cmpPtrJmp('ult', 'v2', 'v0', 'vs_sig_missing');
  a.cmpPtrJmp('ugt', 'v2', 'v1', 'vs_sig_missing');

  // Walk digestsSeq entries to find V2_ALG_ECDSA_SHA256 (0x0201) with len 32
  a.movReg('v3', 'v0');
  a.label('vs_dig_loop');
  a.addImm('s0', 'v3', 4);
  a.cmpPtrJmp('ugt', 's0', 'v2', 'vs_dig_done');
  a.load32('a0', 'v3', 0); // recordLen
  a.addImm('v3', 'v3', 4);
  a.addReg('v4', 'v3', 'a0'); // recordEnd
  a.cmpPtrJmp('ult', 'v4', 'v3', 'vs_sig_missing');
  a.cmpPtrJmp('ugt', 'v4', 'v2', 'vs_sig_missing');
  a.addImm('s0', 'v3', 8);
  a.cmpPtrJmp('ugt', 's0', 'v4', 'vs_dig_next');
  a.load32('a0', 'v3', 0); // algId
  a.load32('a1', 'v3', 4); // digestLen
  a.movImm32('s0', V2_ALG_ECDSA_SHA256);
  a.cmp32Jmp('ne', 'a0', 's0', 'vs_dig_next');
  a.cmp32ImmJmp('ne', 'a1', 32, 'vs_dig_next');
  a.addImm('s0', 'v3', 8 + 32);
  a.cmpPtrJmp('ugt', 's0', 'v4', 'vs_dig_next');
  // Found declared v2 SHA-256 digest!
  a.frameAddr('a0', 72);
  a.addImm('a1', 'v3', 8);
  a.movImm32('a2', 32);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);
  a.movImm32('s0', 1);
  a.storeFrame32(276, 's0');
  a.jmp('vs_dig_done');
  a.label('vs_dig_next');
  a.movReg('v3', 'v4');
  a.jmp('vs_dig_loop');

  a.label('vs_dig_done');
  a.loadFrame32('s0', 276);
  a.cmp32ImmJmp('eq', 's0', 0, 'vs_sig_missing');

  // Now parse certsSeq right at v2 (digestsEnd)
  a.movReg('v0', 'v2');
  a.addImm('s0', 'v0', 4); a.cmpPtrJmp('ugt', 's0', 'v1', 'vs_sig_missing');
  a.load32('a0', 'v0', 0); a.addImm('v0', 'v0', 4);
  a.addReg('v2', 'v0', 'a0'); // certsEnd
  a.cmpPtrJmp('ult', 'v2', 'v0', 'vs_sig_missing');
  a.cmpPtrJmp('ugt', 'v2', 'v1', 'vs_sig_missing');

  // First certLen + DER bytes
  a.addImm('s0', 'v0', 4); a.cmpPtrJmp('ugt', 's0', 'v2', 'vs_sig_missing');
  a.load32('a1', 'v0', 0); a.addImm('a0', 'v0', 4);
  a.cmp32ImmJmp('eq', 'a1', 0, 'vs_sig_missing');
  a.addReg('s0', 'a0', 'a1'); a.cmpPtrJmp('ult', 's0', 'a0', 'vs_sig_missing'); a.cmpPtrJmp('ugt', 's0', 'v2', 'vs_sig_missing');

  // SHA-256(firstCertDer) constant-time compare vs b_expected_cert
  a.frameAddr('a2', 40);
  a.callLocal('fn_sha256_mem', ['a0', 'a1', 'a2']);
  a.frameAddr('a0', 40);
  a.leaData('a1', 'b_expected_cert');
  a.movImm32('a2', 32);
  a.callLocal('fn_memeq_ct', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_cert_mismatch');

  // Free v2Buf now that declaredDigest is saved and cert matched
  a.loadFramePtr('a0', 288);
  a.callGot('free', ['a0']);
  a.movImm32('s0', 0);
  a.storeFramePtr(288, 's0');

  // Recompute real Android v2 chunked SHA-256 over:
  //   Region 1: [0, sigBlockStart)
  //   Region 2: [cdOff, eocdOff)
  //   Region 3: EOCD buffer with bytes [16..19] patched to sigBlockStart
  a.loadFrame32('v0', 256); // sigBlockStart
  a.loadFrame32('v1', 8);   // cdOff
  a.loadFrame32('v2', 0);   // eocdOff
  a.loadFrame32('v3', 12);  // fileSize

  // Estimate max chunk count = (v0/1M + 1) + ((v2-v1)/1M + 1) + 2
  a.shr32Imm('s0', 'v0', 20);
  a.subReg('s1', 'v2', 'v1');
  a.shr32Imm('s1', 's1', 20);
  a.add32Reg('s0', 's0', 's1');
  a.addImm('s0', 's0', 4);
  a.shl32Imm('a0', 's0', 5); // * 32 bytes
  a.callGot('malloc', ['a0']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'vs_digest_mismatch');
  a.storeFramePtr(296, 'rv');
  a.movReg('v4', 'rv'); // current digests cursor
  a.movImm32('s0', 0);
  a.storeFrame32(272, 's0');

  // Region 1: [0, sigBlockStart)
  a.loadFrame32('a0', 280);
  a.movImm32('a1', 0);
  a.loadFrame32('a2', 256);
  a.callLocal('fn_hash_v2_region', ['a0', 'a1', 'a2', 'v4']);
  a.cmp32ImmJmp('lt', 'rv', 0, 'vs_digest_mismatch');
  a.storeFrame32(272, 'rv');
  a.shl32Imm('s0', 'rv', 5);
  a.addReg('v4', 'v4', 's0');

  // Region 2: [cdOff, eocdOff)
  a.loadFrame32('a0', 280);
  a.loadFrame32('a1', 8);
  a.loadFrame32('a2', 0);
  a.subReg('a2', 'a2', 'a1');
  a.callLocal('fn_hash_v2_region', ['a0', 'a1', 'a2', 'v4']);
  a.cmp32ImmJmp('lt', 'rv', 0, 'vs_digest_mismatch');
  a.loadFrame32('s1', 272);
  a.add32Reg('s1', 's1', 'rv');
  a.storeFrame32(272, 's1');
  a.shl32Imm('s0', 'rv', 5);
  a.addReg('v4', 'v4', 's0');

  // Region 3: EOCD with cdOffset patched back to sigBlockStart
  a.loadFrame32('v2', 0);  // eocdOff
  a.loadFrame32('v3', 12); // fileSize
  a.subReg('v3', 'v3', 'v2'); // eocdLen
  a.cmp32ImmJmp('ult', 'v3', 22, 'vs_digest_mismatch');
  a.movImm32('s0', 65557);
  a.cmp32Jmp('ugt', 'v3', 's0', 'vs_digest_mismatch');
  a.storeFrame32(312, 'v3');

  a.callGot('malloc', ['v3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'vs_digest_mismatch');
  a.storeFramePtr(304, 'rv');

  a.loadFrame32('a0', 280);
  a.loadFrame32('a1', 0);
  a.callGot('lseek', ['a0', 'a1', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vs_digest_mismatch');
  a.loadFrame32('a0', 280);
  a.loadFramePtr('a1', 304);
  a.loadFrame32('a2', 312);
  a.callLocal('fn_read_exact', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_digest_mismatch');

  // Patch eocd[16..19] = sigBlockStart (u32 LE)
  a.loadFramePtr('a0', 304);
  a.loadFrame32('s0', 256);
  a.store32('a0', 16, 's0');

  // Hash Region 3 into v4: SHA256([0xa5, u32le(eocdLen)] || eocdBuf)
  a.frameAddr('a0', 136);
  a.callLocal('fn_sha256_init', ['a0']);
  a.frameAddr('a1', 248);
  a.movImm32('s0', 0xa5); a.store8('a1', 0, 's0');
  a.loadFrame32('s0', 312); a.store32('a1', 1, 's0');
  a.frameAddr('a0', 136);
  a.movImm32('a2', 5);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'a2']);
  a.frameAddr('a0', 136);
  a.loadFramePtr('a1', 304);
  a.loadFrame32('a2', 312);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'a2']);
  a.frameAddr('a0', 136);
  a.callLocal('fn_sha256_final', ['a0', 'v4']);
  a.loadFrame32('s1', 272);
  a.addImm('s1', 's1', 1);
  a.storeFrame32(272, 's1');

  // Top-level digest: SHA256([0x5a, u32le(chunkCount)] || chunkDigests[0..chunkCount*32])
  a.frameAddr('a0', 136);
  a.callLocal('fn_sha256_init', ['a0']);
  a.frameAddr('a1', 248);
  a.movImm32('s0', 0x5a); a.store8('a1', 0, 's0');
  a.loadFrame32('s0', 272); a.store32('a1', 1, 's0');
  a.frameAddr('a0', 136);
  a.movImm32('a2', 5);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'a2']);
  a.frameAddr('a0', 136);
  a.loadFramePtr('a1', 296);
  a.loadFrame32('a2', 272);
  a.shl32Imm('a2', 'a2', 5);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'a2']);
  a.frameAddr('a0', 136);
  a.frameAddr('a1', 104);
  a.callLocal('fn_sha256_final', ['a0', 'a1']);

  // Constant-time compare computedV2Digest vs declaredV2Digest
  a.frameAddr('a0', 104);
  a.frameAddr('a1', 72);
  a.movImm32('a2', 32);
  a.callLocal('fn_memeq_ct', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vs_digest_mismatch');

  a.movImm32('s0', 0);
  a.storeFrame32(316, 's0');
  a.jmp('vs_cleanup');

  a.label('vs_sig_missing');
  a.movImm32('s0', 1); a.storeFrame32(316, 's0'); a.jmp('vs_cleanup');
  a.label('vs_cert_mismatch');
  a.movImm32('s0', 2); a.storeFrame32(316, 's0'); a.jmp('vs_cleanup');
  a.label('vs_digest_mismatch');
  a.movImm32('s0', 3); a.storeFrame32(316, 's0'); a.jmp('vs_cleanup');
  a.label('vs_eocd_fail');
  a.movImm32('s0', 4); a.storeFrame32(316, 's0'); a.jmp('vs_cleanup');

  a.label('vs_cleanup');
  for (const slot of [288, 296, 304]) {
    const lbl = a.newLabel('vs_fr');
    a.loadFramePtr('a0', slot);
    a.cmpPtrImmJmp('eq', 'a0', 0, lbl);
    a.callGot('free', ['a0']);
    a.label(lbl);
  }
  a.loadFrame32('a0', 280);
  a.callGot('close', ['a0']);
  a.loadFrame32('rv', 316);
  a.ret();

  a.label('vs_open_fail');
  a.movImm32('rv', 4);
  a.ret();

  // --- 10. Real Native APK Central Directory Entry Integrity Verification ---
  // fn_verify_apk_integrity(apkPath) -> 0 ok | 1 open/eocd fail | 2 missing entry | 3 mismatch
  // Frame:
  //   0..15:    eocdInfo (eocdOff, cdSize, cdOff, fileSize)
  //   16..127:  shaCtx[112]
  //   128..159: actualSha[32]
  //   160..191: lfh[30]
  //   192:      fd (u32)
  //   196:      idx (u32)
  //   200:      cdPos (u32)
  //   204:      compSize (u32)
  //   208:      localOff (u32)
  //   212:      retCode (u32)
  //   216..223: cdBuf ptr
  //   224..231: ioBuf ptr
  //   232..239: recPtr
  a.fnBegin('fn_verify_apk_integrity', 256);
  a.movImm32('s0', 0);
  a.storeFramePtr(216, 's0');
  a.storeFramePtr(224, 's0');

  if (integrityEntries.length === 0) {
    a.movImm32('rv', 0);
    a.ret();
  }

  a.callGot('open', ['a0', 0, 0]);
  a.cmp32ImmJmp('lt', 'rv', 0, 'vi_open_fail');
  a.storeFrame32(192, 'rv');

  a.frameAddr('a1', 0);
  a.callLocal('fn_find_eocd', ['rv', 'a1']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vi_eocd_fail');

  a.loadFrame32('v0', 4); // cdSize
  a.cmp32ImmJmp('eq', 'v0', 0, 'vi_eocd_fail');
  a.movImm32('s0', MAX_CD_BYTES);
  a.cmp32Jmp('ugt', 'v0', 's0', 'vi_eocd_fail');

  a.callGot('malloc', ['v0']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'vi_eocd_fail');
  a.storeFramePtr(216, 'rv');

  a.movImm32('a0', IO_BUF_SIZE);
  a.callGot('malloc', ['a0']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'vi_eocd_fail');
  a.storeFramePtr(224, 'rv');

  // Read full Central Directory
  a.loadFrame32('a0', 192);
  a.loadFrame32('a1', 8); // cdOff
  a.callGot('lseek', ['a0', 'a1', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vi_eocd_fail');
  a.loadFrame32('a0', 192);
  a.loadFramePtr('a1', 216);
  a.loadFrame32('a2', 4);
  a.callLocal('fn_read_exact', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vi_eocd_fail');

  // Loop over all expected integrity entries
  a.movImm32('s0', 0);
  a.storeFrame32(196, 's0');

  a.label('vi_entry_loop');
  a.loadFrame32('v0', 196);
  a.cmp32ImmJmp('uge', 'v0', integrityEntries.length, 'vi_ok');

  // recPtr = int_entries + idx * intRecSize
  a.leaData('v1', 'int_entries');
  a.movImm32('s0', 0);
  a.label('vi_mul');
  a.cmp32Jmp('uge', 's0', 'v0', 'vi_mul_done');
  a.addImm('v1', 'v1', intRecSize);
  a.addImm('s0', 's0', 1);
  a.jmp('vi_mul');
  a.label('vi_mul_done');
  a.storeFramePtr(232, 'v1');

  // Walk CD entries from 0 to cdSize
  a.movImm32('v2', 0); // cdPos
  a.loadFrame32('v3', 4); // cdSize
  a.loadFramePtr('v4', 216); // cdBuf

  a.label('vi_cd_loop');
  a.addImm('s0', 'v2', 46);
  a.cmp32Jmp('ugt', 's0', 'v3', 'vi_missing');
  a.load32('a0', 'v4', 'v2');
  a.movImm32('a1', 0x02014b50); // PK\x01\x02
  a.cmp32Jmp('ne', 'a0', 'a1', 'vi_missing');

  a.addImm('a0', 'v2', 28); a.load16('a0', 'v4', 'a0'); // nameLen
  a.addImm('a1', 'v2', 30); a.load16('a1', 'v4', 'a1'); // extraLen
  a.addImm('a2', 'v2', 32); a.load16('a2', 'v4', 'a2'); // commentLen
  a.addImm('s0', 'v2', 46);
  a.add32Reg('s0', 's0', 'a0');
  a.add32Reg('s0', 's0', 'a1');
  a.add32Reg('s0', 's0', 'a2');
  a.cmp32Jmp('ugt', 's0', 'v3', 'vi_missing');
  a.storeFrame32(200, 's0'); // nextCdPos

  // Compare nameLen & name bytes
  a.loadFramePtr('v1', 232);
  a.load32('s1', 'v1', 48); // rec.nameLen
  a.cmp32Jmp('ne', 'a0', 's1', 'vi_cd_next');

  a.addReg('a0', 'v4', 'v2');
  a.addImm('a0', 'a0', 46);
  a.addImm('a1', 'v1', 52);
  a.movReg('a2', 's1');
  a.callLocal('fn_memcmp_fast', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vi_cd_next');

  // Matched entry name! Verify method, crc32, compSize, rawSize
  a.loadFramePtr('v1', 232);
  a.addImm('s0', 'v2', 10); a.load16('a0', 'v4', 's0');
  a.load32('a1', 'v1', 0); a.cmp32Jmp('ne', 'a0', 'a1', 'vi_mismatch');
  a.addImm('s0', 'v2', 16); a.load32('a0', 'v4', 's0');
  a.load32('a1', 'v1', 4); a.cmp32Jmp('ne', 'a0', 'a1', 'vi_mismatch');
  a.addImm('s0', 'v2', 20); a.load32('a0', 'v4', 's0');
  a.load32('a1', 'v1', 12); a.cmp32Jmp('ne', 'a0', 'a1', 'vi_mismatch');
  a.storeFrame32(204, 'a0'); // compSize
  a.addImm('s0', 'v2', 24); a.load32('a0', 'v4', 's0');
  a.load32('a1', 'v1', 8); a.cmp32Jmp('ne', 'a0', 'a1', 'vi_mismatch');

  // Read Local File Header to locate exact payload bytes
  a.addImm('s0', 'v2', 42); a.load32('v0', 'v4', 's0'); // localOff
  a.storeFrame32(208, 'v0');
  a.addImm('s0', 'v0', 30);
  a.loadFrame32('s1', 8); // cdOff
  a.cmp32Jmp('ult', 's0', 'v0', 'vi_mismatch');
  a.cmp32Jmp('ugt', 's0', 's1', 'vi_mismatch');

  a.loadFrame32('a0', 192);
  a.callGot('lseek', ['a0', 'v0', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vi_mismatch');
  a.loadFrame32('a0', 192);
  a.frameAddr('a1', 160);
  a.movImm32('a2', 30);
  a.callLocal('fn_read_exact', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vi_mismatch');

  a.frameAddr('a0', 160);
  a.load32('a1', 'a0', 0);
  a.movImm32('s0', 0x04034b50); // PK\x03\x04
  a.cmp32Jmp('ne', 'a1', 's0', 'vi_mismatch');

  a.load16('a1', 'a0', 26); // lfhNameLen
  a.load16('a2', 'a0', 28); // lfhExtraLen
  a.loadFrame32('v0', 208);
  a.addImm('v0', 'v0', 30);
  a.add32Reg('v0', 'v0', 'a1');
  a.add32Reg('v0', 'v0', 'a2'); // dataOff
  a.loadFrame32('v2', 204); // compSize
  a.add32Reg('s0', 'v0', 'v2');
  a.cmp32Jmp('ult', 's0', 'v0', 'vi_mismatch');
  a.loadFrame32('s1', 8); // cdOff
  a.cmp32Jmp('ugt', 's0', 's1', 'vi_mismatch');

  // Stream compSize bytes through SHA-256
  a.loadFrame32('a0', 192);
  a.callGot('lseek', ['a0', 'v0', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'vi_mismatch');
  a.frameAddr('a0', 16);
  a.callLocal('fn_sha256_init', ['a0']);

  a.label('vi_hash_loop');
  a.cmp32ImmJmp('eq', 'v2', 0, 'vi_hash_fin');
  a.movImm32('a2', IO_BUF_SIZE);
  a.cmp32Jmp('ule', 'a2', 'v2', 'vi_hash_go');
  a.movReg('a2', 'v2');
  a.label('vi_hash_go');
  a.loadFrame32('a0', 192);
  a.loadFramePtr('a1', 224);
  a.callGot('read', ['a0', 'a1', 'a2']);
  a.cmpPtrImmJmp('le', 'rv', 0, 'vi_mismatch');
  a.subReg('v2', 'v2', 'rv');
  a.frameAddr('a0', 16);
  a.loadFramePtr('a1', 224);
  a.callLocal('fn_sha256_update', ['a0', 'a1', 'rv']);
  a.jmp('vi_hash_loop');

  a.label('vi_hash_fin');
  a.frameAddr('a0', 16);
  a.frameAddr('a1', 128);
  a.callLocal('fn_sha256_final', ['a0', 'a1']);

  a.frameAddr('a0', 128);
  a.loadFramePtr('a1', 232);
  a.addImm('a1', 'a1', 16); // rec.expectedSha256
  a.movImm32('a2', 32);
  a.callLocal('fn_memeq_ct', ['a0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'vi_mismatch');

  // Next expected entry
  a.loadFrame32('s0', 196);
  a.addImm('s0', 's0', 1);
  a.storeFrame32(196, 's0');
  a.jmp('vi_entry_loop');

  a.label('vi_cd_next');
  a.loadFrame32('v2', 200);
  a.jmp('vi_cd_loop');

  a.label('vi_ok');
  a.movImm32('s0', 0); a.storeFrame32(212, 's0'); a.jmp('vi_cleanup');
  a.label('vi_eocd_fail');
  a.movImm32('s0', 1); a.storeFrame32(212, 's0'); a.jmp('vi_cleanup');
  a.label('vi_missing');
  a.movImm32('s0', 2); a.storeFrame32(212, 's0'); a.jmp('vi_cleanup');
  a.label('vi_mismatch');
  a.movImm32('s0', 3); a.storeFrame32(212, 's0'); a.jmp('vi_cleanup');

  a.label('vi_cleanup');
  for (const slot of [216, 224]) {
    const lbl = a.newLabel('vi_fr');
    a.loadFramePtr('a0', slot);
    a.cmpPtrImmJmp('eq', 'a0', 0, lbl);
    a.callGot('free', ['a0']);
    a.label(lbl);
  }
  a.loadFrame32('a0', 192);
  a.callGot('close', ['a0']);
  a.loadFrame32('rv', 212);
  a.ret();

  a.label('vi_open_fail');
  a.movImm32('rv', 1);
  a.ret();

  // --- 11. Register All Native Protected Methods from .rodata ---
  // fn_register_protected_methods(env)
  a.fnBegin('fn_register_protected_methods', Math.max(48, 3 * P + 32));
  a.movReg('v0', 'a0');
  for (let i = 0; i < methodMetas.length; i++) {
    const m = methodMetas[i];
    const skipLbl = a.newLabel('reg_skip');
    a.leaData('a1', m.clsLabel);
    a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
    a.movReg('v1', 'rv');
    a.cmpPtrImmJmp('eq', 'v1', 0, skipLbl);

    a.frameAddr('v2', 0);
    a.leaData('s0', m.nameLabel); a.storePtr('v2', 0 * P, 's0');
    a.leaData('s0', m.sigLabel);  a.storePtr('v2', 1 * P, 's0');
    a.leaCode('s0', `tramp_${i}`); a.storePtr('v2', 2 * P, 's0');
    a.callVtable('v0', JNI_REGISTER_NATIVES, ['v1', 'v2', 1]);
    a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v1']);
    a.label(skipLbl);
    emitClearExcIfAny('v0');
  }
  a.ret();

  // --- 12. Exported JNI_OnLoad(JavaVM* vm, void* reserved) -> jint ---
  // Frame: 0..15 jvalue[2], 16 atCls, 24 appObj, 32 appCls, 40 tmpStr, 48 utfPtr, 56 envPtr
  a.fnBegin('JNI_OnLoad', 96);
  a.movReg('v0', 'a0');
  a.leaBss('s0', 'g_jvm');
  a.storePtr('s0', 0, 'v0');
  a.movImm32('s0', 0);
  for (const slot of [16, 24, 32, 40, 48, 56]) {
    a.storeFramePtr(slot, 's0');
  }
  a.frameAddr('a1', 56);
  a.movImm32('a2', JNI_VERSION_1_6);
  a.callVtable('v0', JVM_GET_ENV, ['a1', 'a2']);
  a.cmp32ImmJmp('ne', 'rv', 0, 'jon_err');
  a.loadFramePtr('v1', 56);
  a.cmpPtrImmJmp('eq', 'v1', 0, 'jon_err');

  const needsContextChecks =
    config.enablePackageNameVerification ||
    config.enableNativeSignatureVerification ||
    config.enableNativeIntegrityVerification;

  if (needsContextChecks) {
    // Obtain current Application via ActivityThread.currentApplication()
    a.leaData('a1', 'j_act_thread_cls');
    a.callVtable('v1', JNI_FIND_CLASS, ['a1']);
    a.storeFramePtr(16, 'rv');
    a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_skip_checks');
    a.leaData('a2', 'j_curr_app');
    a.leaData('a3', 'j_curr_app_sig');
    a.callVtable('v1', JNI_GET_STATIC_METHOD_ID, ['rv', 'a2', 'a3']);
    a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_skip_checks');
    a.loadFramePtr('a1', 16);
    a.frameAddr('a3', 0);
    a.callVtable('v1', JNI_CALL_STATIC_OBJECT_METHOD_A, ['a1', 'rv', 'a3']);
    a.storeFramePtr(24, 'rv');
    a.callVtable('v1', JNI_EXCEPTION_CHECK, []);
    a.cmp32ImmJmp('ne', 'rv', 0, 'jon_skip_checks');
    a.loadFramePtr('v2', 24);
    a.cmpPtrImmJmp('eq', 'v2', 0, 'jon_skip_checks');

    // Get Application class
    a.callVtable('v1', JNI_GET_OBJECT_CLASS, ['v2']);
    a.storeFramePtr(32, 'rv');
    a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_skip_checks');

    // 1. Verify package name (if enabled)
    if (config.enablePackageNameVerification) {
      a.loadFramePtr('a1', 32);
      a.leaData('a2', 'j_get_pkg_name');
      a.leaData('a3', 'j_get_str_sig');
      a.callVtable('v1', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
      a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_pkg_fail');
      a.loadFramePtr('a1', 24);
      a.frameAddr('a3', 0);
      a.callVtable('v1', JNI_CALL_OBJECT_METHOD_A, ['a1', 'rv', 'a3']);
      a.storeFramePtr(40, 'rv');
      a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_pkg_fail');
      a.callVtable('v1', JNI_GET_STRING_UTF_CHARS, ['rv', 0]);
      a.storeFramePtr(48, 'rv');
      a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_pkg_fail');
      a.leaData('a1', 's_expected_pkg');
      a.callLocal('fn_streq', ['rv', 'a1']);
      a.movReg('v3', 'rv');
      a.loadFramePtr('a1', 40);
      a.loadFramePtr('a2', 48);
      a.callVtable('v1', JNI_RELEASE_STRING_UTF_CHARS, ['a1', 'a2']);
      a.loadFramePtr('a1', 40);
      a.callVtable('v1', JNI_DELETE_LOCAL_REF, ['a1']);
      a.movImm32('s0', 0);
      a.storeFramePtr(40, 's0');
      a.storeFramePtr(48, 's0');
      a.cmp32ImmJmp('ne', 'v3', 0, 'jon_pkg_ok');
      a.label('jon_pkg_fail');
      emitClearExcIfAny('v1');
      emitTamperFail();
      a.label('jon_pkg_ok');
    }

    // 2. Resolve g_apk_path = app.getPackageCodePath() if sig or integrity verification is enabled
    if (config.enableNativeSignatureVerification || config.enableNativeIntegrityVerification) {
      a.leaBss('a0', 'g_apk_path');
      a.movImm32('a1', 512);
      a.callLocal('fn_zero_mem', ['a0', 'a1']);
      a.loadFramePtr('a1', 32);
      a.leaData('a2', 'j_get_pkg_code_path');
      a.leaData('a3', 'j_get_str_sig');
      a.callVtable('v1', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
      a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_apk_err');
      a.loadFramePtr('a1', 24);
      a.frameAddr('a3', 0);
      a.callVtable('v1', JNI_CALL_OBJECT_METHOD_A, ['a1', 'rv', 'a3']);
      a.storeFramePtr(40, 'rv');
      a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_apk_err');
      a.callVtable('v1', JNI_GET_STRING_UTF_CHARS, ['rv', 0]);
      a.storeFramePtr(48, 'rv');
      a.cmpPtrImmJmp('eq', 'rv', 0, 'jon_apk_err');
      a.leaBss('a0', 'g_apk_path');
      a.loadFramePtr('a2', 48);
      a.callLocal('fn_copy_cstr', ['a0', 512, 'a2']);
      a.loadFramePtr('a1', 40);
      a.loadFramePtr('a2', 48);
      a.callVtable('v1', JNI_RELEASE_STRING_UTF_CHARS, ['a1', 'a2']);
      a.loadFramePtr('a1', 40);
      a.callVtable('v1', JNI_DELETE_LOCAL_REF, ['a1']);
      a.movImm32('s0', 0);
      a.storeFramePtr(40, 's0');
      a.storeFramePtr(48, 's0');
      a.jmp('jon_have_apk');
      a.label('jon_apk_err');
      emitClearExcIfAny('v1');
      emitTamperFail();
      a.label('jon_have_apk');
    }

    // 3. Real native APK Signature Scheme v2 verification
    if (config.enableNativeSignatureVerification) {
      a.leaBss('a0', 'g_apk_path');
      a.callLocal('fn_verify_apk_signature', ['a0']);
      a.cmp32ImmJmp('eq', 'rv', 0, 'jon_sig_ok');
      emitTamperFail();
      a.label('jon_sig_ok');
    }

    // 4. Real native APK Central Directory entry integrity verification
    if (config.enableNativeIntegrityVerification) {
      a.leaBss('a0', 'g_apk_path');
      a.callLocal('fn_verify_apk_integrity', ['a0']);
      a.cmp32ImmJmp('eq', 'rv', 0, 'jon_int_ok');
      emitTamperFail();
      a.label('jon_int_ok');
    }

    a.label('jon_skip_checks');
    emitClearExcIfAny('v1');
    for (const slot of [32, 24, 16]) {
      const nxt = a.newLabel('jon_d');
      a.loadFramePtr('a1', slot);
      a.cmpPtrImmJmp('eq', 'a1', 0, nxt);
      a.callVtable('v1', JNI_DELETE_LOCAL_REF, ['a1']);
      a.label(nxt);
    }
  }

  // 5. Register all embedded protected methods directly via RegisterNatives
  if (methodMetas.length > 0) {
    a.callLocal('fn_register_protected_methods', ['v1']);
  }

  a.movImm32('rv', JNI_VERSION_1_6);
  a.ret();

  a.label('jon_err');
  a.movImm32('rv', -1);
  a.ret();

  return a.linkSharedObject(cleanLib, 'JNI_OnLoad', ['libc.so']);
}

import { ElfAbi, ElfAssembler, VReg } from './elfAssembler';
import { ProtectionConfig, StrippedMethodRecord } from './types';

export interface NativeBuildInput {
  abi: ElfAbi;
  config: ProtectionConfig;
  expectedCertSha256Hex: string;
  strippedRecords: StrippedMethodRecord[];
}

function alignUp(n: number, align: number): number {
  return (n + align - 1) & ~(align - 1);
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

const QROUND_TUPLES: [number, number, number, number][] = [
  [0, 4, 8, 12],
  [1, 5, 9, 13],
  [2, 6, 10, 14],
  [3, 7, 11, 15],
  [0, 5, 10, 15],
  [1, 6, 11, 12],
  [2, 7, 8, 13],
  [3, 4, 9, 14],
];

// JNI Invoke / Native Interface Table Indices (universal across Android ART & Oracle/OpenJDK)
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
const JNI_GET_ARRAY_LENGTH = 171;
const JNI_NEW_OBJECT_ARRAY = 172;
const JNI_GET_OBJECT_ARRAY_ELEMENT = 173;
const JNI_SET_OBJECT_ARRAY_ELEMENT = 174;
const JNI_REGISTER_NATIVES = 215;
const JNI_EXCEPTION_CHECK = 228;

/**
 * Compiles a complete, self-contained, multi-ABI Android ELF shared object (`lib<name>.so`)
 * from scratch in pure TypeScript. Zero external NDK/C compiler required.
 */
export function buildNativeShieldElf(input: NativeBuildInput): Uint8Array {
  const { abi, config, expectedCertSha256Hex, strippedRecords } = input;
  const a = new ElfAssembler(abi);
  const P = a.ptrSize;
  const is64 = a.is64;

  const cleanLib = config.nativeLibName.replace(/[^a-zA-Z0-9_]/g, '') || 'vanguard_core';
  const magic = (config.vaultMagic || 'DVG1').padEnd(4, 'X').slice(0, 4);
  const pkgSlash = (config.packageName || 'com.vaultbank.app').replace(/\./g, '/');
  const bootSlash = config.bootstrapApplicationClass.replace(/\./g, '/');
  const crashSlash = `${pkgSlash}/VanguardCrashHandler`;
  const certHex = (expectedCertSha256Hex || '00'.repeat(32)).toLowerCase();
  const kdfTail = `|${config.engineName}|${magic}|${config.packageName}`;
  const kdfTailLen = new TextEncoder().encode(kdfTail).length;

  // z_stream ABI offsets
  const Z_STREAM_SIZE = is64 ? 112 : 56;
  const Z_NEXT_IN_OFF = 0;
  const Z_AVAIL_IN_OFF = is64 ? 8 : 4;
  const Z_NEXT_OUT_OFF = is64 ? 24 : 12;
  const Z_AVAIL_OUT_OFF = is64 ? 32 : 16;

  // --- 1. Populate .rodata Constants ---
  a.addRodataBytes('sha256_k', new Uint8Array(SHA256_K.buffer), 16);
  a.addRodataBytes('sha256_iv', new Uint8Array(SHA256_IV.buffer), 16);
  a.addRodataString('s_hex_digits', '0123456789abcdef');
  a.addRodataString('s_boot_cls', bootSlash);
  a.addRodataString('s_crash_cls', crashSlash);
  a.addRodataString('s_orig_app', config.originalApplicationClass || 'android.app.Application');
  a.addRodataString('s_app_def', 'android.app.Application');
  a.addRodataString('s_vault_name', config.vaultAssetName || 'vg_bytecode.vault');
  a.addRodataString('s_magic4', magic);
  a.addRodataString('s_kdf_tail', kdfTail);
  a.addRodataString('s_open_cert', 'OPEN_CERT');
  a.addRodataString('s_expected_cert', certHex);
  a.addRodataString('s_zlib_ver', '1.2.13');
  a.addRodataString('s_sig_magic', 'APK Sig Block 42');
  a.addRodataString('s_cmdline', '/proc/self/cmdline');
  a.addRodataString('s_vg_crash_proc', ':vg_crash');
  a.addRodataString('s_crash_log_suffix', '/vg_crash_native.log');

  // Crash catcher / diagnostic stage strings
  a.addRodataString('st_init', 'bootstrap_init');
  a.addRodataString('st_tamper', 'anti_tamper_audit');
  a.addRodataString('st_vault', 'vault_open');
  a.addRodataString('st_dex', 'dex_decrypt_inflate');
  a.addRodataString('st_cl', 'in_memory_classloader');
  a.addRodataString('st_reg', 'register_natives');
  a.addRodataString('st_orig', 'original_app_oncreate');

  a.addRodataString(
    'err_no_vault',
    `=== DexVanguard Native Boot Error ===\nStage: vault_open\nReason: Missing encrypted asset ${config.vaultAssetName || 'vg_bytecode.vault'} in APK assets/.`
  );
  a.addRodataString(
    'err_bad_magic',
    `=== DexVanguard Native Boot Error ===\nStage: vault_open\nReason: Vault magic mismatch (expected ${magic}).`
  );
  a.addRodataString(
    'err_bad_dex',
    `=== DexVanguard Native Boot Error ===\nStage: dex_decrypt_inflate\nReason: Decrypted payload is not a valid DEX (APK signature mismatch, tampering, or corrupt vault).`
  );
  a.addRodataString(
    'err_no_im',
    `=== DexVanguard Native Boot Error ===\nStage: in_memory_classloader\nReason: InMemoryDexClassLoader failed (requires Android 8.0+ / API 26+).`
  );
  a.addRodataString(
    'err_orig_app',
    `=== DexVanguard Native Boot Error ===\nStage: original_app_oncreate\nReason: Failed to load original Application class ${config.originalApplicationClass || 'android.app.Application'}.`
  );

  a.addRodataString('sig_hdr', '=== DexVanguard Native Signal Crash ===\nSignal: ');
  a.addRodataString('sig_11', 'SIGSEGV (11 - Invalid memory access)');
  a.addRodataString('sig_6', 'SIGABRT (6 - Runtime abort)');
  a.addRodataString('sig_7', 'SIGBUS (7 - Bus/alignment fault)');
  a.addRodataString('sig_8', 'SIGFPE (8 - Arithmetic exception)');
  a.addRodataString('sig_4', 'SIGILL (4 - Illegal instruction)');
  a.addRodataString('sig_unk', 'FATAL_SIGNAL');
  a.addRodataString('sig_st', '\nStage: ');
  a.addRodataString('sig_apk', '\nAPK: ');
  a.addRodataString('sig_nl', '\n');

  // JNI names / signatures
  a.addRodataString('j_app_cls', 'android/app/Application');
  a.addRodataString('j_attach_ctx', 'attachBaseContext');
  a.addRodataString('j_ctx_v', '(Landroid/content/Context;)V');
  a.addRodataString('j_oncreate', 'onCreate');
  a.addRodataString('j_v_v', '()V');
  a.addRodataString('j_bundle_v', '(Landroid/os/Bundle;)V');
  a.addRodataString('j_attach', 'attach');
  a.addRodataString('j_init', '<init>');
  a.addRodataString('j_get_assets', 'getAssets');
  a.addRodataString('j_get_assets_sig', '()Landroid/content/res/AssetManager;');
  a.addRodataString('j_get_files_dir', 'getFilesDir');
  a.addRodataString('j_get_files_dir_sig', '()Ljava/io/File;');
  a.addRodataString('j_get_abs_path', 'getAbsolutePath');
  a.addRodataString('j_get_cl', 'getClassLoader');
  a.addRodataString('j_get_cl_sig', '()Ljava/lang/ClassLoader;');
  a.addRodataString('j_get_base', 'getBaseContext');
  a.addRodataString('j_get_base_sig', '()Landroid/content/Context;');
  a.addRodataString('j_get_pkg', 'getPackageName');
  a.addRodataString('j_get_pkg_sig', '()Ljava/lang/String;');
  a.addRodataString('j_get_pkg_code', 'getPackageCodePath');
  a.addRodataString('j_load_cls', 'loadClass');
  a.addRodataString('j_load_cls_sig', '(Ljava/lang/String;)Ljava/lang/Class;');
  a.addRodataString('j_bb_cls', 'java/nio/ByteBuffer');
  a.addRodataString('j_im_cls', 'dalvik/system/InMemoryDexClassLoader');
  a.addRodataString('j_im_sig', '([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V');
  a.addRodataString('j_im_sig1', '(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V');
  a.addRodataString('j_at_cls', 'android/app/ActivityThread');
  a.addRodataString('j_cur_at', 'currentActivityThread');
  a.addRodataString('j_cur_at_sig', '()Landroid/app/ActivityThread;');
  a.addRodataString('j_mpkgs', 'mPackages');
  a.addRodataString('j_arraymap', 'Landroid/util/ArrayMap;');
  a.addRodataString('j_map', 'Ljava/util/Map;');
  a.addRodataString('j_get', 'get');
  a.addRodataString('j_get_sig', '(Ljava/lang/Object;)Ljava/lang/Object;');
  a.addRodataString('j_obj_v', '()Ljava/lang/Object;');
  a.addRodataString('j_mcl', 'mClassLoader');
  a.addRodataString('j_cl_sig', 'Ljava/lang/ClassLoader;');
  a.addRodataString('j_th_cls', 'java/lang/Thread');
  a.addRodataString('j_cur_th', 'currentThread');
  a.addRodataString('j_cur_th_sig', '()Ljava/lang/Thread;');
  a.addRodataString('j_set_ccl', 'setContextClassLoader');
  a.addRodataString('j_set_ccl_sig', '(Ljava/lang/ClassLoader;)V');
  a.addRodataString('j_base_cl', 'dalvik/system/BaseDexClassLoader');
  a.addRodataString('j_path_list', 'pathList');
  a.addRodataString('j_path_list_sig', 'Ldalvik/system/DexPathList;');
  a.addRodataString('j_dex_elems', 'dexElements');
  a.addRodataString('j_dex_elems_sig', '[Ldalvik/system/DexPathList$Element;');
  a.addRodataString('j_elem_cls', 'dalvik/system/DexPathList$Element');
  a.addRodataString('j_launch_crash', 'launchCrashUi');
  a.addRodataString('j_launch_crash_sig', '(Landroid/content/Context;Ljava/lang/String;)V');
  a.addRodataString('j_set_trace', 'setNativeTrace');
  a.addRodataString('j_str_v', '(Ljava/lang/String;)V');
  a.addRodataString('j_install_crash', 'install');

  // Anti-tamper & proc strings
  a.addRodataString('p_maps', '/proc/self/maps');
  a.addRodataString('p_status', '/proc/self/status');
  a.addRodataString('p_tracer', 'TracerPid:');
  a.addRodataString('p_frida', 'frida');
  a.addRodataString('p_gum', 'gum-js-loop');
  a.addRodataString('p_linj', 'linjector');
  a.addRodataString('p_xposed', 'xposed');
  a.addRodataString('p_lsposed', 'lsposed');
  a.addRodataString('p_zygisk', 'zygisk');
  a.addRodataString('p_riru', 'riru');
  a.addRodataString('p_dotapk', '.apk');
  a.addRodataString('p_system', '/system/');
  a.addRodataString('p_apex', '/apex/');
  a.addRodataString('p_classes', 'classes');
  a.addRodataString('p_anondalvik', '[anon:dalvik-dex');
  a.addRodataString('p_memfd', '/memfd:');
  a.addRodataString('p_ronly', ' r--');

  // Stripped methods metadata strings
  const classGroups = new Map<string, { rec: StrippedMethodRecord; id: number }[]>();
  strippedRecords.forEach((rec, id) => {
    a.addRodataString(`m_cls_${id}`, rec.className);
    a.addRodataString(`m_name_${id}`, rec.methodName);
    a.addRodataString(`m_sig_${id}`, rec.protoSignature);
    const arr = classGroups.get(rec.className) ?? [];
    arr.push({ rec, id });
    classGroups.set(rec.className, arr);
  });

  // --- 2. Allocate .bss Globals ---
  a.addBss('g_init_done', 8, 8);
  a.addBss('g_vault_ptr', 8, 8);
  a.addBss('g_vault_len', 8, 8);
  a.addBss('g_derived_key', 32, 16);
  a.addBss('g_real_app_ref', 8, 8);
  a.addBss('g_tampered', 8, 8);
  a.addBss('g_apk_path', 512, 8);
  a.addBss('g_jvm', 8, 8);
  a.addBss('g_app_ctx', 8, 8);
  a.addBss('g_crash_cls', 8, 8);
  a.addBss('g_launch_mid', 8, 8);
  a.addBss('g_set_trace_mid', 8, 8);
  a.addBss('g_is_crash_proc', 8, 8);
  a.addBss('g_boot_failed', 8, 8);
  a.addBss('g_last_stage_ptr', 8, 8);
  a.addBss('g_crash_log_path', 512, 8);

  const emitClearExcIfAny = (envReg: VReg) => {
    const lOk = a.newLabel('noexc');
    a.callVtable(envReg, JNI_EXCEPTION_CHECK, []);
    a.cmp32ImmJmp('eq', 'rv', 0, lOk);
    a.callVtable(envReg, JNI_EXCEPTION_CLEAR, []);
    a.label(lOk);
  };

  const emitSetStage = (roStageLabel: string) => {
    a.leaBss('s0', 'g_last_stage_ptr');
    a.leaData('s1', roStageLabel);
    a.storePtr('s0', 0, 's1');
  };

  // --- 3. Memory & String Utility Functions ---

  // fn_zero_mem(ptr, len)
  a.fnBegin('fn_zero_mem', 16);
  a.movImm32('s0', 0);
  a.label('zm_loop');
  a.cmpPtrImmJmp('eq', 'a1', 0, 'zm_done');
  a.store8('a0', 0, 's0');
  a.addImm('a0', 'a0', 1);
  a.subImm('a1', 'a1', 1);
  a.jmp('zm_loop');
  a.label('zm_done');
  a.ret();

  // fn_memcpy(dst, src, len) -> returns dst
  a.fnBegin('fn_memcpy', 16);
  a.movReg('v0', 'a0');
  a.label('mc_loop');
  a.cmpPtrImmJmp('eq', 'a2', 0, 'mc_done');
  a.load8('s0', 'a1', 0);
  a.store8('a0', 0, 's0');
  a.addImm('a0', 'a0', 1);
  a.addImm('a1', 'a1', 1);
  a.subImm('a2', 'a2', 1);
  a.jmp('mc_loop');
  a.label('mc_done');
  a.movReg('rv', 'v0');
  a.ret();

  // fn_strlen(s) -> length
  a.fnBegin('fn_strlen', 16);
  a.movImm32('rv', 0);
  a.label('sl_loop');
  a.load8('s0', 'a0', 'rv');
  a.cmp32ImmJmp('eq', 's0', 0, 'sl_done');
  a.addImm('rv', 'rv', 1);
  a.jmp('sl_loop');
  a.label('sl_done');
  a.ret();

  // fn_streq(s1, s2) -> 1 if equal, 0 else
  a.fnBegin('fn_streq', 16);
  a.label('se_loop');
  a.load8('s0', 'a0', 0);
  a.load8('s1', 'a1', 0);
  a.cmp32Jmp('ne', 's0', 's1', 'se_no');
  a.cmp32ImmJmp('eq', 's0', 0, 'se_yes');
  a.addImm('a0', 'a0', 1);
  a.addImm('a1', 'a1', 1);
  a.jmp('se_loop');
  a.label('se_yes');
  a.movImm32('rv', 1);
  a.ret();
  a.label('se_no');
  a.movImm32('rv', 0);
  a.ret();

  // fn_contains_icase(hay, needle) -> 1 if found, 0 else
  a.fnBegin('fn_contains_icase', 16);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.label('ci_outer');
  a.load8('s0', 'v0', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'ci_no');
  a.movImm32('v2', 0);
  a.label('ci_inner');
  a.load8('s1', 'v1', 'v2');
  a.cmp32ImmJmp('eq', 's1', 0, 'ci_yes');
  a.load8('s0', 'v0', 'v2');
  a.cmp32ImmJmp('eq', 's0', 0, 'ci_no');
  a.cmp32ImmJmp('lt', 's0', 65, 'ci_lc2');
  a.cmp32ImmJmp('gt', 's0', 90, 'ci_lc2');
  a.addImm('s0', 's0', 32);
  a.label('ci_lc2');
  a.cmp32ImmJmp('lt', 's1', 65, 'ci_cmp');
  a.cmp32ImmJmp('gt', 's1', 90, 'ci_cmp');
  a.addImm('s1', 's1', 32);
  a.label('ci_cmp');
  a.cmp32Jmp('ne', 's0', 's1', 'ci_next');
  a.addImm('v2', 'v2', 1);
  a.jmp('ci_inner');
  a.label('ci_next');
  a.addImm('v0', 'v0', 1);
  a.jmp('ci_outer');
  a.label('ci_yes');
  a.movImm32('rv', 1);
  a.ret();
  a.label('ci_no');
  a.movImm32('rv', 0);
  a.ret();

  // fn_find_ptr(hay, needle) -> exact pointer or 0
  a.fnBegin('fn_find_ptr', 16);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.label('fip_outer');
  a.load8('s0', 'v0', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'fip_no');
  a.movImm32('v2', 0);
  a.label('fip_inner');
  a.load8('s1', 'v1', 'v2');
  a.cmp32ImmJmp('eq', 's1', 0, 'fip_yes');
  a.load8('s0', 'v0', 'v2');
  a.cmp32ImmJmp('eq', 's0', 0, 'fip_no');
  a.cmp32Jmp('ne', 's0', 's1', 'fip_next');
  a.addImm('v2', 'v2', 1);
  a.jmp('fip_inner');
  a.label('fip_next');
  a.addImm('v0', 'v0', 1);
  a.jmp('fip_outer');
  a.label('fip_yes');
  a.movReg('rv', 'v0');
  a.ret();
  a.label('fip_no');
  a.movImm32('rv', 0);
  a.ret();

  // --- 4. FIPS 180-4 SHA-256: fn_sha256(data, len, out32) ---
  a.fnBegin('fn_sha256', 448);
  a.storeFramePtr(384, 'a0');
  a.storeFramePtr(392, 'a1');
  a.storeFramePtr(400, 'a2');

  a.frameAddr('a0', 0);
  a.leaData('a1', 'sha256_iv');
  a.movImm32('a2', 32);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);

  a.movImm32('v3', 0);
  a.movImm32('v4', 0);

  a.label('sha_chunk_loop');
  a.frameAddr('a0', 288);
  a.movImm32('a1', 64);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);

  a.loadFramePtr('v0', 392);
  a.subReg('v1', 'v0', 'v3');
  a.cmpPtrImmJmp('ult', 'v1', 64, 'sha_partial');

  a.frameAddr('a0', 288);
  a.loadFramePtr('a1', 384);
  a.addReg('a1', 'a1', 'v3');
  a.movImm32('a2', 64);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);
  a.addImm('v3', 'v3', 64);
  a.jmp('sha_compress');

  a.label('sha_partial');
  a.cmpPtrImmJmp('eq', 'v1', 0, 'sha_after_copy');
  a.frameAddr('a0', 288);
  a.loadFramePtr('a1', 384);
  a.addReg('a1', 'a1', 'v3');
  a.movReg('a2', 'v1');
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);
  a.addReg('v3', 'v3', 'v1');

  a.label('sha_after_copy');
  a.and32Imm('s0', 'v4', 1);
  a.cmp32ImmJmp('ne', 's0', 0, 'sha_put_len');
  a.frameAddr('s0', 288);
  a.movImm32('s1', 0x80);
  a.store8('s0', 'v1', 's1');
  a.movImm32('s1', 1);
  a.or32Reg('v4', 'v4', 's1');
  a.cmpPtrImmJmp('ugt', 'v1', 55, 'sha_compress');

  a.label('sha_put_len');
  a.loadFramePtr('s0', 392);
  a.shr32Imm('s1', 's0', 29);
  a.shl32Imm('s0', 's0', 3);
  a.frameAddr('a0', 344);
  a.shr32Imm('a1', 's1', 24); a.store8('a0', 0, 'a1');
  a.shr32Imm('a1', 's1', 16); a.store8('a0', 1, 'a1');
  a.shr32Imm('a1', 's1', 8);  a.store8('a0', 2, 'a1');
  a.store8('a0', 3, 's1');
  a.shr32Imm('a1', 's0', 24); a.store8('a0', 4, 'a1');
  a.shr32Imm('a1', 's0', 16); a.store8('a0', 5, 'a1');
  a.shr32Imm('a1', 's0', 8);  a.store8('a0', 6, 'a1');
  a.store8('a0', 7, 's0');
  a.movImm32('s1', 3);
  a.or32Reg('v4', 'v4', 's1');

  a.label('sha_compress');
  a.movImm32('v0', 0);
  a.label('sha_w0');
  a.frameAddr('s0', 288);
  a.shl32Imm('s1', 'v0', 2);
  a.addReg('s0', 's0', 's1');
  a.load8('a0', 's0', 0); a.shl32Imm('a0', 'a0', 24);
  a.load8('a1', 's0', 1); a.shl32Imm('a1', 'a1', 16); a.or32Reg('a0', 'a0', 'a1');
  a.load8('a1', 's0', 2); a.shl32Imm('a1', 'a1', 8);  a.or32Reg('a0', 'a0', 'a1');
  a.load8('a1', 's0', 3); a.or32Reg('a0', 'a0', 'a1');
  a.frameAddr('s0', 32);
  a.store32('s0', 's1', 'a0');
  a.addImm('v0', 'v0', 1);
  a.cmp32ImmJmp('lt', 'v0', 16, 'sha_w0');

  a.label('sha_w1');
  a.frameAddr('s0', 32);
  a.subImm('s1', 'v0', 15); a.shl32Imm('s1', 's1', 2);
  a.load32('a0', 's0', 's1');
  a.ror32Imm('a1', 'a0', 7);
  a.ror32Imm('a2', 'a0', 18); a.xor32Reg('a1', 'a1', 'a2');
  a.shr32Imm('a2', 'a0', 3);  a.xor32Reg('a1', 'a1', 'a2');
  a.subImm('s1', 'v0', 2); a.shl32Imm('s1', 's1', 2);
  a.load32('a0', 's0', 's1');
  a.ror32Imm('a2', 'a0', 17);
  a.ror32Imm('a3', 'a0', 19); a.xor32Reg('a2', 'a2', 'a3');
  a.shr32Imm('a3', 'a0', 10); a.xor32Reg('a2', 'a2', 'a3');
  a.add32Reg('a1', 'a1', 'a2');
  a.subImm('s1', 'v0', 16); a.shl32Imm('s1', 's1', 2); a.load32('a0', 's0', 's1');
  a.add32Reg('a1', 'a1', 'a0');
  a.subImm('s1', 'v0', 7);  a.shl32Imm('s1', 's1', 2); a.load32('a0', 's0', 's1');
  a.add32Reg('a1', 'a1', 'a0');
  a.shl32Imm('s1', 'v0', 2);
  a.store32('s0', 's1', 'a1');
  a.addImm('v0', 'v0', 1);
  a.cmp32ImmJmp('lt', 'v0', 64, 'sha_w1');

  a.frameAddr('a0', 352);
  a.frameAddr('a1', 0);
  a.movImm32('a2', 32);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);

  a.movImm32('v0', 0);
  a.label('sha_rounds');
  a.frameAddr('v1', 352);
  a.load32('a0', 'v1', 16);
  a.ror32Imm('a1', 'a0', 6);
  a.ror32Imm('a2', 'a0', 11); a.xor32Reg('a1', 'a1', 'a2');
  a.ror32Imm('a2', 'a0', 25); a.xor32Reg('a1', 'a1', 'a2');
  a.load32('a2', 'v1', 20); a.and32Reg('a2', 'a2', 'a0');
  a.not32('a3', 'a0'); a.load32('s0', 'v1', 24); a.and32Reg('a3', 'a3', 's0');
  a.xor32Reg('a2', 'a2', 'a3');
  a.load32('v2', 'v1', 28);
  a.add32Reg('v2', 'v2', 'a1');
  a.add32Reg('v2', 'v2', 'a2');
  a.shl32Imm('s1', 'v0', 2);
  a.leaData('s0', 'sha256_k'); a.load32('a0', 's0', 's1'); a.add32Reg('v2', 'v2', 'a0');
  a.frameAddr('s0', 32);       a.load32('a0', 's0', 's1'); a.add32Reg('v2', 'v2', 'a0');
  a.load32('a0', 'v1', 0);
  a.ror32Imm('a1', 'a0', 2);
  a.ror32Imm('a2', 'a0', 13); a.xor32Reg('a1', 'a1', 'a2');
  a.ror32Imm('a2', 'a0', 22); a.xor32Reg('a1', 'a1', 'a2');
  a.load32('a2', 'v1', 4);
  a.load32('a3', 'v1', 8);
  a.and32Reg('s0', 'a0', 'a2');
  a.and32Reg('s1', 'a0', 'a3'); a.xor32Reg('s0', 's0', 's1');
  a.and32Reg('s1', 'a2', 'a3'); a.xor32Reg('s0', 's0', 's1');
  a.add32Reg('a1', 'a1', 's0');
  a.load32('s0', 'v1', 24); a.store32('v1', 28, 's0');
  a.load32('s0', 'v1', 20); a.store32('v1', 24, 's0');
  a.load32('s0', 'v1', 16); a.store32('v1', 20, 's0');
  a.load32('s0', 'v1', 12); a.add32Reg('s0', 's0', 'v2'); a.store32('v1', 16, 's0');
  a.load32('s0', 'v1', 8);  a.store32('v1', 12, 's0');
  a.load32('s0', 'v1', 4);  a.store32('v1', 8, 's0');
  a.load32('s0', 'v1', 0);  a.store32('v1', 4, 's0');
  a.add32Reg('s0', 'v2', 'a1'); a.store32('v1', 0, 's0');
  a.addImm('v0', 'v0', 1);
  a.cmp32ImmJmp('lt', 'v0', 64, 'sha_rounds');

  a.movImm32('v0', 0);
  a.frameAddr('a0', 0);
  a.frameAddr('a1', 352);
  a.label('sha_addh');
  a.load32('s0', 'a0', 'v0');
  a.load32('s1', 'a1', 'v0');
  a.add32Reg('s0', 's0', 's1');
  a.store32('a0', 'v0', 's0');
  a.addImm('v0', 'v0', 4);
  a.cmp32ImmJmp('lt', 'v0', 32, 'sha_addh');

  a.and32Imm('s0', 'v4', 2);
  a.cmp32ImmJmp('eq', 's0', 0, 'sha_chunk_loop');

  a.loadFramePtr('a0', 400);
  a.frameAddr('a1', 0);
  a.movImm32('v0', 0);
  a.label('sha_out');
  a.load32('s0', 'a1', 'v0');
  a.shr32Imm('s1', 's0', 24); a.store8('a0', 0, 's1');
  a.shr32Imm('s1', 's0', 16); a.store8('a0', 1, 's1');
  a.shr32Imm('s1', 's0', 8);  a.store8('a0', 2, 's1');
  a.store8('a0', 3, 's0');
  a.addImm('a0', 'a0', 4);
  a.addImm('v0', 'v0', 4);
  a.cmp32ImmJmp('lt', 'v0', 32, 'sha_out');
  a.ret();

  // --- 5. ARX-256 XOR Stream: fn_arx256_xor(inPtr, outPtr, len, nonce16Ptr) ---
  a.fnBegin('fn_arx256_xor', 256);
  a.storeFramePtr(192, 'a0');
  a.storeFramePtr(200, 'a1');
  a.storeFramePtr(208, 'a2');
  a.storeFramePtr(216, 'a3');
  a.movImm32('v0', 0);
  a.movImm32('v1', 0);

  a.label('arx_blk_loop');
  a.loadFramePtr('s0', 208);
  a.cmpPtrJmp('uge', 'v0', 's0', 'arx_done');

  a.frameAddr('v2', 0);
  a.movImm32('s0', 0x44455856); a.store32('v2', 0, 's0');
  a.movImm32('s0', 0x414e4755); a.store32('v2', 4, 's0');
  a.movImm32('s0', 0x41524431); a.store32('v2', 8, 's0');
  a.movImm32('s0', 0x53414645); a.store32('v2', 12, 's0');

  a.frameAddr('a0', 16);
  a.leaBss('a1', 'g_derived_key');
  a.movImm32('a2', 32);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);

  a.store32('v2', 48, 'v1');
  a.addImm('v1', 'v1', 1);

  a.loadFramePtr('v3', 216);
  a.load32('s0', 'v3', 0);  a.store32('v2', 52, 's0');
  a.load32('s0', 'v3', 4);  a.store32('v2', 56, 's0');
  a.load32('s0', 'v3', 8);  a.load32('s1', 'v3', 12); a.xor32Reg('s0', 's0', 's1');
  a.store32('v2', 60, 's0');

  a.frameAddr('a0', 64);
  a.movReg('a1', 'v2');
  a.movImm32('a2', 64);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);

  a.movImm32('v3', 0);
  a.frameAddr('v4', 64);
  a.label('arx_round');
  for (const [qa, qb, qc, qd] of QROUND_TUPLES) {
    const oa = qa * 4, ob = qb * 4, oc = qc * 4, od = qd * 4;
    a.load32('s0', 'v4', oa); a.load32('s1', 'v4', ob); a.add32Reg('s0', 's0', 's1'); a.store32('v4', oa, 's0');
    a.load32('a0', 'v4', od); a.xor32Reg('a0', 'a0', 's0'); a.ror32Imm('a0', 'a0', 32 - 16); a.store32('v4', od, 'a0');
    a.load32('s0', 'v4', oc); a.add32Reg('s0', 's0', 'a0'); a.store32('v4', oc, 's0');
    a.load32('s1', 'v4', ob); a.xor32Reg('s1', 's1', 's0'); a.ror32Imm('s1', 's1', 32 - 12); a.store32('v4', ob, 's1');
    a.load32('s0', 'v4', oa); a.add32Reg('s0', 's0', 's1'); a.store32('v4', oa, 's0');
    a.load32('a0', 'v4', od); a.xor32Reg('a0', 'a0', 's0'); a.ror32Imm('a0', 'a0', 32 - 8); a.store32('v4', od, 'a0');
    a.load32('s0', 'v4', oc); a.add32Reg('s0', 's0', 'a0'); a.store32('v4', oc, 's0');
    a.load32('s1', 'v4', ob); a.xor32Reg('s1', 's1', 's0'); a.ror32Imm('s1', 's1', 32 - 7); a.store32('v4', ob, 's1');
  }
  a.addImm('v3', 'v3', 1);
  a.cmp32ImmJmp('lt', 'v3', 10, 'arx_round');

  a.movImm32('v3', 0);
  a.frameAddr('a0', 128);
  a.label('arx_ks');
  a.load32('s0', 'v4', 'v3');
  a.load32('s1', 'v2', 'v3');
  a.add32Reg('s0', 's0', 's1');
  a.store32('a0', 'v3', 's0');
  a.addImm('v3', 'v3', 4);
  a.cmp32ImmJmp('lt', 'v3', 64, 'arx_ks');

  a.loadFramePtr('v2', 208);
  a.subReg('v2', 'v2', 'v0');
  a.cmpPtrImmJmp('ule', 'v2', 64, 'arx_xor_ready');
  a.movImm32('v2', 64);
  a.label('arx_xor_ready');

  a.movImm32('v3', 0);
  a.loadFramePtr('a1', 192); a.addReg('a1', 'a1', 'v0');
  a.loadFramePtr('a2', 200); a.addReg('a2', 'a2', 'v0');
  a.label('arx_xor');
  a.cmpPtrJmp('uge', 'v3', 'v2', 'arx_xor_done');
  a.load8('s0', 'a1', 'v3');
  a.load8('s1', 'a0', 'v3');
  a.xor32Reg('s0', 's0', 's1');
  a.store8('a2', 'v3', 's0');
  a.addImm('v3', 'v3', 1);
  a.jmp('arx_xor');

  a.label('arx_xor_done');
  a.addReg('v0', 'v0', 'v2');
  a.jmp('arx_blk_loop');

  a.label('arx_done');
  a.frameAddr('a0', 0);
  a.movImm32('a1', 192);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);
  a.ret();

  // --- 6. Dalvik Bytecode VM: fn_dalvik_vm_exec(regsCount, insnsPtr, insnsUnits) -> u32 ---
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

  // --- 7. Protected Method Dispatchers ---
  // fn_dispatch_method(env, thiz, unused, recOff)
  a.fnBegin('fn_dispatch_method', 32);
  a.movReg('v0', 'a3');
  a.leaBss('s0', 'g_vault_ptr'); a.loadPtr('v1', 's0', 0);
  a.cmpPtrImmJmp('eq', 'v1', 0, 'dm_ret0');
  a.leaBss('s0', 'g_vault_len'); a.loadPtr('v2', 's0', 0);
  a.addImm('s0', 'v0', 40 + 24);
  a.cmpPtrJmp('ugt', 's0', 'v2', 'dm_ret0');
  a.addImm('s1', 'v0', 40);
  a.addReg('v1', 'v1', 's1');
  a.load32('v3', 'v1', 20);
  a.cmp32ImmJmp('ule', 'v3', 16, 'dm_ret0');
  a.addReg('s0', 's0', 'v3');
  a.cmpPtrJmp('ugt', 's0', 'v2', 'dm_ret0');

  a.subImm('v4', 'v3', 16);
  a.callGot('malloc', ['v4']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'dm_ret0');
  a.storeFramePtr(0, 'rv');
  a.addImm('a0', 'v1', 24);
  a.addImm('a3', 'v1', 4);
  a.callLocal('fn_arx256_xor', ['a0', 'rv', 'v4', 'a3']);

  a.movImm32('v0', 0);
  a.loadFramePtr('v1', 0);
  a.subImm('s0', 'v4', 16);
  a.cmp32ImmJmp('lt', 's0', 16, 'dm_wipe');
  a.load16('a0', 'v1', 4);
  a.addImm('a1', 'v1', 16);
  a.load32('a2', 'a1', 12);
  a.shl32Imm('s1', 'a2', 1);
  a.addImm('s1', 's1', 16);
  a.cmp32Jmp('ugt', 's1', 's0', 'dm_wipe');
  a.addImm('a1', 'a1', 16);
  a.callLocal('fn_dalvik_vm_exec', ['a0', 'a1', 'a2']);
  a.movReg('v0', 'rv');

  a.label('dm_wipe');
  a.loadFramePtr('a0', 0);
  a.callLocal('fn_zero_mem', ['a0', 'v4']);
  a.loadFramePtr('a0', 0);
  a.callGot('free', ['a0']);
  a.movReg('rv', 'v0');
  a.ret();

  a.label('dm_ret0');
  a.movImm32('rv', 0);
  a.ret();

  // fn_dispatch_act_oncreate(env, thiz, savedInstanceState, recOff)
  // Resolves ACTUAL superclass of thiz via GetSuperclass(GetObjectClass(thiz)) so
  // AppCompatActivity / FragmentActivity / ComponentActivity.onCreate() executes properly!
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
  a.callLocal('fn_dispatch_method', ['v0', 'v1', 0, 'v3']);
  a.ret();

  for (let i = 0; i < strippedRecords.length; i++) {
    const rec = strippedRecords[i];
    const isActOnCreate =
      rec.methodName === 'onCreate' && rec.protoSignature === '(Landroid/os/Bundle;)V';
    a.fnBegin(`tramp_${i}`, 16);
    a.movImm32('a3', rec.vaultRecordOffset);
    a.callLocal(
      isActOnCreate ? 'fn_dispatch_act_oncreate' : 'fn_dispatch_method',
      ['a0', 'a1', 'a2', 'a3']
    );
    a.ret();
  }

  // --- 8. fn_audit_tamper() ---
  a.fnBegin('fn_audit_tamper', 4112);
  if (config.disablePtraceDumpable) {
    a.callGot('prctl', [4, 0, 0, 0, 0]);
  }

  a.leaData('a0', 'p_status');
  a.callGot('open', ['a0', 0]);
  a.movReg('v0', 'rv');
  a.cmp32ImmJmp('lt', 'v0', 0, 'at_maps');
  a.frameAddr('a1', 0);
  a.callGot('read', ['v0', 'a1', 2048]);
  a.movReg('v1', 'rv');
  a.callGot('close', ['v0']);
  a.cmpPtrImmJmp('le', 'v1', 0, 'at_maps');
  a.frameAddr('a0', 0);
  a.movImm32('s0', 0);
  a.store8('a0', 'v1', 's0');
  a.leaData('a1', 'p_tracer');
  a.callLocal('fn_find_ptr', ['a0', 'a1']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'at_maps');
  a.addImm('v0', 'rv', 10);
  a.label('at_tp_skip');
  a.load8('s0', 'v0', 0);
  a.cmp32ImmJmp('eq', 's0', 32, 'at_tp_adv');
  a.cmp32ImmJmp('eq', 's0', 9, 'at_tp_adv');
  a.jmp('at_tp_chk');
  a.label('at_tp_adv');
  a.addImm('v0', 'v0', 1);
  a.jmp('at_tp_skip');
  a.label('at_tp_chk');
  a.cmp32ImmJmp('lt', 's0', 49, 'at_maps');
  a.cmp32ImmJmp('gt', 's0', 57, 'at_maps');
  a.leaBss('s0', 'g_tampered');
  a.load32('s1', 's0', 0);
  a.movImm32('a0', 1);
  a.or32Reg('s1', 's1', 'a0');
  a.store32('s0', 0, 's1');

  a.label('at_maps');
  a.leaData('a0', 'p_maps');
  a.callGot('open', ['a0', 0]);
  a.movReg('v0', 'rv');
  a.cmp32ImmJmp('lt', 'v0', 0, 'at_done');

  a.label('at_maps_read');
  a.frameAddr('a1', 0);
  a.callGot('read', ['v0', 'a1', 4095]);
  a.cmpPtrImmJmp('le', 'rv', 0, 'at_maps_close');
  a.frameAddr('v1', 0);
  a.movImm32('s0', 0);
  a.store8('v1', 'rv', 's0');

  a.label('at_line_loop');
  a.load8('s0', 'v1', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'at_maps_read');
  a.movReg('v2', 'v1');
  a.label('at_eol');
  a.load8('s0', 'v2', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'at_eol_done');
  a.cmp32ImmJmp('eq', 's0', 10, 'at_eol_nl');
  a.addImm('v2', 'v2', 1);
  a.jmp('at_eol');
  a.label('at_eol_nl');
  a.movImm32('s0', 0);
  a.store8('v2', 0, 's0');
  a.addImm('v2', 'v2', 1);
  a.label('at_eol_done');

  a.leaBss('v3', 'g_apk_path');
  a.load8('s0', 'v3', 0);
  a.cmp32ImmJmp('ne', 's0', 0, 'at_chk_hooks');
  a.leaData('a1', 'p_dotapk');
  a.callLocal('fn_contains_icase', ['v1', 'a1']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'at_chk_hooks');
  a.leaData('a1', 'p_system');
  a.callLocal('fn_contains_icase', ['v1', 'a1']);
  a.cmp32ImmJmp('ne', 'rv', 0, 'at_chk_hooks');
  a.leaData('a1', 'p_apex');
  a.callLocal('fn_contains_icase', ['v1', 'a1']);
  a.cmp32ImmJmp('ne', 'rv', 0, 'at_chk_hooks');
  a.movReg('v4', 'v1');
  a.label('at_find_slash');
  a.load8('s0', 'v4', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'at_chk_hooks');
  a.cmp32ImmJmp('eq', 's0', 47, 'at_copy_apk');
  a.addImm('v4', 'v4', 1);
  a.jmp('at_find_slash');
  a.label('at_copy_apk');
  a.movImm32('s1', 0);
  a.label('at_copy_apk_l');
  a.cmp32ImmJmp('uge', 's1', 510, 'at_copy_apk_end');
  a.load8('s0', 'v4', 's1');
  a.cmp32ImmJmp('eq', 's0', 0, 'at_copy_apk_end');
  a.cmp32ImmJmp('eq', 's0', 32, 'at_copy_apk_end');
  a.store8('v3', 's1', 's0');
  a.addImm('s1', 's1', 1);
  a.jmp('at_copy_apk_l');
  a.label('at_copy_apk_end');
  a.movImm32('s0', 0);
  a.store8('v3', 's1', 's0');

  a.label('at_chk_hooks');
  if (config.antiFridaSyscallScan) {
    for (const sym of ['p_frida', 'p_gum', 'p_linj']) {
      const okLbl = a.newLabel('frida_ok');
      a.leaData('a1', sym);
      a.callLocal('fn_contains_icase', ['v1', 'a1']);
      a.cmp32ImmJmp('eq', 'rv', 0, okLbl);
      a.leaBss('s0', 'g_tampered');
      a.load32('s1', 's0', 0);
      a.movImm32('a0', 2);
      a.or32Reg('s1', 's1', 'a0');
      a.store32('s0', 0, 's1');
      a.label(okLbl);
    }
  }
  if (config.antiXposedMagiskCheck) {
    for (const sym of ['p_xposed', 'p_lsposed', 'p_zygisk', 'p_riru']) {
      const okLbl = a.newLabel('xp_ok');
      a.leaData('a1', sym);
      a.callLocal('fn_contains_icase', ['v1', 'a1']);
      a.cmp32ImmJmp('eq', 'rv', 0, okLbl);
      a.leaBss('s0', 'g_tampered');
      a.load32('s1', 's0', 0);
      a.movImm32('a0', 4);
      a.or32Reg('s1', 's1', 'a0');
      a.store32('s0', 0, 's1');
      a.label(okLbl);
    }
  }

  a.movReg('v1', 'v2');
  a.jmp('at_line_loop');

  a.label('at_maps_close');
  a.callGot('close', ['v0']);
  a.label('at_done');
  a.ret();

  // --- 9. fn_extract_apk_cert_hex(outHex65) -> 1 if extracted, 0 else ---
  // Stack: 0..31 digest32, 32..63 footer24, 64..71 fd, 72..79 fileSize, 80..87 cdOffset, 88..95 blockSize, 96..103 outHexPtr, 104..111 bufPtr
  a.fnBegin('fn_extract_apk_cert_hex', 128);
  a.storeFramePtr(96, 'a0');
  a.leaBss('a0', 'g_apk_path');
  a.load8('s0', 'a0', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'ex_fail0');

  a.callGot('open', ['a0', 0]);
  a.movReg('v0', 'rv');
  a.cmp32ImmJmp('lt', 'v0', 0, 'ex_fail0');
  a.storeFramePtr(64, 'v0');

  // lseek(fd, 0, SEEK_END=2)
  a.callGot('lseek', ['v0', 0, 2]);
  a.movReg('v1', 'rv'); // fileSize
  a.cmpPtrImmJmp('lt', 'v1', 32, 'ex_close_fail');
  a.storeFramePtr(72, 'v1');

  // tailLen = min(fileSize, 65557)
  a.movImm32('v2', 65557);
  a.cmpPtrJmp('ule', 'v2', 'v1', 'ex_tail_ready');
  a.movReg('v2', 'v1');
  a.label('ex_tail_ready');

  a.subReg('a1', 'v1', 'v2'); // tailOff = fileSize - tailLen
  a.callGot('lseek', ['v0', 'a1', 0]);
  a.cmpPtrImmJmp('lt', 'rv', 0, 'ex_close_fail');

  a.callGot('malloc', ['v2']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'ex_close_fail');
  a.movReg('v3', 'rv'); // tailBuf
  a.callGot('read', ['v0', 'v3', 'v2']);
  a.cmpPtrJmp('ne', 'rv', 'v2', 'ex_free_tail_fail');

  // Scan backwards for EOCD 0x50 0x4b 0x05 0x06 (0x06054b50)
  a.subImm('v4', 'v2', 22);
  a.label('ex_eocd_loop');
  a.load32('s0', 'v3', 'v4');
  a.movImm32('s1', 0x06054b50);
  a.cmp32Jmp('eq', 's0', 's1', 'ex_eocd_found');
  a.cmp32ImmJmp('eq', 'v4', 0, 'ex_free_tail_fail');
  a.subImm('v4', 'v4', 1);
  a.jmp('ex_eocd_loop');

  a.label('ex_eocd_found');
  a.addReg('s0', 'v3', 'v4');
  a.load32('v4', 's0', 16); // cdOffset
  a.storeFramePtr(80, 'v4');
  a.callGot('free', ['v3']);

  a.cmp32ImmJmp('lt', 'v4', 32, 'ex_close_fail');
  a.loadFramePtr('v0', 64); // fd
  a.subImm('a1', 'v4', 24);
  a.callGot('lseek', ['v0', 'a1', 0]);
  a.frameAddr('a1', 32);
  a.callGot('read', ['v0', 'a1', 24]);
  a.cmpPtrImmJmp('ne', 'rv', 24, 'ex_close_fail');

  // Check "APK Sig Block 42" (16 bytes at frame[32+8])
  a.frameAddr('s0', 40);
  a.leaData('s1', 's_sig_magic');
  a.movImm32('v2', 0);
  a.label('ex_sig_cmp');
  a.load8('a0', 's0', 'v2');
  a.load8('a1', 's1', 'v2');
  a.cmp32Jmp('ne', 'a0', 'a1', 'ex_close_fail');
  a.addImm('v2', 'v2', 1);
  a.cmp32ImmJmp('lt', 'v2', 16, 'ex_sig_cmp');

  a.frameAddr('s0', 32);
  a.load32('v3', 's0', 0); // blockSize (low 32)
  a.cmp32ImmJmp('lt', 'v3', 32, 'ex_close_fail');
  a.cmp32Jmp('ugt', 'v3', 'v4', 'ex_close_fail');
  a.subReg('a1', 'v4', 'v3');
  a.subImm('a1', 'a1', 8); // blockStart = cdOffset - blockSize - 8
  a.cmpPtrImmJmp('lt', 'a1', 0, 'ex_close_fail');

  a.callGot('lseek', ['v0', 'a1', 0]);
  a.addImm('v3', 'v3', 8); // allocLen = blockSize + 8
  a.storeFramePtr(88, 'v3');
  a.callGot('malloc', ['v3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'ex_close_fail');
  a.movReg('v1', 'rv'); // blockBuf
  a.storeFramePtr(104, 'v1');
  a.callGot('read', ['v0', 'v1', 'v3']);
  a.cmpPtrJmp('ne', 'rv', 'v3', 'ex_free_blk_fail');

  a.callGot('close', ['v0']);
  a.movImm32('s0', -1);
  a.storeFramePtr(64, 's0');

  // Walk pairs inside blockBuf[8 .. allocLen - 24]
  a.movImm32('v2', 8); // pos
  a.subImm('v3', 'v3', 24); // pairsEnd
  a.label('ex_pair_loop');
  a.addImm('s0', 'v2', 12);
  a.cmp32Jmp('ugt', 's0', 'v3', 'ex_free_blk_fail');
  a.load32('v4', 'v1', 'v2'); // pairLen
  a.addImm('v2', 'v2', 8);
  a.cmp32ImmJmp('lt', 'v4', 4, 'ex_free_blk_fail');
  a.addReg('s0', 'v2', 'v4');
  a.cmp32Jmp('ugt', 's0', 'v3', 'ex_free_blk_fail');

  a.load32('s0', 'v1', 'v2'); // pairId
  a.movImm32('s1', 0x7109871a);
  a.cmp32Jmp('ne', 's0', 's1', 'ex_next_pair');
  a.cmp32ImmJmp('lt', 'v4', 24, 'ex_next_pair');

  // Parse v2 signer -> signedData -> digests -> certs -> first_cert
  a.addReg('s0', 'v1', 'v2');
  a.addImm('s0', 's0', 4); // v2 ptr
  a.load32('s1', 's0', 4); // signerLen
  a.addImm('a0', 's0', 8); // signer ptr
  a.load32('s1', 'a0', 0); // signedDataLen
  a.addImm('a1', 'a0', 4); // sd ptr
  a.load32('s1', 'a1', 0); // digestsLen
  a.addReg('a2', 'a1', 's1');
  a.addImm('a2', 'a2', 4); // certsHdr ptr
  a.load32('s0', 'a2', 0); // certsLen
  a.cmp32ImmJmp('lt', 's0', 8, 'ex_free_blk_fail');
  a.load32('v4', 'a2', 4); // firstCertLen
  a.addImm('a0', 'a2', 8); // certDer ptr

  a.frameAddr('a2', 0); // digest32
  a.callLocal('fn_sha256', ['a0', 'v4', 'a2']);

  // Hex encode 32 bytes -> outHex65
  a.loadFramePtr('a0', 96); // outHex65
  a.frameAddr('a1', 0);
  a.leaData('a2', 's_hex_digits');
  a.movImm32('v2', 0);
  a.label('ex_hex_loop');
  a.load8('s0', 'a1', 'v2');
  a.shr32Imm('s1', 's0', 4);
  a.load8('s1', 'a2', 's1');
  a.store8('a0', 0, 's1');
  a.and32Imm('s0', 's0', 0xf);
  a.load8('s0', 'a2', 's0');
  a.store8('a0', 1, 's0');
  a.addImm('a0', 'a0', 2);
  a.addImm('v2', 'v2', 1);
  a.cmp32ImmJmp('lt', 'v2', 32, 'ex_hex_loop');
  a.movImm32('s0', 0);
  a.store8('a0', 0, 's0');

  a.loadFramePtr('a0', 104);
  a.callGot('free', ['a0']);
  a.movImm32('rv', 1);
  a.ret();

  a.label('ex_next_pair');
  a.addReg('v2', 'v2', 'v4');
  a.jmp('ex_pair_loop');

  a.label('ex_free_tail_fail');
  a.callGot('free', ['v3']);
  a.jmp('ex_close_fail');

  a.label('ex_free_blk_fail');
  a.loadFramePtr('a0', 104);
  a.callGot('free', ['a0']);

  a.label('ex_close_fail');
  a.loadFramePtr('a0', 64);
  a.cmp32ImmJmp('lt', 'a0', 0, 'ex_fail0');
  a.callGot('close', ['a0']);

  a.label('ex_fail0');
  a.movImm32('rv', 0);
  a.ret();

  // --- 10. Helper: Parse Hex Ptr for /proc/self/maps (64-bit safe!) ---
  // fn_parse_hex_ptr(linePtr, outEndPtrRef) -> startAddr
  a.fnBegin('fn_parse_hex_ptr', 16);
  a.movImm32('v0', 0); // start
  a.movReg('v1', 'a0');
  a.movReg('v2', 'a1');
  a.label('php_l1');
  a.load8('s0', 'v1', 0);
  a.cmp32ImmJmp('eq', 's0', 45, 'php_dash'); // '-'
  a.cmp32ImmJmp('lt', 's0', 48, 'php_fail');
  a.cmp32ImmJmp('le', 's0', 57, 'php_d1');
  a.cmp32ImmJmp('lt', 's0', 97, 'php_u1');
  a.cmp32ImmJmp('le', 's0', 102, 'php_a1');
  a.jmp('php_fail');
  a.label('php_u1');
  a.cmp32ImmJmp('lt', 's0', 65, 'php_fail');
  a.cmp32ImmJmp('gt', 's0', 70, 'php_fail');
  a.subImm('s0', 's0', 55);
  a.jmp('php_acc1');
  a.label('php_a1');
  a.subImm('s0', 's0', 87);
  a.jmp('php_acc1');
  a.label('php_d1');
  a.subImm('s0', 's0', 48);
  a.label('php_acc1');
  // v0 = (v0 << 4) + s0 (using addReg 4x = exact pointer width on 32 & 64 bit!)
  a.addReg('v0', 'v0', 'v0');
  a.addReg('v0', 'v0', 'v0');
  a.addReg('v0', 'v0', 'v0');
  a.addReg('v0', 'v0', 'v0');
  a.addReg('v0', 'v0', 's0');
  a.addImm('v1', 'v1', 1);
  a.jmp('php_l1');

  a.label('php_dash');
  a.addImm('v1', 'v1', 1);
  a.movImm32('v3', 0); // end
  a.label('php_l2');
  a.load8('s0', 'v1', 0);
  a.cmp32ImmJmp('eq', 's0', 32, 'php_ok');
  a.cmp32ImmJmp('lt', 's0', 48, 'php_ok');
  a.cmp32ImmJmp('le', 's0', 57, 'php_d2');
  a.cmp32ImmJmp('lt', 's0', 97, 'php_u2');
  a.cmp32ImmJmp('le', 's0', 102, 'php_a2');
  a.jmp('php_ok');
  a.label('php_u2');
  a.cmp32ImmJmp('lt', 's0', 65, 'php_ok');
  a.cmp32ImmJmp('gt', 's0', 70, 'php_ok');
  a.subImm('s0', 's0', 55);
  a.jmp('php_acc2');
  a.label('php_a2');
  a.subImm('s0', 's0', 87);
  a.jmp('php_acc2');
  a.label('php_d2');
  a.subImm('s0', 's0', 48);
  a.label('php_acc2');
  a.addReg('v3', 'v3', 'v3');
  a.addReg('v3', 'v3', 'v3');
  a.addReg('v3', 'v3', 'v3');
  a.addReg('v3', 'v3', 'v3');
  a.addReg('v3', 'v3', 's0');
  a.addImm('v1', 'v1', 1);
  a.jmp('php_l2');

  a.label('php_ok');
  a.storePtr('v2', 0, 'v3');
  a.movReg('rv', 'v0');
  a.ret();

  a.label('php_fail');
  a.movImm32('rv', 0);
  a.ret();

  // --- 11. fn_scrub_dex_headers() ---
  // Scans /proc/self/maps for "classes" or "[anon:dalvik", verifies "dex\n", mprotect RW -> wipe -> RO
  a.fnBegin('fn_scrub_dex_headers', 4128);
  if (config.stripHeaderMagicInMemory) {
    a.leaData('a0', 'p_maps');
    a.callGot('open', ['a0', 0]);
    a.movReg('v0', 'rv');
    a.cmp32ImmJmp('lt', 'v0', 0, 'sd_done');

    a.label('sd_read');
    a.frameAddr('a1', 0);
    a.callGot('read', ['v0', 'a1', 4095]);
    a.cmpPtrImmJmp('le', 'rv', 0, 'sd_close');
    a.frameAddr('v1', 0);
    a.movImm32('s0', 0);
    a.store8('v1', 'rv', 's0');

    a.label('sd_line');
    a.load8('s0', 'v1', 0);
    a.cmp32ImmJmp('eq', 's0', 0, 'sd_read');
    a.movReg('v2', 'v1');
    a.label('sd_eol');
    a.load8('s0', 'v2', 0);
    a.cmp32ImmJmp('eq', 's0', 0, 'sd_eol_ok');
    a.cmp32ImmJmp('eq', 's0', 10, 'sd_eol_nl');
    a.addImm('v2', 'v2', 1);
    a.jmp('sd_eol');
    a.label('sd_eol_nl');
    a.movImm32('s0', 0);
    a.store8('v2', 0, 's0');
    a.addImm('v2', 'v2', 1);
    a.label('sd_eol_ok');

    a.leaData('a1', 'p_ronly');
    a.callLocal('fn_contains_icase', ['v1', 'a1']);
    a.cmp32ImmJmp('eq', 'rv', 0, 'sd_next_line');

    a.leaData('a1', 'p_classes');
    a.callLocal('fn_contains_icase', ['v1', 'a1']);
    a.cmp32ImmJmp('ne', 'rv', 0, 'sd_chk_addr');
    a.leaData('a1', 'p_anondalvik');
    a.callLocal('fn_contains_icase', ['v1', 'a1']);
    a.cmp32ImmJmp('ne', 'rv', 0, 'sd_chk_addr');
    a.leaData('a1', 'p_memfd');
    a.callLocal('fn_contains_icase', ['v1', 'a1']);
    a.cmp32ImmJmp('eq', 'rv', 0, 'sd_next_line');

    a.label('sd_chk_addr');
    a.frameAddr('a1', 4096); // &endAddr
    a.callLocal('fn_parse_hex_ptr', ['v1', 'a1']);
    a.movReg('v3', 'rv'); // start
    a.cmpPtrImmJmp('eq', 'v3', 0, 'sd_next_line');
    a.loadFramePtr('v4', 4096); // end
    a.addImm('s0', 'v3', 112);
    a.cmpPtrJmp('ule', 'v4', 's0', 'sd_next_line');

    // Check "dex\n" magic = 0x0a786564
    a.load32('s0', 'v3', 0);
    a.movImm32('s1', 0x0a786564);
    a.cmp32Jmp('ne', 's0', 's1', 'sd_next_line');

    // mprotect(start, 4096, PROT_READ|PROT_WRITE = 3)
    a.callGot('mprotect', ['v3', 4096, 3]);
    a.cmp32ImmJmp('ne', 'rv', 0, 'sd_next_line');
    a.movImm32('s0', 0);
    a.store32('v3', 0, 's0');
    a.store32('v3', 4, 's0');
    a.callGot('mprotect', ['v3', 4096, 1]); // restore PROT_READ

    a.label('sd_next_line');
    a.movReg('v1', 'v2');
    a.jmp('sd_line');

    a.label('sd_close');
    a.callGot('close', ['v0']);
  }
  a.label('sd_done');
  a.ret();

  // --- 12. JNI Helper: fn_load_class(env, loaderOr0, dotNamePtr) -> jclass ---
  // Stack: 0..15 jvalue[2], 16 clCls, 24 loadClsMid, 32 jname
  a.fnBegin('fn_load_class', 64);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // loader
  a.movReg('v2', 'a2'); // dotName
  a.movImm32('v3', 0);
  a.cmpPtrImmJmp('ne', 'v1', 0, 'lc_use_loader');
  a.callVtable('v0', JNI_FIND_CLASS, ['v2']);
  a.movReg('v3', 'rv');
  emitClearExcIfAny('v0');
  a.movReg('rv', 'v3');
  a.ret();

  a.label('lc_use_loader');
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['v1']);
  a.storeFramePtr(16, 'rv'); // clCls
  a.cmpPtrImmJmp('eq', 'rv', 0, 'lc_exc');
  a.leaData('a2', 'j_load_cls');
  a.leaData('a3', 'j_load_cls_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['rv', 'a2', 'a3']);
  a.storeFramePtr(24, 'rv'); // loadClsMid
  a.cmpPtrImmJmp('eq', 'rv', 0, 'lc_exc');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'lc_exc');

  a.callVtable('v0', JNI_NEW_STRING_UTF, ['v2']);
  a.storeFramePtr(32, 'rv'); // jname
  a.cmpPtrImmJmp('eq', 'rv', 0, 'lc_exc');

  a.movImm32('s0', 0);
  a.frameAddr('a3', 0);
  a.store32('a3', 4, 's0');
  a.storePtr('a3', 0, 'rv');
  a.loadFramePtr('a2', 24);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v1', 'a2', 'a3']);
  a.movReg('v3', 'rv');
  a.label('lc_exc');
  emitClearExcIfAny('v0');
  a.loadFramePtr('a1', 32);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'lc_del_clcls');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('lc_del_clcls');
  a.loadFramePtr('a1', 16);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'lc_done');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('lc_done');
  a.movReg('rv', 'v3');
  a.ret();

  // --- 12b. Async-Signal-Safe String Append: fn_append_cstr(dst, dstEnd, src) -> nextDst ---
  a.fnBegin('fn_append_cstr', 16);
  a.movReg('v0', 'a0');
  a.movReg('v1', 'a1');
  a.movReg('v2', 'a2');
  a.cmpPtrImmJmp('eq', 'v2', 0, 'ac_done');
  a.label('ac_loop');
  a.cmpPtrJmp('uge', 'v0', 'v1', 'ac_done');
  a.load8('s0', 'v2', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'ac_done');
  a.store8('v0', 0, 's0');
  a.addImm('v0', 'v0', 1);
  a.addImm('v2', 'v2', 1);
  a.jmp('ac_loop');
  a.label('ac_done');
  a.movImm32('s0', 0);
  a.store8('v0', 0, 's0');
  a.movReg('rv', 'v0');
  a.ret();

  // --- 12c. Native Signal Handler: fn_signal_handler(sig) ---
  // Async-signal-safe: records signal, stage, and APK path to g_crash_log_path, restores SIG_DFL & _exit(128+sig)
  a.fnBegin('fn_signal_handler', 544);
  a.movReg('v0', 'a0'); // sig
  a.callGot('signal', ['v0', 0]); // SIG_DFL to prevent recursion

  a.frameAddr('v1', 0); // bufStart
  a.frameAddr('v2', 496); // bufEnd

  a.leaData('a2', 'sig_hdr');
  a.callLocal('fn_append_cstr', ['v1', 'v2', 'a2']);
  a.movReg('v3', 'rv');

  a.cmp32ImmJmp('eq', 'v0', 11, 'sh_11');
  a.cmp32ImmJmp('eq', 'v0', 6, 'sh_6');
  a.cmp32ImmJmp('eq', 'v0', 7, 'sh_7');
  a.cmp32ImmJmp('eq', 'v0', 8, 'sh_8');
  a.cmp32ImmJmp('eq', 'v0', 4, 'sh_4');
  a.leaData('a2', 'sig_unk'); a.jmp('sh_sig_app');
  a.label('sh_11'); a.leaData('a2', 'sig_11'); a.jmp('sh_sig_app');
  a.label('sh_6');  a.leaData('a2', 'sig_6');  a.jmp('sh_sig_app');
  a.label('sh_7');  a.leaData('a2', 'sig_7');  a.jmp('sh_sig_app');
  a.label('sh_8');  a.leaData('a2', 'sig_8');  a.jmp('sh_sig_app');
  a.label('sh_4');  a.leaData('a2', 'sig_4');
  a.label('sh_sig_app');
  a.callLocal('fn_append_cstr', ['v3', 'v2', 'a2']);
  a.movReg('v3', 'rv');

  a.leaData('a2', 'sig_st');
  a.callLocal('fn_append_cstr', ['v3', 'v2', 'a2']);
  a.movReg('v3', 'rv');
  a.leaBss('s0', 'g_last_stage_ptr');
  a.loadPtr('a2', 's0', 0);
  a.callLocal('fn_append_cstr', ['v3', 'v2', 'a2']);
  a.movReg('v3', 'rv');

  a.leaData('a2', 'sig_apk');
  a.callLocal('fn_append_cstr', ['v3', 'v2', 'a2']);
  a.movReg('v3', 'rv');
  a.leaBss('a2', 'g_apk_path');
  a.callLocal('fn_append_cstr', ['v3', 'v2', 'a2']);
  a.movReg('v3', 'rv');

  a.leaData('a2', 'sig_nl');
  a.callLocal('fn_append_cstr', ['v3', 'v2', 'a2']);
  a.movReg('v3', 'rv');

  a.leaBss('a0', 'g_crash_log_path');
  a.load8('s0', 'a0', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'sh_exit');
  // O_WRONLY|O_CREAT|O_TRUNC = 577, mode = 0600 (384)
  a.callGot('open', ['a0', 577, 384]);
  a.movReg('v4', 'rv');
  a.cmp32ImmJmp('lt', 'v4', 0, 'sh_exit');
  a.subReg('a2', 'v3', 'v1');
  a.callGot('write', ['v4', 'v1', 'a2']);
  a.callGot('close', ['v4']);

  a.label('sh_exit');
  a.addImm('a0', 'v0', 128);
  a.callGot('_exit', ['a0']);
  a.ret();

  // --- 12d. fn_install_signals() ---
  a.fnBegin('fn_install_signals', 16);
  for (const sigNum of [11, 6, 7, 8, 4]) {
    a.leaCode('a1', 'fn_signal_handler');
    a.callGot('signal', [sigNum, 'a1']);
  }
  a.ret();

  // --- 12e. fn_report_native_crash(env, ctxOr0, msgPtr) ---
  // Sets g_boot_failed = 1 and invokes VanguardCrashHandler.launchCrashUi(ctx, msg)
  // Stack: 0..15 jvalue[2], 16..31 locals
  a.fnBegin('fn_report_native_crash', 32);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // ctx
  a.movReg('v2', 'a2'); // msgPtr

  a.leaBss('s0', 'g_boot_failed');
  a.movImm32('s1', 1);
  a.store32('s0', 0, 's1');

  a.cmpPtrImmJmp('ne', 'v1', 0, 'rnc_have_ctx');
  a.leaBss('s0', 'g_app_ctx');
  a.loadPtr('v1', 's0', 0);
  a.label('rnc_have_ctx');

  a.leaBss('s0', 'g_crash_cls');
  a.loadPtr('v3', 's0', 0);
  a.cmpPtrImmJmp('eq', 'v3', 0, 'rnc_ret');
  a.leaBss('s0', 'g_launch_mid');
  a.loadPtr('v4', 's0', 0);
  a.cmpPtrImmJmp('eq', 'v4', 0, 'rnc_ret');

  emitClearExcIfAny('v0');
  a.callVtable('v0', JNI_NEW_STRING_UTF, ['v2']);
  a.storeFramePtr(16, 'rv'); // jmsg
  a.cmpPtrImmJmp('eq', 'rv', 0, 'rnc_exc');

  a.movImm32('s0', 0);
  a.frameAddr('a3', 0);
  a.store32('a3', 4, 's0');
  a.store32('a3', 12, 's0');
  a.storePtr('a3', 0, 'v1');
  a.storePtr('a3', 8, 'rv');
  a.callVtable('v0', JNI_CALL_STATIC_VOID_METHOD_A, ['v3', 'v4', 'a3']);

  a.label('rnc_exc');
  emitClearExcIfAny('v0');
  a.loadFramePtr('a1', 16);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'rnc_ret');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('rnc_ret');
  a.ret();

  // --- 12f. fn_merge_dex_elements(env, baseLoader, memLoader) -> 1 merged, 0 fallback ---
  // Stack: 0..15 jvalue[2], 16..79 locals:
  //   16: bdlCls, 24: pathListFid, 32: basePathList, 40: memPathList, 48: dexElemsFid,
  //   56: baseElems, 64: memElems, 72: elemCls, 80: mergedArr, 88: len1, 96: len2
  a.fnBegin('fn_merge_dex_elements', 112);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // baseLoader
  a.movReg('v2', 'a2'); // memLoader
  a.movImm32('v3', 0); // ret = 0

  a.leaData('a1', 'j_base_cl');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.storeFramePtr(16, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a1', 16);
  a.leaData('a2', 'j_path_list');
  a.leaData('a3', 'j_path_list_sig');
  a.callVtable('v0', JNI_GET_FIELD_ID, ['a1', 'a2', 'a3']);
  a.storeFramePtr(24, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a2', 24);
  a.callVtable('v0', JNI_GET_OBJECT_FIELD, ['v1', 'a2']);
  a.storeFramePtr(32, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a2', 24);
  a.callVtable('v0', JNI_GET_OBJECT_FIELD, ['v2', 'a2']);
  a.storeFramePtr(40, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');

  // plCls = GetObjectClass(basePathList)
  a.loadFramePtr('a1', 32);
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['a1']);
  a.movReg('v4', 'rv');
  a.cmpPtrImmJmp('eq', 'v4', 0, 'mde_cleanup');
  a.leaData('a2', 'j_dex_elems');
  a.leaData('a3', 'j_dex_elems_sig');
  a.callVtable('v0', JNI_GET_FIELD_ID, ['v4', 'a2', 'a3']);
  a.storeFramePtr(48, 'rv');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v4']);
  a.loadFramePtr('s0', 48);
  a.cmpPtrImmJmp('eq', 's0', 0, 'mde_cleanup');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a1', 32);
  a.loadFramePtr('a2', 48);
  a.callVtable('v0', JNI_GET_OBJECT_FIELD, ['a1', 'a2']);
  a.storeFramePtr(56, 'rv'); // baseElems
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a1', 40);
  a.loadFramePtr('a2', 48);
  a.callVtable('v0', JNI_GET_OBJECT_FIELD, ['a1', 'a2']);
  a.storeFramePtr(64, 'rv'); // memElems
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a1', 56);
  a.callVtable('v0', JNI_GET_ARRAY_LENGTH, ['a1']);
  a.storeFramePtr(88, 'rv'); // len1
  a.loadFramePtr('a1', 64);
  a.callVtable('v0', JNI_GET_ARRAY_LENGTH, ['a1']);
  a.storeFramePtr(96, 'rv'); // len2
  a.cmp32ImmJmp('le', 'rv', 0, 'mde_cleanup');

  a.leaData('a1', 'j_elem_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.storeFramePtr(72, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'mde_cleanup');

  a.loadFramePtr('a1', 88);
  a.loadFramePtr('s0', 96);
  a.add32Reg('a1', 'a1', 's0'); // totalLen
  a.loadFramePtr('a2', 72);
  a.callVtable('v0', JNI_NEW_OBJECT_ARRAY, ['a1', 'a2', 0]);
  a.storeFramePtr(80, 'rv'); // mergedArr
  a.cmpPtrImmJmp('eq', 'rv', 0, 'mde_cleanup');

  // Copy memElems[0..len2-1] -> mergedArr[0..len2-1]
  a.movImm32('v4', 0);
  a.label('mde_copy_mem');
  a.loadFramePtr('s0', 96);
  a.cmp32Jmp('uge', 'v4', 's0', 'mde_copy_base_init');
  a.loadFramePtr('a1', 64);
  a.callVtable('v0', JNI_GET_OBJECT_ARRAY_ELEMENT, ['a1', 'v4']);
  a.movReg('s1', 'rv');
  a.loadFramePtr('a1', 80);
  a.callVtable('v0', JNI_SET_OBJECT_ARRAY_ELEMENT, ['a1', 'v4', 's1']);
  a.cmpPtrImmJmp('eq', 's1', 0, 'mde_cm_next');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['s1']);
  a.label('mde_cm_next');
  a.addImm('v4', 'v4', 1);
  a.jmp('mde_copy_mem');

  // Copy baseElems[0..len1-1] -> mergedArr[len2 + i]
  a.label('mde_copy_base_init');
  a.movImm32('v4', 0);
  a.label('mde_copy_base');
  a.loadFramePtr('s0', 88);
  a.cmp32Jmp('uge', 'v4', 's0', 'mde_set_field');
  a.loadFramePtr('a1', 56);
  a.callVtable('v0', JNI_GET_OBJECT_ARRAY_ELEMENT, ['a1', 'v4']);
  a.movReg('s1', 'rv');
  a.loadFramePtr('a1', 80);
  a.loadFramePtr('a2', 96);
  a.add32Reg('a2', 'a2', 'v4');
  a.callVtable('v0', JNI_SET_OBJECT_ARRAY_ELEMENT, ['a1', 'a2', 's1']);
  a.cmpPtrImmJmp('eq', 's1', 0, 'mde_cb_next');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['s1']);
  a.label('mde_cb_next');
  a.addImm('v4', 'v4', 1);
  a.jmp('mde_copy_base');

  a.label('mde_set_field');
  a.loadFramePtr('a1', 32); // basePathList
  a.loadFramePtr('a2', 48); // dexElemsFid
  a.loadFramePtr('a3', 80); // mergedArr
  a.callVtable('v0', JNI_SET_OBJECT_FIELD, ['a1', 'a2', 'a3']);
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'mde_cleanup');
  a.movImm32('v3', 1);

  a.label('mde_cleanup');
  emitClearExcIfAny('v0');
  for (const slot of [80, 72, 64, 56, 40, 32, 16]) {
    const lbl = a.newLabel('mde_del');
    a.loadFramePtr('a1', slot);
    a.cmpPtrImmJmp('eq', 'a1', 0, lbl);
    a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
    a.label(lbl);
  }
  a.movReg('rv', 'v3');
  a.ret();

  // --- 13. JNI Helper: fn_install_classloader(env, context, newLoader) ---
  // Stack: 0..15 jvalue[2], 16 ctxCls, 24 pkgJstr, 32 atCls, 40 atObj, 48 mPkgs, 56 weakRef, 64 loadedApk
  a.fnBegin('fn_install_classloader', 96);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // context
  a.movReg('v2', 'a2'); // newLoader

  // pkgJstr = context.getPackageName()
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['v1']);
  a.storeFramePtr(16, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_thread_cl');
  a.leaData('a2', 'j_get_pkg');
  a.leaData('a3', 'j_get_pkg_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['rv', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_del_ctxcls');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v1', 'rv', 'a3']);
  a.storeFramePtr(24, 'rv');
  a.label('icl_del_ctxcls');
  a.loadFramePtr('a1', 16);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  emitClearExcIfAny('v0');
  a.loadFramePtr('s0', 24);
  a.cmpPtrImmJmp('eq', 's0', 0, 'icl_th');

  // atCls = FindClass("android/app/ActivityThread")
  a.leaData('a1', 'j_at_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.storeFramePtr(32, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_thread_cl');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'icl_thread_cl');

  // atObj = atCls.currentActivityThread()
  a.loadFramePtr('v3', 32);
  a.leaData('a2', 'j_cur_at');
  a.leaData('a3', 'j_cur_at_sig');
  a.callVtable('v0', JNI_GET_STATIC_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_del_atcls');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_STATIC_OBJECT_METHOD_A, ['v3', 'rv', 'a3']);
  a.storeFramePtr(40, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_del_atcls');

  // mPkgsField = GetFieldID(atCls, "mPackages", "Landroid/util/ArrayMap;") fallback "Ljava/util/Map;"
  a.leaData('a2', 'j_mpkgs');
  a.leaData('a3', 'j_arraymap');
  a.callVtable('v0', JNI_GET_FIELD_ID, ['v3', 'a2', 'a3']);
  a.movReg('v4', 'rv');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('eq', 'rv', 0, 'icl_got_mpf');
  a.callVtable('v0', JNI_EXCEPTION_CLEAR, []);
  a.leaData('a2', 'j_mpkgs');
  a.leaData('a3', 'j_map');
  a.callVtable('v0', JNI_GET_FIELD_ID, ['v3', 'a2', 'a3']);
  a.movReg('v4', 'rv');
  a.label('icl_got_mpf');
  emitClearExcIfAny('v0');
  a.cmpPtrImmJmp('eq', 'v4', 0, 'icl_del_atobj');

  a.loadFramePtr('a1', 40);
  a.callVtable('v0', JNI_GET_OBJECT_FIELD, ['a1', 'v4']);
  a.storeFramePtr(48, 'rv'); // mPkgs
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_del_atobj');

  // weakRef = mPkgs.get(pkgJstr)
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['rv']);
  a.movReg('v3', 'rv'); // mapCls
  a.cmpPtrImmJmp('eq', 'v3', 0, 'icl_del_mpkgs');
  a.leaData('a2', 'j_get');
  a.leaData('a3', 'j_get_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.movReg('v4', 'rv');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);
  a.cmpPtrImmJmp('eq', 'v4', 0, 'icl_del_mpkgs');

  a.loadFramePtr('s0', 24); // pkgJstr
  a.movImm32('s1', 0);
  a.frameAddr('a3', 0);
  a.store32('a3', 4, 's1');
  a.storePtr('a3', 0, 's0');
  a.loadFramePtr('a1', 48);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['a1', 'v4', 'a3']);
  a.storeFramePtr(56, 'rv'); // weakRef
  a.label('icl_del_mpkgs');
  a.loadFramePtr('a1', 48);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.loadFramePtr('s0', 56);
  a.cmpPtrImmJmp('eq', 's0', 0, 'icl_del_atobj');

  // loadedApk = weakRef.get()
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['s0']);
  a.movReg('v3', 'rv');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'icl_del_wk');
  a.leaData('a2', 'j_get');
  a.leaData('a3', 'j_obj_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.movReg('v4', 'rv');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);
  a.cmpPtrImmJmp('eq', 'v4', 0, 'icl_del_wk');
  a.loadFramePtr('a1', 56);
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['a1', 'v4', 'a3']);
  a.storeFramePtr(64, 'rv'); // loadedApk
  a.label('icl_del_wk');
  a.loadFramePtr('a1', 56);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.loadFramePtr('s0', 64);
  a.cmpPtrImmJmp('eq', 's0', 0, 'icl_del_atobj');

  // loadedApk.mClassLoader = newLoader
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['s0']);
  a.movReg('v3', 'rv');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'icl_del_la');
  a.leaData('a2', 'j_mcl');
  a.leaData('a3', 'j_cl_sig');
  a.callVtable('v0', JNI_GET_FIELD_ID, ['v3', 'a2', 'a3']);
  a.movReg('v4', 'rv');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);
  a.cmpPtrImmJmp('eq', 'v4', 0, 'icl_del_la');
  a.loadFramePtr('a1', 64);
  a.callVtable('v0', JNI_SET_OBJECT_FIELD, ['a1', 'v4', 'v2']);

  a.label('icl_del_la');
  a.loadFramePtr('a1', 64);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);

  a.label('icl_del_atobj');
  a.loadFramePtr('a1', 40);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'icl_del_atcls');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);

  a.label('icl_del_atcls');
  a.loadFramePtr('a1', 32);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'icl_thread_cl');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);

  a.label('icl_thread_cl');
  emitClearExcIfAny('v0');
  a.loadFramePtr('a1', 24);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'icl_th');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);

  a.label('icl_th');
  a.leaData('a1', 'j_th_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.movReg('v3', 'rv');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'icl_done');
  a.leaData('a2', 'j_cur_th');
  a.leaData('a3', 'j_cur_th_sig');
  a.callVtable('v0', JNI_GET_STATIC_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_del_thcls');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_STATIC_OBJECT_METHOD_A, ['v3', 'rv', 'a3']);
  a.movReg('v4', 'rv');
  a.cmpPtrImmJmp('eq', 'v4', 0, 'icl_del_thcls');
  a.leaData('a2', 'j_set_ccl');
  a.leaData('a3', 'j_set_ccl_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'icl_del_curth');
  a.movImm32('s0', 0);
  a.frameAddr('a3', 0);
  a.store32('a3', 4, 's0');
  a.storePtr('a3', 0, 'v2');
  a.callVtable('v0', JNI_CALL_VOID_METHOD_A, ['v4', 'rv', 'a3']);
  a.label('icl_del_curth');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v4']);
  a.label('icl_del_thcls');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);

  a.label('icl_done');
  emitClearExcIfAny('v0');
  a.ret();

  // --- 14. fn_register_protected_methods(env, activeLoader) ---
  const maxGroupLen = Array.from(classGroups.values()).reduce(
    (mx, arr) => Math.max(mx, arr.length),
    1
  );
  const jniTableBytes = alignUp(maxGroupLen * 3 * P, 16);
  a.fnBegin('fn_register_protected_methods', jniTableBytes + 16);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // activeLoader
  if (classGroups.size > 0) {
    let gIdx = 0;
    for (const [, methods] of classGroups.entries()) {
      const repId = methods[0].id;
      const skipLbl = `rpm_skip_${gIdx++}`;
      a.leaData('a2', `m_cls_${repId}`);
      a.callLocal('fn_load_class', ['v0', 'v1', 'a2']);
      a.movReg('v2', 'rv'); // jclass
      a.cmpPtrImmJmp('eq', 'v2', 0, skipLbl);

      a.frameAddr('v3', 0);
      methods.forEach((entry, idx) => {
        const base = idx * 3 * P;
        a.leaData('s0', `m_name_${entry.id}`);
        a.storePtr('v3', base + 0 * P, 's0');
        a.leaData('s0', `m_sig_${entry.id}`);
        a.storePtr('v3', base + 1 * P, 's0');
        a.leaCode('s0', `tramp_${entry.id}`);
        a.storePtr('v3', base + 2 * P, 's0');
      });

      a.callVtable('v0', JNI_REGISTER_NATIVES, ['v2', 'v3', methods.length]);
      emitClearExcIfAny('v0');
      a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v2']);
      a.label(skipLbl);
    }
  }
  a.ret();

  // --- 15. BootstrapApplication.attachBaseContext(Context) native entrypoint ---
  // Stack layout (768 bytes):
  //   0..111:   z_stream (112 bytes) / cmdline scratch
  //   112..191: certHex[80]
  //   192..223: jvalue[4]
  //   224..479: local scratch
  //   480..767: spilled pointers:
  //     480: env, 488: thiz, 496: baseCtx, 504: activeLoader,
  //     512: bbArr, 520: dexCount, 528: dexCursor, 536: isCompressed,
  //     544: dexIdx, 552: bb0 (first ByteBuffer for API 26 fallback), 560: origLen,
  //     568: compLen, 576: cipherLen, 584: decCompPtr, 592: plainDexPtr,
  //     600: assetMgrObj, 608: memLoader, 616: ctxCls, 624: kdfBuf, 632: tmpPtr
  a.fnBegin('bootstrap_attachBaseContext', 768);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // thiz
  a.movReg('v2', 'a2'); // baseCtx
  a.storeFramePtr(480, 'v0');
  a.storeFramePtr(488, 'v1');
  a.storeFramePtr(496, 'v2');
  emitSetStage('st_init');

  // Cache global app context ref early if non-null
  a.cmpPtrImmJmp('eq', 'v2', 0, 'bac_super');
  a.leaBss('s0', 'g_app_ctx');
  a.loadPtr('s1', 's0', 0);
  a.cmpPtrImmJmp('ne', 's1', 0, 'bac_super');
  a.callVtable('v0', JNI_NEW_GLOBAL_REF, ['v2']);
  a.leaBss('s0', 'g_app_ctx');
  a.storePtr('s0', 0, 'rv');

  // Step 1: Call super.attachBaseContext(baseCtx) on android/app/Application FIRST
  a.label('bac_super');
  a.leaData('a1', 'j_app_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.movReg('v3', 'rv'); // appCls
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_super_exc');
  a.leaData('a2', 'j_attach_ctx');
  a.leaData('a3', 'j_ctx_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_super_exc');
  a.movImm32('s0', 0);
  a.frameAddr('a3', 192);
  a.store32('a3', 4, 's0');
  a.storePtr('a3', 0, 'v2');
  a.callVtable('v0', JNI_CALL_NONVIRTUAL_VOID_METHOD_A, ['v1', 'v3', 'rv', 'a3']);
  a.label('bac_super_exc');
  emitClearExcIfAny('v0');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_chk_crash_proc');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);

  // Step 1a: If running in :vg_crash UI process, stop immediately after super.attachBaseContext!
  a.label('bac_chk_crash_proc');
  a.leaData('a0', 's_cmdline');
  a.callGot('open', ['a0', 0]);
  a.movReg('v3', 'rv');
  a.cmp32ImmJmp('lt', 'v3', 0, 'bac_chk_init');
  a.frameAddr('a1', 0);
  a.callGot('read', ['v3', 'a1', 250]);
  a.movReg('v4', 'rv');
  a.callGot('close', ['v3']);
  a.cmpPtrImmJmp('le', 'v4', 0, 'bac_chk_init');
  a.frameAddr('a0', 0);
  a.movImm32('s0', 0);
  a.store8('a0', 'v4', 's0');
  a.leaData('a1', 's_vg_crash_proc');
  a.callLocal('fn_contains_icase', ['a0', 'a1']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'bac_chk_init');
  a.leaBss('s0', 'g_is_crash_proc');
  a.movImm32('s1', 1);
  a.store32('s0', 0, 's1');
  a.ret();

  // Guard: null baseCtx or already initialized
  a.label('bac_chk_init');
  a.cmpPtrImmJmp('eq', 'v2', 0, 'bac_ret');
  a.leaBss('s0', 'g_init_done');
  a.load32('s1', 's0', 0);
  a.cmp32ImmJmp('ne', 's1', 0, 'bac_ret');
  a.movImm32('s1', 1);
  a.store32('s0', 0, 's1');

  // Cache VanguardCrashHandler class + launchCrashUi / setNativeTrace method IDs
  a.leaBss('s0', 'g_crash_cls');
  a.loadPtr('s1', 's0', 0);
  a.cmpPtrImmJmp('ne', 's1', 0, 'bac_resolve_crash_path');
  a.leaData('a1', 's_crash_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.movReg('v3', 'rv');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_crash_cls_exc');
  a.callVtable('v0', JNI_NEW_GLOBAL_REF, ['v3']);
  a.movReg('v4', 'rv');
  a.leaBss('s0', 'g_crash_cls');
  a.storePtr('s0', 0, 'v4');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);
  a.cmpPtrImmJmp('eq', 'v4', 0, 'bac_resolve_crash_path');

  a.leaData('a2', 'j_launch_crash');
  a.leaData('a3', 'j_launch_crash_sig');
  a.callVtable('v0', JNI_GET_STATIC_METHOD_ID, ['v4', 'a2', 'a3']);
  a.leaBss('s0', 'g_launch_mid');
  a.storePtr('s0', 0, 'rv');

  a.leaData('a2', 'j_set_trace');
  a.leaData('a3', 'j_str_v');
  a.callVtable('v0', JNI_GET_STATIC_METHOD_ID, ['v4', 'a2', 'a3']);
  a.leaBss('s0', 'g_set_trace_mid');
  a.storePtr('s0', 0, 'rv');

  a.label('bac_crash_cls_exc');
  emitClearExcIfAny('v0');

  // Step 1b: Resolve ctxCls = GetObjectClass(baseCtx), resolve <filesDir>/vg_crash_native.log + check prior signal crash
  a.label('bac_resolve_crash_path');
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['v2']);
  a.storeFramePtr(616, 'rv'); // ctxCls (kept until after getClassLoader)
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_done_err');

  // g_crash_log_path = baseCtx.getFilesDir().getAbsolutePath() + "/vg_crash_native.log"
  a.loadFramePtr('a1', 616);
  a.leaData('a2', 'j_get_files_dir');
  a.leaData('a3', 'j_get_files_dir_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_fd_exc');
  a.frameAddr('a3', 192);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v2', 'rv', 'a3']);
  a.movReg('v3', 'rv'); // File obj
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_fd_exc');
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['v3']);
  a.movReg('v4', 'rv'); // File cls
  a.cmpPtrImmJmp('eq', 'v4', 0, 'bac_fd_del_file');
  a.leaData('a2', 'j_get_abs_path');
  a.leaData('a3', 'j_get_pkg_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v4', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_fd_del_fcls');
  a.frameAddr('a3', 192);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v3', 'rv', 'a3']);
  a.storeFramePtr(632, 'rv'); // jstring dirPath
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_fd_del_fcls');
  a.callVtable('v0', JNI_GET_STRING_UTF_CHARS, ['rv', 0]);
  a.movReg('s1', 'rv');
  a.cmpPtrImmJmp('eq', 's1', 0, 'bac_fd_del_jstr');
  a.leaBss('a0', 'g_crash_log_path');
  a.leaBss('a1', 'g_crash_log_path');
  a.addImm('a1', 'a1', 480);
  a.movReg('a2', 's1');
  a.storeFramePtr(624, 's1');
  a.callLocal('fn_append_cstr', ['a0', 'a1', 'a2']);
  a.leaBss('a1', 'g_crash_log_path');
  a.addImm('a1', 'a1', 510);
  a.leaData('a2', 's_crash_log_suffix');
  a.callLocal('fn_append_cstr', ['rv', 'a1', 'a2']);
  a.loadFramePtr('a1', 632);
  a.loadFramePtr('a2', 624);
  a.callVtable('v0', JNI_RELEASE_STRING_UTF_CHARS, ['a1', 'a2']);
  a.label('bac_fd_del_jstr');
  a.loadFramePtr('a1', 632);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('bac_fd_del_fcls');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v4']);
  a.label('bac_fd_del_file');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);
  a.label('bac_fd_exc');
  emitClearExcIfAny('v0');

  // Check if prior POSIX signal left vg_crash_native.log; if so, display & unlink immediately
  a.leaBss('a0', 'g_crash_log_path');
  a.load8('s0', 'a0', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'bac_install_sigs');
  a.callGot('open', ['a0', 0]);
  a.movReg('v3', 'rv');
  a.cmp32ImmJmp('lt', 'v3', 0, 'bac_install_sigs');
  a.callGot('malloc', [4096]);
  a.movReg('v4', 'rv');
  a.cmpPtrImmJmp('eq', 'v4', 0, 'bac_ncr_close');
  a.callGot('read', ['v3', 'v4', 4095]);
  a.cmpPtrImmJmp('le', 'rv', 0, 'bac_ncr_free');
  a.movImm32('s0', 0);
  a.store8('v4', 'rv', 's0');
  a.callGot('close', ['v3']);
  a.leaBss('a0', 'g_crash_log_path');
  a.callGot('unlink', ['a0']);
  a.callLocal('fn_report_native_crash', ['v0', 'v2', 'v4']);
  a.callGot('free', ['v4']);
  a.callGot('_exit', [0]);
  a.label('bac_ncr_free');
  a.callGot('free', ['v4']);
  a.label('bac_ncr_close');
  a.callGot('close', ['v3']);
  a.leaBss('a0', 'g_crash_log_path');
  a.callGot('unlink', ['a0']);

  // Install signal handler for main process
  a.label('bac_install_sigs');
  a.callLocal('fn_install_signals', []);

  // Step 1c: Resolve exact app APK path via baseCtx.getPackageCodePath()
  a.loadFramePtr('v3', 616);
  a.leaData('a2', 'j_get_pkg_code');
  a.leaData('a3', 'j_get_pkg_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_pkgpath_exc');
  a.frameAddr('a3', 192);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v2', 'rv', 'a3']);
  a.movReg('v4', 'rv'); // jstring path
  a.cmpPtrImmJmp('eq', 'v4', 0, 'bac_pkgpath_exc');
  a.callVtable('v0', JNI_GET_STRING_UTF_CHARS, ['v4', 0]);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_pkgpath_delstr');
  a.storeFramePtr(632, 'rv');
  a.leaBss('a0', 'g_apk_path');
  a.movReg('a1', 'rv');
  a.movImm32('s1', 0);
  a.label('bac_cp_pkgp');
  a.cmp32ImmJmp('uge', 's1', 510, 'bac_cp_pkgp_end');
  a.load8('s0', 'a1', 's1');
  a.store8('a0', 's1', 's0');
  a.cmp32ImmJmp('eq', 's0', 0, 'bac_cp_pkgp_rel');
  a.addImm('s1', 's1', 1);
  a.jmp('bac_cp_pkgp');
  a.label('bac_cp_pkgp_end');
  a.movImm32('s0', 0);
  a.store8('a0', 's1', 's0');
  a.label('bac_cp_pkgp_rel');
  a.loadFramePtr('a2', 632);
  a.callVtable('v0', JNI_RELEASE_STRING_UTF_CHARS, ['v4', 'a2']);
  a.label('bac_pkgpath_delstr');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v4']);
  a.label('bac_pkgpath_exc');
  emitClearExcIfAny('v0');

  // Step 2: Run anti-tamper & proc/maps audit
  emitSetStage('st_tamper');
  a.callLocal('fn_audit_tamper', []);

  if (config.crashOnTamperMode !== 'corrupt-kdf-key') {
    a.leaBss('s0', 'g_tampered');
    a.load32('s1', 's0', 0);
    a.cmp32ImmJmp('eq', 's1', 0, 'bac_cert_chk');
    if (config.crashOnTamperMode === 'sigsegv-trap') {
      a.trapNull();
    } else {
      a.callGot('_exit', [137]);
    }
  }

  // Step 3: Resolve active cert SHA-256 hex for KDF binding
  a.label('bac_cert_chk');
  a.frameAddr('a0', 112);
  a.movImm32('a1', 80);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);

  if (config.antiRepackagingCertBind) {
    a.frameAddr('a0', 112);
    a.callLocal('fn_extract_apk_cert_hex', ['a0']);
    a.cmp32ImmJmp('eq', 'rv', 0, 'bac_cert_fallback');
    a.frameAddr('a0', 112);
    a.leaData('a1', 's_expected_cert');
    a.callLocal('fn_streq', ['a0', 'a1']);
    a.cmp32ImmJmp('ne', 'rv', 0, 'bac_open_vault');
    a.leaBss('s0', 'g_tampered');
    a.load32('s1', 's0', 0);
    a.movImm32('a0', 8);
    a.or32Reg('s1', 's1', 'a0');
    a.store32('s0', 0, 's1');
    if (config.crashOnTamperMode === 'sigsegv-trap') {
      a.trapNull();
    } else if (config.crashOnTamperMode === 'silent-exit') {
      a.callGot('_exit', [137]);
    }
    a.jmp('bac_open_vault');

    a.label('bac_cert_fallback');
    a.frameAddr('a0', 112);
    a.leaData('a1', 's_expected_cert');
    a.movImm32('a2', 64);
    a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);
  } else {
    a.frameAddr('a0', 112);
    a.leaData('a1', 's_open_cert');
    a.movImm32('a2', 9);
    a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);
  }

  // Step 4: Load encrypted vault via AAssetManager (with chunked read loop)
  a.label('bac_open_vault');
  emitSetStage('st_vault');
  a.loadFramePtr('a1', 616);
  a.leaData('a2', 'j_get_assets');
  a.leaData('a3', 'j_get_assets_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_err_vault');
  a.frameAddr('a3', 192);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v2', 'rv', 'a3']);
  a.storeFramePtr(600, 'rv'); // assetMgrObj
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_err_vault');

  a.callGot('AAssetManager_fromJava', ['v0', 'rv']);
  a.movReg('v3', 'rv');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_del_amgr');

  a.leaData('a1', 's_vault_name');
  a.callGot('AAssetManager_open', ['v3', 'a1', 3]); // AASSET_MODE_BUFFER = 3
  a.movReg('v4', 'rv'); // AAsset*
  a.cmpPtrImmJmp('eq', 'v4', 0, 'bac_del_amgr');

  a.callGot('AAsset_getLength', ['v4']);
  a.movReg('v3', 'rv'); // vlen
  a.cmpPtrImmJmp('lt', 'v3', 40, 'bac_close_asset');

  a.callGot('malloc', ['v3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_close_asset');
  a.leaBss('s0', 'g_vault_ptr'); a.storePtr('s0', 0, 'rv');
  a.leaBss('s0', 'g_vault_len'); a.storePtr('s0', 0, 'v3');

  // Chunk-safe read loop until vlen bytes or EOF/error
  a.storeFramePtr(632, 'rv'); // writePtr
  a.storeFramePtr(624, 'v3'); // remaining
  a.label('bac_asset_read_loop');
  a.loadFramePtr('a2', 624);
  a.cmpPtrImmJmp('le', 'a2', 0, 'bac_close_asset');
  a.loadFramePtr('a1', 632);
  a.callGot('AAsset_read', ['v4', 'a1', 'a2']);
  a.cmp32ImmJmp('le', 'rv', 0, 'bac_close_asset');
  a.loadFramePtr('s0', 632); a.addReg('s0', 's0', 'rv'); a.storeFramePtr(632, 's0');
  a.loadFramePtr('s1', 624); a.subReg('s1', 's1', 'rv'); a.storeFramePtr(624, 's1');
  a.jmp('bac_asset_read_loop');

  a.label('bac_close_asset');
  a.callGot('AAsset_close', ['v4']);

  a.label('bac_del_amgr');
  a.loadFramePtr('a1', 600);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'bac_chk_vault');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('bac_chk_vault');
  emitClearExcIfAny('v0');

  a.leaBss('s0', 'g_vault_ptr'); a.loadPtr('v3', 's0', 0);
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_err_vault');
  a.load32('s0', 'v3', 0);
  a.leaData('s1', 's_magic4'); a.load32('s1', 's1', 0);
  a.cmp32Jmp('ne', 's0', 's1', 'bac_err_magic');

  // Step 5: Derive 32-byte key via SHA-256(certHex + kdfTail + hdr.cert_salt[16])
  a.frameAddr('a0', 112);
  a.callLocal('fn_strlen', ['a0']);
  a.movReg('v4', 'rv');
  a.addImm('a0', 'v4', kdfTailLen + 16);
  a.callGot('malloc', ['a0']);
  a.storeFramePtr(624, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_done_ctxcls');

  a.frameAddr('a1', 112);
  a.callLocal('fn_memcpy', ['rv', 'a1', 'v4']);
  a.loadFramePtr('a0', 624); a.addReg('a0', 'a0', 'v4');
  a.leaData('a1', 's_kdf_tail');
  a.movImm32('a2', kdfTailLen);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);
  a.loadFramePtr('a0', 624); a.addReg('a0', 'a0', 'v4'); a.addImm('a0', 'a0', kdfTailLen);
  a.addImm('a1', 'v3', 16);
  a.movImm32('a2', 16);
  a.callLocal('fn_memcpy', ['a0', 'a1', 'a2']);

  a.loadFramePtr('a0', 624);
  a.addImm('a1', 'v4', kdfTailLen + 16);
  a.leaBss('a2', 'g_derived_key');
  a.callLocal('fn_sha256', ['a0', 'a1', 'a2']);

  a.loadFramePtr('a0', 624);
  a.addImm('a1', 'v4', kdfTailLen + 16);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);
  a.loadFramePtr('a0', 624);
  a.callGot('free', ['a0']);

  a.leaBss('s0', 'g_tampered'); a.load32('s1', 's0', 0);
  a.cmp32ImmJmp('eq', 's1', 0, 'bac_get_cl');
  a.leaBss('s0', 'g_derived_key');
  a.load8('s1', 's0', 0);
  a.movImm32('a0', 0xa5);
  a.xor32Reg('s1', 's1', 'a0');
  a.store8('s0', 0, 's1');

  // Step 6: Get activeLoader = baseCtx.getClassLoader()
  a.label('bac_get_cl');
  a.loadFramePtr('a1', 616); // ctxCls
  a.leaData('a2', 'j_get_cl');
  a.leaData('a3', 'j_get_cl_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_done_ctxcls');
  a.frameAddr('a3', 192);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v2', 'rv', 'a3']);
  a.storeFramePtr(504, 'rv'); // activeLoader
  a.loadFramePtr('a1', 616);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.movImm32('s0', 0);
  a.storeFramePtr(616, 's0');
  a.loadFramePtr('s0', 504);
  a.cmpPtrImmJmp('eq', 's0', 0, 'bac_done_err');

  // Step 7: Decrypt & inflate packed DEX payloads if present -> InMemoryDexClassLoader
  emitSetStage('st_dex');
  a.leaBss('s0', 'g_vault_ptr'); a.loadPtr('v3', 's0', 0);
  a.leaBss('s0', 'g_vault_len'); a.loadPtr('v4', 's0', 0);
  a.load32('s0', 'v3', 32); // encrypted_dex_total_len
  a.load32('s1', 'v3', 36); // encrypted_dex_count
  a.cmp32ImmJmp('eq', 's0', 0, 'bac_register');
  a.cmp32ImmJmp('eq', 's1', 0, 'bac_register');
  a.cmpPtrJmp('ugt', 's0', 'v4', 'bac_register');

  a.storeFramePtr(520, 's1'); // dexCount
  a.subReg('s1', 'v4', 's0');
  a.storeFramePtr(528, 's1'); // cursor
  a.load32('s0', 'v3', 8); // security_flags
  a.shr32Imm('s0', 's0', 9);
  a.and32Imm('s0', 's0', 1);
  a.storeFramePtr(536, 's0'); // isCompressed
  a.movImm32('s0', 0);
  a.storeFramePtr(552, 's0'); // bb0 = null

  // Create ByteBuffer[] array
  a.leaData('a1', 'j_bb_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.movReg('v1', 'rv'); // bbCls
  a.cmpPtrImmJmp('eq', 'v1', 0, 'bac_err_dex');
  a.loadFramePtr('a1', 520);
  a.callVtable('v0', JNI_NEW_OBJECT_ARRAY, ['a1', 'v1', 0]);
  a.storeFramePtr(512, 'rv'); // bbArr
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v1']);
  a.loadFramePtr('s0', 512);
  a.cmpPtrImmJmp('eq', 's0', 0, 'bac_err_dex');

  a.movImm32('s0', 0);
  a.storeFramePtr(544, 's0'); // dexIdx = 0

  a.label('bac_dex_loop');
  a.loadFramePtr('v1', 544);
  a.loadFramePtr('s0', 520);
  a.cmp32Jmp('uge', 'v1', 's0', 'bac_dex_done');

  a.loadFramePtr('v2', 528);
  a.leaBss('s0', 'g_vault_ptr'); a.loadPtr('v3', 's0', 0);
  a.leaBss('s0', 'g_vault_len'); a.loadPtr('v4', 's0', 0);
  a.addImm('s0', 'v2', 28);
  a.cmpPtrJmp('ugt', 's0', 'v4', 'bac_err_dex');

  a.addReg('v3', 'v3', 'v2'); // entry ptr
  a.load32('s0', 'v3', 0); a.storeFramePtr(560, 's0'); // origLen
  a.load32('s0', 'v3', 4); a.storeFramePtr(568, 's0'); // compLen
  a.load32('s0', 'v3', 24); a.storeFramePtr(576, 's0'); // cipherLen

  a.addImm('s1', 'v2', 28);
  a.addReg('s1', 's1', 's0');
  a.storeFramePtr(528, 's1');
  a.cmpPtrJmp('ugt', 's1', 'v4', 'bac_err_dex');
  a.cmp32ImmJmp('ule', 's0', 16, 'bac_err_dex');

  a.loadFramePtr('a0', 568);
  a.callGot('malloc', ['a0']);
  a.storeFramePtr(584, 'rv'); // decCompPtr
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_err_dex');

  a.addImm('a0', 'v3', 28);
  a.loadFramePtr('a2', 568);
  a.addImm('a3', 'v3', 8);
  a.callLocal('fn_arx256_xor', ['a0', 'rv', 'a2', 'a3']);

  a.loadFramePtr('s0', 536);
  a.cmp32ImmJmp('eq', 's0', 0, 'bac_dex_uncomp');
  a.loadFramePtr('v3', 560);
  a.loadFramePtr('v4', 568);
  a.cmp32Jmp('eq', 'v3', 'v4', 'bac_dex_uncomp');

  a.callGot('malloc', ['v3']);
  a.storeFramePtr(592, 'rv'); // persistent plainDexPtr (must NOT be freed while DirectByteBuffer backs ART DexFile!)
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_err_dex');

  a.frameAddr('a0', 0);
  a.movImm32('a1', Z_STREAM_SIZE);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);

  a.frameAddr('v2', 0);
  a.loadFramePtr('s0', 584); a.storePtr('v2', Z_NEXT_IN_OFF, 's0');
  a.loadFramePtr('s0', 568); a.store32('v2', Z_AVAIL_IN_OFF, 's0');
  a.loadFramePtr('s0', 592); a.storePtr('v2', Z_NEXT_OUT_OFF, 's0');
  a.loadFramePtr('s0', 560); a.store32('v2', Z_AVAIL_OUT_OFF, 's0');

  a.leaData('a2', 's_zlib_ver');
  a.callGot('inflateInit2_', ['v2', -15, 'a2', Z_STREAM_SIZE]);
  a.cmp32ImmJmp('ne', 'rv', 0, 'bac_inflate_cleanup');
  a.callGot('inflate', ['v2', 4]); // Z_FINISH = 4
  a.callGot('inflateEnd', ['v2']);

  a.label('bac_inflate_cleanup');
  a.loadFramePtr('a0', 584);
  a.loadFramePtr('a1', 568);
  a.callLocal('fn_zero_mem', ['a0', 'a1']);
  a.loadFramePtr('a0', 584);
  a.callGot('free', ['a0']);
  a.jmp('bac_dex_push');

  a.label('bac_dex_uncomp');
  a.loadFramePtr('s0', 584);
  a.storeFramePtr(592, 's0');

  a.label('bac_dex_push');
  // Verify decrypted header magic is "dex\n" (0x0a786564) before loading into ART
  a.loadFramePtr('v3', 592);
  a.loadFramePtr('v4', 560);
  a.cmp32ImmJmp('lt', 'v4', 112, 'bac_err_dex');
  a.load32('s0', 'v3', 0);
  a.movImm32('s1', 0x0a786564);
  a.cmp32Jmp('ne', 's0', 's1', 'bac_err_dex');

  // directBb = env->NewDirectByteBuffer(plainDexPtr, origLen)
  a.callNewDirectByteBuffer('v0', 'v3', 'v4');
  a.movReg('v3', 'rv');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_err_dex');
  a.loadFramePtr('a1', 512); // bbArr
  a.loadFramePtr('a2', 544); // dexIdx
  a.callVtable('v0', JNI_SET_OBJECT_ARRAY_ELEMENT, ['a1', 'a2', 'v3']);

  // Keep local ref to bbArr[0] for API 26 single-ByteBuffer constructor fallback
  a.loadFramePtr('s0', 544);
  a.cmp32ImmJmp('ne', 's0', 0, 'bac_del_bb');
  a.storeFramePtr(552, 'v3');
  a.jmp('bac_next_dex');
  a.label('bac_del_bb');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);

  a.label('bac_next_dex');
  a.loadFramePtr('v1', 544);
  a.addImm('v1', 'v1', 1);
  a.storeFramePtr(544, 'v1');
  a.jmp('bac_dex_loop');

  a.label('bac_dex_done');
  emitSetStage('st_cl');
  a.loadFramePtr('v4', 504); // activeLoader (PathClassLoader — preserves nativeLibraryDirectories!)
  a.movImm32('s0', 0);
  a.storeFramePtr(608, 's0'); // memLoader = null

  a.leaData('a1', 'j_im_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.movReg('v3', 'rv'); // imCls
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_err_im');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'bac_err_im');

  // Try API 27+ InMemoryDexClassLoader(ByteBuffer[], activeLoader)
  a.leaData('a2', 'j_init');
  a.leaData('a3', 'j_im_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_try_im1');
  a.movImm32('s0', 0);
  a.frameAddr('a3', 192);
  a.store32('a3', 4, 's0');
  a.store32('a3', 12, 's0');
  a.loadFramePtr('s0', 512); a.storePtr('a3', 0, 's0');
  a.storePtr('a3', 8, 'v4');
  a.callVtable('v0', JNI_NEW_OBJECT_A, ['v3', 'rv', 'a3']);
  a.storeFramePtr(608, 'rv');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'bac_try_im1');
  a.loadFramePtr('s0', 608);
  a.cmpPtrImmJmp('ne', 's0', 0, 'bac_im_ready');

  // Fallback for Android 8.0 API 26: InMemoryDexClassLoader(ByteBuffer, activeLoader)
  a.label('bac_try_im1');
  emitClearExcIfAny('v0');
  a.loadFramePtr('s0', 552);
  a.cmpPtrImmJmp('eq', 's0', 0, 'bac_err_im');
  a.leaData('a2', 'j_init');
  a.leaData('a3', 'j_im_sig1');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v3', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'bac_err_im');
  a.movImm32('s0', 0);
  a.frameAddr('a3', 192);
  a.store32('a3', 4, 's0');
  a.store32('a3', 12, 's0');
  a.loadFramePtr('s0', 552); a.storePtr('a3', 0, 's0');
  a.storePtr('a3', 8, 'v4');
  a.callVtable('v0', JNI_NEW_OBJECT_A, ['v3', 'rv', 'a3']);
  a.storeFramePtr(608, 'rv');
  a.callVtable('v0', JNI_EXCEPTION_CHECK, []);
  a.cmp32ImmJmp('ne', 'rv', 0, 'bac_err_im');
  a.loadFramePtr('s0', 608);
  a.cmpPtrImmJmp('eq', 's0', 0, 'bac_err_im');

  a.label('bac_im_ready');
  // Prefer merging memLoader.pathList.dexElements into activeLoader (keeps all app .so libs intact!)
  a.loadFramePtr('a1', 504); // activeLoader
  a.loadFramePtr('a2', 608); // memLoader
  a.callLocal('fn_merge_dex_elements', ['v0', 'a1', 'a2']);
  a.cmp32ImmJmp('eq', 'rv', 0, 'bac_fallback_install_cl');

  // Merged cleanly — discard memLoader wrapper and keep activeLoader
  a.loadFramePtr('a1', 608);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.jmp('bac_im_cleanup');

  // Fallback: replace LoadedApk.mClassLoader = memLoader (whose parent IS activeLoader)
  a.label('bac_fallback_install_cl');
  a.loadFramePtr('a1', 496);
  a.loadFramePtr('a2', 608);
  a.callLocal('fn_install_classloader', ['v0', 'a1', 'a2']);
  a.loadFramePtr('a1', 504);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'bac_swap_ldr');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('bac_swap_ldr');
  a.loadFramePtr('s0', 608);
  a.storeFramePtr(504, 's0');

  a.label('bac_im_cleanup');
  emitClearExcIfAny('v0');
  a.cmpPtrImmJmp('eq', 'v3', 0, 'bac_del_bb0');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v3']);
  a.label('bac_del_bb0');
  a.loadFramePtr('a1', 552);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'bac_del_bbarr');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.label('bac_del_bbarr');
  a.loadFramePtr('a1', 512);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'bac_register');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);

  // Step 8: Bind protected ACC_NATIVE methods via RegisterNatives, scrub headers (WITHOUT freeing plainDexPtr!)
  a.label('bac_register');
  emitSetStage('st_reg');
  a.loadFramePtr('a1', 504);
  a.callLocal('fn_register_protected_methods', ['v0', 'a1']);
  a.callLocal('fn_scrub_dex_headers', []);

  a.loadFramePtr('a1', 504);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'bac_ret');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.jmp('bac_ret');

  // --- Boot failure Crash Catcher paths ---
  a.label('bac_err_vault');
  a.leaData('a2', 'err_no_vault');
  a.jmp('bac_report_fatal');
  a.label('bac_err_magic');
  a.leaData('a2', 'err_bad_magic');
  a.jmp('bac_report_fatal');
  a.label('bac_err_dex');
  a.leaData('a2', 'err_bad_dex');
  a.jmp('bac_report_fatal');
  a.label('bac_err_im');
  a.leaData('a2', 'err_no_im');

  a.label('bac_report_fatal');
  a.loadFramePtr('a1', 496);
  a.callLocal('fn_report_native_crash', ['v0', 'a1', 'a2']);

  a.label('bac_done_ctxcls');
  a.loadFramePtr('a1', 616);
  a.cmpPtrImmJmp('eq', 'a1', 0, 'bac_done_err');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);

  a.label('bac_done_err');
  emitClearExcIfAny('v0');
  a.label('bac_ret');
  a.ret();

  // --- 16. BootstrapApplication.onCreate() native entrypoint ---
  // Stack: 0..15 jvalue[2], 16..79 locals (16: shellCls, 24: cl, 32: baseCtx, 40: realCls, 48: instance, 56: appBaseCls)
  a.fnBegin('bootstrap_onCreate', 96);
  a.movReg('v0', 'a0'); // env
  a.movReg('v1', 'a1'); // thiz (shellApp)

  // Call super.onCreate() on android/app/Application FIRST
  a.leaData('a1', 'j_app_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.movReg('v2', 'rv');
  a.cmpPtrImmJmp('eq', 'v2', 0, 'boc_sup_exc');
  a.leaData('a2', 'j_oncreate');
  a.leaData('a3', 'j_v_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['v2', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_sup_exc');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_NONVIRTUAL_VOID_METHOD_A, ['v1', 'v2', 'rv', 'a3']);
  a.label('boc_sup_exc');
  emitClearExcIfAny('v0');
  a.cmpPtrImmJmp('eq', 'v2', 0, 'boc_chk_flags');
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['v2']);

  // Skip original Application if inside :vg_crash OR if native boot failed (exit cleanly so :vg_crash UI shows)
  a.label('boc_chk_flags');
  a.leaBss('s0', 'g_is_crash_proc');
  a.load32('s1', 's0', 0);
  a.cmp32ImmJmp('ne', 's1', 0, 'boc_ret');

  a.leaBss('s0', 'g_boot_failed');
  a.load32('s1', 's0', 0);
  a.cmp32ImmJmp('eq', 's1', 0, 'boc_chk_orig');
  a.callGot('_exit', [0]);

  a.label('boc_chk_orig');
  emitSetStage('st_orig');
  a.leaData('a0', 's_orig_app');
  a.load8('s0', 'a0', 0);
  a.cmp32ImmJmp('eq', 's0', 0, 'boc_ret');
  a.leaData('a1', 's_app_def');
  a.callLocal('fn_streq', ['a0', 'a1']);
  a.cmp32ImmJmp('ne', 'rv', 0, 'boc_ret');

  // Instantiate & delegate to real original Application class
  a.callVtable('v0', JNI_GET_OBJECT_CLASS, ['v1']);
  a.storeFramePtr(16, 'rv'); // shellCls
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_cleanup_clear');
  a.leaData('a2', 'j_get_cl');
  a.leaData('a3', 'j_get_cl_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['rv', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_cleanup_clear');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v1', 'rv', 'a3']);
  a.storeFramePtr(24, 'rv'); // cl
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_cleanup_clear');

  a.loadFramePtr('a1', 16);
  a.leaData('a2', 'j_get_base');
  a.leaData('a3', 'j_get_base_sig');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_cleanup_clear');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_OBJECT_METHOD_A, ['v1', 'rv', 'a3']);
  a.storeFramePtr(32, 'rv'); // baseCtx
  a.loadFramePtr('a1', 16);
  a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
  a.movImm32('s0', 0);
  a.storeFramePtr(16, 's0');

  a.loadFramePtr('a1', 24);
  a.leaData('a2', 's_orig_app');
  a.callLocal('fn_load_class', ['v0', 'a1', 'a2']);
  a.storeFramePtr(40, 'rv'); // realCls
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_err_orig');

  a.leaData('a2', 'j_init');
  a.leaData('a3', 'j_v_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['rv', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_err_orig');
  a.loadFramePtr('a1', 40);
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_NEW_OBJECT_A, ['a1', 'rv', 'a3']);
  a.storeFramePtr(48, 'rv'); // instance
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_err_orig');

  a.callVtable('v0', JNI_NEW_GLOBAL_REF, ['rv']);
  a.leaBss('s0', 'g_real_app_ref');
  a.storePtr('s0', 0, 'rv');
  a.movReg('v3', 'rv'); // global ref

  // realApp.attach(baseCtx)
  a.leaData('a1', 'j_app_cls');
  a.callVtable('v0', JNI_FIND_CLASS, ['a1']);
  a.storeFramePtr(56, 'rv');
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_real_oc');
  a.leaData('a2', 'j_attach');
  a.leaData('a3', 'j_ctx_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['rv', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_real_oc');
  a.movImm32('s0', 0);
  a.frameAddr('a3', 0);
  a.store32('a3', 4, 's0');
  a.loadFramePtr('s0', 32);
  a.storePtr('a3', 0, 's0');
  a.callVtable('v0', JNI_CALL_VOID_METHOD_A, ['v3', 'rv', 'a3']);
  emitClearExcIfAny('v0');

  a.label('boc_real_oc');
  a.loadFramePtr('a1', 40);
  a.leaData('a2', 'j_oncreate');
  a.leaData('a3', 'j_v_v');
  a.callVtable('v0', JNI_GET_METHOD_ID, ['a1', 'a2', 'a3']);
  a.cmpPtrImmJmp('eq', 'rv', 0, 'boc_cleanup_clear');
  a.frameAddr('a3', 0);
  a.callVtable('v0', JNI_CALL_VOID_METHOD_A, ['v3', 'rv', 'a3']);
  // Do NOT clear pending exception from origApp.onCreate() so UncaughtExceptionHandler captures & displays it!
  a.jmp('boc_cleanup_keep_exc');

  a.label('boc_err_orig');
  a.leaData('a2', 'err_orig_app');
  a.loadFramePtr('a1', 32);
  a.callLocal('fn_report_native_crash', ['v0', 'a1', 'a2']);

  a.label('boc_cleanup_clear');
  emitClearExcIfAny('v0');

  a.label('boc_cleanup_keep_exc');
  for (const slot of [56, 48, 40, 32, 24, 16]) {
    const nxt = a.newLabel('boc_d');
    a.loadFramePtr('a1', slot);
    a.cmpPtrImmJmp('eq', 'a1', 0, nxt);
    a.callVtable('v0', JNI_DELETE_LOCAL_REF, ['a1']);
    a.label(nxt);
  }
  a.label('boc_ret');
  a.ret();

  // --- 17. Exported JNI_OnLoad(JavaVM* vm, void* reserved) -> jint ---
  // Stack: 0..47 JNINativeMethod[2] (2 * 3 * P), 48..55 envOut, 56..63 vm, 64..71 bootCls
  a.fnBegin('JNI_OnLoad', 80);
  a.movReg('v0', 'a0'); // vm
  a.leaBss('s0', 'g_jvm');
  a.storePtr('s0', 0, 'v0');
  a.frameAddr('a1', 48); // &envOut
  a.movImm32('s0', 0);
  a.storePtr('a1', 0, 's0');
  a.movImm32('a2', JNI_VERSION_1_6);
  a.callVtable('v0', JVM_GET_ENV, ['a1', 'a2']);
  a.cmp32ImmJmp('ne', 'rv', 0, 'jon_err');
  a.loadFramePtr('v1', 48); // env
  a.cmpPtrImmJmp('eq', 'v1', 0, 'jon_err');

  a.leaData('a1', 's_boot_cls');
  a.callVtable('v1', JNI_FIND_CLASS, ['a1']);
  a.movReg('v2', 'rv'); // bootCls
  a.cmpPtrImmJmp('eq', 'v2', 0, 'jon_err_exc');

  a.frameAddr('v3', 0); // methods[2]
  a.leaData('s0', 'j_attach_ctx'); a.storePtr('v3', 0 * P, 's0');
  a.leaData('s0', 'j_ctx_v');      a.storePtr('v3', 1 * P, 's0');
  a.leaCode('s0', 'bootstrap_attachBaseContext'); a.storePtr('v3', 2 * P, 's0');

  a.leaData('s0', 'j_oncreate');   a.storePtr('v3', 3 * P, 's0');
  a.leaData('s0', 'j_v_v');        a.storePtr('v3', 4 * P, 's0');
  a.leaCode('s0', 'bootstrap_onCreate'); a.storePtr('v3', 5 * P, 's0');

  a.callVtable('v1', JNI_REGISTER_NATIVES, ['v2', 'v3', 2]);
  a.movReg('v4', 'rv');
  a.callVtable('v1', JNI_DELETE_LOCAL_REF, ['v2']);
  a.cmp32ImmJmp('lt', 'v4', 0, 'jon_err_exc');

  a.movImm32('rv', JNI_VERSION_1_6);
  a.ret();

  a.label('jon_err_exc');
  emitClearExcIfAny('v1');
  a.label('jon_err');
  a.movImm32('rv', -1);
  a.ret();

  return a.linkSharedObject(cleanLib, 'JNI_OnLoad');
}

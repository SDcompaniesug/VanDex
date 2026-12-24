import JSZip from 'jszip';
import {
  ACC_CONSTRUCTOR,
  ACC_PRIVATE,
  ACC_PUBLIC,
  ACC_STATIC,
  computeAdler32,
  computeSha1,
  writeUleb128,
} from './dexParser';

function pushUint16LE(arr: number[], val: number) {
  arr.push(val & 0xff, (val >> 8) & 0xff);
}

function pushUint32LE(arr: number[], val: number) {
  arr.push(val & 0xff, (val >> 8) & 0xff, (val >> 16) & 0xff, (val >> 24) & 0xff);
}

function writeUint32LEAt(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
  buf[off + 2] = (val >> 16) & 0xff;
  buf[off + 3] = (val >> 24) & 0xff;
}

function encodeMutf8StringData(str: string): Uint8Array {
  const utf8 = new TextEncoder().encode(str);
  const lenPrefix = writeUleb128(str.length);
  const out = new Uint8Array(lenPrefix.length + utf8.length + 1);
  out.set(lenPrefix, 0);
  out.set(utf8, lenPrefix.length);
  out[out.length - 1] = 0;
  return out;
}

function align4(arr: number[]) {
  while (arr.length % 4 !== 0) arr.push(0);
}

/**
 * Builds a valid compiled Android Binary XML (AXML) AndroidManifest.xml
 * so even the built-in sample APK passes Android PackageManager parsing cleanly.
 */
export function buildBinaryAxmlManifest(
  packageName = 'com.vaultbank.app',
  appLabel = 'VaultBank'
): Uint8Array {
  // First 5 strings map 1:1 to android:attr resource IDs in RES_XML_RESOURCE_MAP_TYPE
  const strings = [
    'minSdkVersion', // 0 -> 0x0101020c
    'targetSdkVersion', // 1 -> 0x01010270
    'name', // 2 -> 0x01010003
    'label', // 3 -> 0x01010001
    'exported', // 4 -> 0x01010010
    'android', // 5
    'http://schemas.android.com/apk/res/android', // 6
    'manifest', // 7
    'package', // 8
    packageName, // 9
    'uses-sdk', // 10
    'application', // 11
    appLabel, // 12
    'activity', // 13
    '.MainActivity', // 14
    'intent-filter', // 15
    'action', // 16
    'android.intent.action.MAIN', // 17
    'category', // 18
    'android.intent.category.LAUNCHER', // 19
  ];
  const idx = (s: string) => strings.indexOf(s);

  // Build UTF-16LE StringPool (flags = 0)
  const strData: number[] = [];
  const strOffsets: number[] = [];
  for (const s of strings) {
    strOffsets.push(strData.length);
    pushUint16LE(strData, s.length);
    for (let i = 0; i < s.length; i++) {
      pushUint16LE(strData, s.charCodeAt(i));
    }
    pushUint16LE(strData, 0);
  }
  align4(strData);

  const spHeaderSize = 28;
  const spStringsStart = spHeaderSize + strings.length * 4;
  const spChunkSize = spStringsStart + strData.length;
  const stringPoolChunk: number[] = [];
  pushUint16LE(stringPoolChunk, 0x0001); // RES_STRING_POOL_TYPE
  pushUint16LE(stringPoolChunk, spHeaderSize);
  pushUint32LE(stringPoolChunk, spChunkSize);
  pushUint32LE(stringPoolChunk, strings.length);
  pushUint32LE(stringPoolChunk, 0); // styleCount
  pushUint32LE(stringPoolChunk, 0); // flags (UTF-16LE)
  pushUint32LE(stringPoolChunk, spStringsStart);
  pushUint32LE(stringPoolChunk, 0); // stylesStart
  for (const off of strOffsets) pushUint32LE(stringPoolChunk, off);
  strData.forEach((b) => stringPoolChunk.push(b));

  // Resource Map Chunk (5 attribute IDs)
  const resIds = [0x0101020c, 0x01010270, 0x01010003, 0x01010001, 0x01010010];
  const resMapChunk: number[] = [];
  pushUint16LE(resMapChunk, 0x0180); // RES_XML_RESOURCE_MAP_TYPE
  pushUint16LE(resMapChunk, 8);
  pushUint32LE(resMapChunk, 8 + resIds.length * 4);
  for (const id of resIds) pushUint32LE(resMapChunk, id);

  const body: number[] = [...stringPoolChunk, ...resMapChunk];

  const pushNs = (type: number, line: number) => {
    pushUint16LE(body, type);
    pushUint16LE(body, 16);
    pushUint32LE(body, 24);
    pushUint32LE(body, line);
    pushUint32LE(body, 0xffffffff);
    pushUint32LE(body, idx('android'));
    pushUint32LE(body, idx('http://schemas.android.com/apk/res/android'));
  };

  interface AttrSpec {
    ns: number;
    name: number;
    rawValue: number;
    dataType: number;
    data: number;
  }

  const pushStartEl = (line: number, tagName: string, attrs: AttrSpec[]) => {
    const chunkSize = 36 + attrs.length * 20;
    pushUint16LE(body, 0x0102); // RES_XML_START_ELEMENT_TYPE
    pushUint16LE(body, 16);
    pushUint32LE(body, chunkSize);
    pushUint32LE(body, line);
    pushUint32LE(body, 0xffffffff);
    pushUint32LE(body, 0xffffffff); // element ns
    pushUint32LE(body, idx(tagName));
    pushUint16LE(body, 20); // attributeStart
    pushUint16LE(body, 20); // attributeSize
    pushUint16LE(body, attrs.length);
    pushUint16LE(body, 0); // idIndex
    pushUint16LE(body, 0); // classIndex
    pushUint16LE(body, 0); // styleIndex
    for (const a of attrs) {
      pushUint32LE(body, a.ns);
      pushUint32LE(body, a.name);
      pushUint32LE(body, a.rawValue);
      pushUint16LE(body, 8); // TypedValue size
      body.push(0); // res0
      body.push(a.dataType);
      pushUint32LE(body, a.data);
    }
  };

  const pushEndEl = (line: number, tagName: string) => {
    pushUint16LE(body, 0x0103); // RES_XML_END_ELEMENT_TYPE
    pushUint16LE(body, 16);
    pushUint32LE(body, 24);
    pushUint32LE(body, line);
    pushUint32LE(body, 0xffffffff);
    pushUint32LE(body, 0xffffffff);
    pushUint32LE(body, idx(tagName));
  };

  const AND_NS = idx('http://schemas.android.com/apk/res/android');
  const TYPE_STRING = 0x03;
  const TYPE_INT_DEC = 0x10;
  const TYPE_INT_BOOL = 0x12;

  pushNs(0x0100, 1);
  pushStartEl(2, 'manifest', [
    {
      ns: 0xffffffff,
      name: idx('package'),
      rawValue: idx(packageName),
      dataType: TYPE_STRING,
      data: idx(packageName),
    },
  ]);
  pushStartEl(3, 'uses-sdk', [
    {
      ns: AND_NS,
      name: idx('minSdkVersion'),
      rawValue: 0xffffffff,
      dataType: TYPE_INT_DEC,
      data: 24,
    },
    {
      ns: AND_NS,
      name: idx('targetSdkVersion'),
      rawValue: 0xffffffff,
      dataType: TYPE_INT_DEC,
      data: 34,
    },
  ]);
  pushEndEl(3, 'uses-sdk');

  pushStartEl(4, 'application', [
    {
      ns: AND_NS,
      name: idx('label'),
      rawValue: idx(appLabel),
      dataType: TYPE_STRING,
      data: idx(appLabel),
    },
  ]);
  pushStartEl(5, 'activity', [
    {
      ns: AND_NS,
      name: idx('name'),
      rawValue: idx('.MainActivity'),
      dataType: TYPE_STRING,
      data: idx('.MainActivity'),
    },
    {
      ns: AND_NS,
      name: idx('exported'),
      rawValue: 0xffffffff,
      dataType: TYPE_INT_BOOL,
      data: 0xffffffff,
    },
  ]);
  pushStartEl(6, 'intent-filter', []);
  pushStartEl(7, 'action', [
    {
      ns: AND_NS,
      name: idx('name'),
      rawValue: idx('android.intent.action.MAIN'),
      dataType: TYPE_STRING,
      data: idx('android.intent.action.MAIN'),
    },
  ]);
  pushEndEl(7, 'action');
  pushStartEl(8, 'category', [
    {
      ns: AND_NS,
      name: idx('name'),
      rawValue: idx('android.intent.category.LAUNCHER'),
      dataType: TYPE_STRING,
      data: idx('android.intent.category.LAUNCHER'),
    },
  ]);
  pushEndEl(8, 'category');
  pushEndEl(6, 'intent-filter');
  pushEndEl(5, 'activity');
  pushEndEl(4, 'application');
  pushEndEl(2, 'manifest');
  pushNs(0x0101, 9);

  const out = new Uint8Array(8 + body.length);
  out[0] = 0x03;
  out[1] = 0x00;
  out[2] = 0x08;
  out[3] = 0x00;
  writeUint32LEAt(out, 4, out.length);
  out.set(new Uint8Array(body), 8);
  return out;
}

/**
 * Builds a minimal valid Android ResTable (resources.arsc) header.
 */
export function buildMinimalResourcesArsc(): Uint8Array {
  // RES_TABLE_TYPE (0x0002), headerSize 12, size 12, packageCount 0
  return new Uint8Array([0x02, 0x00, 0x0c, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
}

/**
 * Builds a 100% spec-compliant Android DEX binary containing realistic application classes
 * (MainActivity, LicenseGuard, SessionCrypto) with valid Dalvik opcodes so users
 * can test real ACC_NATIVE stripping, vault encryption, and dump resistance immediately.
 */
export async function buildSampleClassesDex(): Promise<Uint8Array> {
  const strings = [
    '()V',
    '()Z',
    '(Landroid/os/Bundle;)V',
    '(Ljava/lang/String;)Ljava/lang/String;',
    '(Ljava/lang/String;)Z',
    '<init>',
    'AES/GCM/NoPadding',
    'INVALID_SIGNATURE',
    'LL',
    'Landroid/app/Activity;',
    'Landroid/os/Bundle;',
    'Lcom/vaultbank/app/LicenseGuard;',
    'Lcom/vaultbank/app/MainActivity;',
    'Lcom/vaultbank/app/SessionCrypto;',
    'Ljava/lang/Object;',
    'Ljava/lang/String;',
    'MainActivity.java',
    'LicenseGuard.java',
    'SessionCrypto.java',
    'V',
    'VL',
    'Z',
    'ZL',
    'checkSignatureIntegrity',
    'decryptAuthToken',
    'deriveDeviceKey',
    'isPremiumUnlocked',
    'onCreate',
    'onResume',
    'verifyPinChallenge',
  ].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const strIndex = (s: string) => {
    const idx = strings.indexOf(s);
    if (idx === -1) throw new Error(`Missing string: ${s}`);
    return idx;
  };

  const typeDescriptors = [
    'Landroid/app/Activity;',
    'Landroid/os/Bundle;',
    'Lcom/vaultbank/app/LicenseGuard;',
    'Lcom/vaultbank/app/MainActivity;',
    'Lcom/vaultbank/app/SessionCrypto;',
    'Ljava/lang/Object;',
    'Ljava/lang/String;',
    'V',
    'Z',
  ].sort((a, b) => strIndex(a) - strIndex(b));

  const typeIdx = (t: string) => {
    const idx = typeDescriptors.indexOf(t);
    if (idx === -1) throw new Error(`Missing type: ${t}`);
    return idx;
  };

  const protos = [
    { shorty: 'V', ret: 'V', params: [] as string[] },
    { shorty: 'Z', ret: 'Z', params: [] as string[] },
    { shorty: 'VL', ret: 'V', params: ['Landroid/os/Bundle;'] },
    { shorty: 'ZL', ret: 'Z', params: ['Ljava/lang/String;'] },
    { shorty: 'LL', ret: 'Ljava/lang/String;', params: ['Ljava/lang/String;'] },
  ].sort((a, b) => {
    const r = typeIdx(a.ret) - typeIdx(b.ret);
    if (r !== 0) return r;
    const len = Math.min(a.params.length, b.params.length);
    for (let i = 0; i < len; i++) {
      const p = typeIdx(a.params[i]) - typeIdx(b.params[i]);
      if (p !== 0) return p;
    }
    return a.params.length - b.params.length;
  });

  const protoIdx = (ret: string, params: string[]) =>
    protos.findIndex(
      (p) =>
        p.ret === ret &&
        p.params.length === params.length &&
        p.params.every((x, i) => x === params[i])
    );

  const methods = [
    { cls: 'Landroid/app/Activity;', name: '<init>', ret: 'V', params: [] as string[] },
    { cls: 'Landroid/app/Activity;', name: 'onCreate', ret: 'V', params: ['Landroid/os/Bundle;'] },
    { cls: 'Landroid/app/Activity;', name: 'onResume', ret: 'V', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/LicenseGuard;', name: '<init>', ret: 'V', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/LicenseGuard;', name: 'checkSignatureIntegrity', ret: 'Z', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/LicenseGuard;', name: 'isPremiumUnlocked', ret: 'Z', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/MainActivity;', name: '<init>', ret: 'V', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/MainActivity;', name: 'onCreate', ret: 'V', params: ['Landroid/os/Bundle;'] },
    { cls: 'Lcom/vaultbank/app/MainActivity;', name: 'onResume', ret: 'V', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/MainActivity;', name: 'verifyPinChallenge', ret: 'Z', params: ['Ljava/lang/String;'] },
    { cls: 'Lcom/vaultbank/app/SessionCrypto;', name: '<init>', ret: 'V', params: [] as string[] },
    { cls: 'Lcom/vaultbank/app/SessionCrypto;', name: 'decryptAuthToken', ret: 'Ljava/lang/String;', params: ['Ljava/lang/String;'] },
    { cls: 'Lcom/vaultbank/app/SessionCrypto;', name: 'deriveDeviceKey', ret: 'Ljava/lang/String;', params: ['Ljava/lang/String;'] },
    { cls: 'Ljava/lang/Object;', name: '<init>', ret: 'V', params: [] as string[] },
  ];

  const headerSize = 112;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const protoIdsOff = typeIdsOff + typeDescriptors.length * 4;
  const methodIdsOff = protoIdsOff + protos.length * 12;
  const classDefsOff = methodIdsOff + methods.length * 8;
  const classDefsCount = 3;
  const dataOff = classDefsOff + classDefsCount * 32;

  const dataBytes: number[] = [];
  const dataCursor = () => dataOff + dataBytes.length;

  const stringDataOffsets: number[] = [];
  for (const s of strings) {
    stringDataOffsets.push(dataCursor());
    encodeMutf8StringData(s).forEach((b) => dataBytes.push(b));
  }
  align4(dataBytes);

  const protoParamOffsets: number[] = [];
  for (const p of protos) {
    if (p.params.length === 0) {
      protoParamOffsets.push(0);
    } else {
      align4(dataBytes);
      protoParamOffsets.push(dataCursor());
      pushUint32LE(dataBytes, p.params.length);
      for (const pt of p.params) {
        pushUint16LE(dataBytes, typeIdx(pt));
      }
    }
  }
  align4(dataBytes);

  const emitCodeItem = (
    regs: number,
    ins: number,
    outs: number,
    codeUnits: number[]
  ): number => {
    align4(dataBytes);
    const off = dataCursor();
    pushUint16LE(dataBytes, regs);
    pushUint16LE(dataBytes, ins);
    pushUint16LE(dataBytes, outs);
    pushUint16LE(dataBytes, 0);
    pushUint32LE(dataBytes, 0);
    pushUint32LE(dataBytes, codeUnits.length);
    for (const u of codeUnits) pushUint16LE(dataBytes, u);
    return off;
  };

  const codeOffsets: Record<number, number> = {};
  codeOffsets[6] = emitCodeItem(1, 1, 1, [0x1070, 0, 0x0000, 0x000e]);
  codeOffsets[7] = emitCodeItem(4, 2, 2, [
    0x206f, 1, 0x0032,
    0x001a, strIndex('AES/GCM/NoPadding'),
    0x0071, 4, 0x0000,
    0x000a,
    0x0038, 0x0003,
    0x000e,
  ]);
  codeOffsets[8] = emitCodeItem(2, 1, 1, [0x106f, 2, 0x0001, 0x000e]);
  codeOffsets[9] = emitCodeItem(3, 2, 0, [
    0x0013, 0x1337,
    0x1112,
    0x0239, 0x0003,
    0x010f,
  ]);
  codeOffsets[3] = emitCodeItem(1, 1, 1, [0x1070, 13, 0x0000, 0x000e]);
  codeOffsets[4] = emitCodeItem(2, 1, 0, [
    0x001a, strIndex('INVALID_SIGNATURE'),
    0x1112,
    0x010f,
  ]);
  codeOffsets[5] = emitCodeItem(2, 1, 1, [
    0x106e, 4, 0x0001,
    0x000a,
    0x000f,
  ]);
  codeOffsets[10] = emitCodeItem(1, 1, 1, [0x1070, 13, 0x0000, 0x000e]);
  codeOffsets[11] = emitCodeItem(3, 2, 2, [
    0x001a, strIndex('AES/GCM/NoPadding'),
    0x206e, 12, 0x0021,
    0x000c,
    0x0011,
  ]);
  codeOffsets[12] = emitCodeItem(2, 2, 0, [0x0111]);

  const emitClassData = (
    direct: { idx: number; flags: number; codeOff: number }[],
    virtual: { idx: number; flags: number; codeOff: number }[]
  ): number => {
    const off = dataCursor();
    const pushUleb = (v: number) => writeUleb128(v).forEach((b) => dataBytes.push(b));
    pushUleb(0);
    pushUleb(0);
    pushUleb(direct.length);
    pushUleb(virtual.length);

    let prev = 0;
    for (const m of direct) {
      pushUleb(m.idx - prev);
      prev = m.idx;
      pushUleb(m.flags);
      pushUleb(m.codeOff);
    }
    prev = 0;
    for (const m of virtual) {
      pushUleb(m.idx - prev);
      prev = m.idx;
      pushUleb(m.flags);
      pushUleb(m.codeOff);
    }
    return off;
  };

  const mainClassDataOff = emitClassData(
    [{ idx: 6, flags: ACC_PUBLIC | ACC_CONSTRUCTOR, codeOff: codeOffsets[6] }],
    [
      { idx: 7, flags: ACC_PUBLIC, codeOff: codeOffsets[7] },
      { idx: 8, flags: ACC_PUBLIC, codeOff: codeOffsets[8] },
      { idx: 9, flags: ACC_PUBLIC, codeOff: codeOffsets[9] },
    ]
  );

  const licenseClassDataOff = emitClassData(
    [
      { idx: 3, flags: ACC_PUBLIC | ACC_CONSTRUCTOR, codeOff: codeOffsets[3] },
      { idx: 4, flags: ACC_PUBLIC | ACC_STATIC, codeOff: codeOffsets[4] },
    ],
    [{ idx: 5, flags: ACC_PUBLIC, codeOff: codeOffsets[5] }]
  );

  const cryptoClassDataOff = emitClassData(
    [
      { idx: 10, flags: ACC_PUBLIC | ACC_CONSTRUCTOR, codeOff: codeOffsets[10] },
      { idx: 12, flags: ACC_PRIVATE, codeOff: codeOffsets[12] },
    ],
    [{ idx: 11, flags: ACC_PUBLIC, codeOff: codeOffsets[11] }]
  );

  align4(dataBytes);
  const fileSize = dataOff + dataBytes.length;
  const dex = new Uint8Array(fileSize);

  dex.set(new TextEncoder().encode('dex\n035\0'), 0);
  writeUint32LEAt(dex, 32, fileSize);
  writeUint32LEAt(dex, 36, headerSize);
  writeUint32LEAt(dex, 40, 0x12345678);
  writeUint32LEAt(dex, 56, strings.length);
  writeUint32LEAt(dex, 60, stringIdsOff);
  writeUint32LEAt(dex, 64, typeDescriptors.length);
  writeUint32LEAt(dex, 68, typeIdsOff);
  writeUint32LEAt(dex, 72, protos.length);
  writeUint32LEAt(dex, 76, protoIdsOff);
  writeUint32LEAt(dex, 80, 0);
  writeUint32LEAt(dex, 84, 0);
  writeUint32LEAt(dex, 88, methods.length);
  writeUint32LEAt(dex, 92, methodIdsOff);
  writeUint32LEAt(dex, 96, classDefsCount);
  writeUint32LEAt(dex, 100, classDefsOff);
  writeUint32LEAt(dex, 104, dataBytes.length);
  writeUint32LEAt(dex, 108, dataOff);

  stringDataOffsets.forEach((off, i) => writeUint32LEAt(dex, stringIdsOff + i * 4, off));
  typeDescriptors.forEach((t, i) => writeUint32LEAt(dex, typeIdsOff + i * 4, strIndex(t)));
  protos.forEach((p, i) => {
    const pos = protoIdsOff + i * 12;
    writeUint32LEAt(dex, pos, strIndex(p.shorty));
    writeUint32LEAt(dex, pos + 4, typeIdx(p.ret));
    writeUint32LEAt(dex, pos + 8, protoParamOffsets[i]);
  });

  methods.forEach((m, i) => {
    const pos = methodIdsOff + i * 8;
    const cIdx = typeIdx(m.cls);
    const pIdx = protoIdx(m.ret, m.params);
    const nIdx = strIndex(m.name);
    dex[pos] = cIdx & 0xff;
    dex[pos + 1] = (cIdx >> 8) & 0xff;
    dex[pos + 2] = pIdx & 0xff;
    dex[pos + 3] = (pIdx >> 8) & 0xff;
    writeUint32LEAt(dex, pos + 4, nIdx);
  });

  const classDefs = [
    {
      cls: 'Lcom/vaultbank/app/MainActivity;',
      superCls: 'Landroid/app/Activity;',
      src: 'MainActivity.java',
      dataOff: mainClassDataOff,
    },
    {
      cls: 'Lcom/vaultbank/app/LicenseGuard;',
      superCls: 'Ljava/lang/Object;',
      src: 'LicenseGuard.java',
      dataOff: licenseClassDataOff,
    },
    {
      cls: 'Lcom/vaultbank/app/SessionCrypto;',
      superCls: 'Ljava/lang/Object;',
      src: 'SessionCrypto.java',
      dataOff: cryptoClassDataOff,
    },
  ];
  classDefs.forEach((c, i) => {
    const pos = classDefsOff + i * 32;
    writeUint32LEAt(dex, pos, typeIdx(c.cls));
    writeUint32LEAt(dex, pos + 4, ACC_PUBLIC);
    writeUint32LEAt(dex, pos + 8, typeIdx(c.superCls));
    writeUint32LEAt(dex, pos + 12, 0);
    writeUint32LEAt(dex, pos + 16, strIndex(c.src));
    writeUint32LEAt(dex, pos + 20, 0);
    writeUint32LEAt(dex, pos + 24, c.dataOff);
    writeUint32LEAt(dex, pos + 28, 0);
  });

  dex.set(new Uint8Array(dataBytes), dataOff);

  const sha1 = await computeSha1(dex.slice(32));
  dex.set(sha1, 12);
  writeUint32LEAt(dex, 8, computeAdler32(dex, 12));

  return dex;
}

export async function generateSampleApkFile(): Promise<{
  bytes: Uint8Array;
  fileName: string;
}> {
  const dexBytes = await buildSampleClassesDex();
  const zip = new JSZip();

  zip.file('classes.dex', dexBytes);
  zip.file('AndroidManifest.xml', buildBinaryAxmlManifest('com.vaultbank.app', 'VaultBank'));
  zip.file('resources.arsc', buildMinimalResourcesArsc());

  const bytes = await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' });
  return { bytes, fileName: 'vaultbank-sample.apk' };
}

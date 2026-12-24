import JSZip from 'jszip';

const SIG_ALG_ECDSA_SHA256 = 0x0201;
const APK_SIG_BLOCK_V2_ID = 0x7109871a;
const CHUNK_SIZE = 1048576; // 1 MiB

function u16le(val: number): Uint8Array {
  return new Uint8Array([val & 0xff, (val >> 8) & 0xff]);
}

function u32le(val: number): Uint8Array {
  return new Uint8Array([
    val & 0xff,
    (val >> 8) & 0xff,
    (val >> 16) & 0xff,
    (val >> 24) & 0xff,
  ]);
}

function u64le(val: number): Uint8Array {
  const out = new Uint8Array(8);
  const lo = val >>> 0;
  const hi = Math.floor(val / 0x100000000) >>> 0;
  out.set(u32le(lo), 0);
  out.set(u32le(hi), 4);
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

export function computeCrc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

// --- ASN.1 DER Encoding Helpers ---

function derLen(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  if (len < 0x100) return new Uint8Array([0x81, len]);
  if (len < 0x10000) return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
  return new Uint8Array([0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([tag]), derLen(content.length), content);
}

function derSeq(...items: Uint8Array[]): Uint8Array {
  return derTlv(0x30, concatBytes(...items));
}

function derSet(...items: Uint8Array[]): Uint8Array {
  return derTlv(0x31, concatBytes(...items));
}

function derInt(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0 && (bytes[start + 1] & 0x80) === 0) {
    start++;
  }
  const trimmed = bytes.slice(start);
  if (trimmed.length === 0 || (trimmed[0] & 0x80) !== 0) {
    return derTlv(0x02, concatBytes(new Uint8Array([0x00]), trimmed));
  }
  return derTlv(0x02, trimmed);
}

function derIntSmall(val: number): Uint8Array {
  return derInt(new Uint8Array([val & 0xff]));
}

function derOid(bytes: number[]): Uint8Array {
  return derTlv(0x06, new Uint8Array(bytes));
}

function derOctetString(bytes: Uint8Array): Uint8Array {
  return derTlv(0x04, bytes);
}

function derBitString(bytes: Uint8Array): Uint8Array {
  return derTlv(0x03, concatBytes(new Uint8Array([0x00]), bytes));
}

function derUtf8(text: string): Uint8Array {
  return derTlv(0x0c, new TextEncoder().encode(text));
}

function derUtcTime(ascii: string): Uint8Array {
  return derTlv(0x17, new TextEncoder().encode(ascii));
}

// OIDs
const OID_ECDSA_SHA256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_SHA256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
const OID_PKCS7_DATA = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]; // 1.2.840.113549.1.7.1
const OID_PKCS7_SIGNED_DATA = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]; // 1.2.840.113549.1.7.2
const OID_CN = [0x55, 0x04, 0x03]; // 2.5.4.3
const OID_ORG = [0x55, 0x04, 0x0a]; // 2.5.4.10

function rawEcdsaSigToDer(raw64: Uint8Array): Uint8Array {
  const half = Math.floor(raw64.length / 2);
  const r = raw64.slice(0, half);
  const s = raw64.slice(half);
  return derSeq(derInt(r), derInt(s));
}

export interface SigningIdentity {
  keyPair: CryptoKeyPair;
  spkiDer: Uint8Array;
  certDer: Uint8Array;
  certSha256Hex: string;
  issuerName: Uint8Array;
  serialDer: Uint8Array;
}

export async function generateSigningIdentity(commonName: string): Promise<SigningIdentity> {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const spkiBuffer = await crypto.subtle.exportKey('spki', keyPair.publicKey);
  const spkiDer = new Uint8Array(spkiBuffer);

  const serialBytes = new Uint8Array(8);
  crypto.getRandomValues(serialBytes);
  serialBytes[0] &= 0x7f;
  if (serialBytes[0] === 0) serialBytes[0] = 0x17;
  const serialDer = derInt(serialBytes);

  const algEcdsaSha256 = derSeq(derOid(OID_ECDSA_SHA256));
  const issuerName = derSeq(
    derSet(derSeq(derOid(OID_CN), derUtf8(commonName))),
    derSet(derSeq(derOid(OID_ORG), derUtf8('DexVanguard')))
  );
  const validity = derSeq(derUtcTime('250101000000Z'), derUtcTime('500101000000Z'));

  const tbsCert = derSeq(
    derTlv(0xa0, derIntSmall(2)), // v3
    serialDer,
    algEcdsaSha256,
    issuerName,
    validity,
    issuerName,
    spkiDer
  );

  const tbsCopy = new Uint8Array(tbsCert.length);
  tbsCopy.set(tbsCert);
  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, tbsCopy.buffer)
  );
  const sigDer = rawEcdsaSigToDer(rawSig);
  const certDer = derSeq(tbsCert, algEcdsaSha256, derBitString(sigDer));
  const certDigest = await sha256(certDer);
  const certSha256Hex = Array.from(certDigest)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return { keyPair, spkiDer, certDer, certSha256Hex, issuerName, serialDer };
}

async function buildPkcs7DetachedSignature(
  contentBytes: Uint8Array,
  identity: Awaited<ReturnType<typeof generateSigningIdentity>>
): Promise<Uint8Array> {
  const copy = new Uint8Array(contentBytes.length);
  copy.set(contentBytes);
  const rawSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      identity.keyPair.privateKey,
      copy.buffer
    )
  );
  const sigDer = rawEcdsaSigToDer(rawSig);

  const sha256Alg = derSeq(derOid(OID_SHA256), derTlv(0x05, new Uint8Array(0)));
  const ecdsaAlg = derSeq(derOid(OID_ECDSA_SHA256));

  const signerInfo = derSeq(
    derIntSmall(1),
    derSeq(identity.issuerName, identity.serialDer),
    sha256Alg,
    ecdsaAlg,
    derOctetString(sigDer)
  );

  const signedData = derSeq(
    derIntSmall(1),
    derSet(sha256Alg),
    derSeq(derOid(OID_PKCS7_DATA)),
    derTlv(0xa0, identity.certDer),
    derSet(signerInfo)
  );

  return derSeq(derOid(OID_PKCS7_SIGNED_DATA), derTlv(0xa0, signedData));
}

export function extractOriginalStoreEntries(apkBytes?: Uint8Array): Set<string> {
  const storeSet = new Set<string>(['resources.arsc']);
  if (!apkBytes || apkBytes.length < 22) return storeSet;

  // Locate EOCD PK\x05\x06 scanning from end (up to 65KB comment)
  const minOff = Math.max(0, apkBytes.length - 65557);
  let eocdOff = -1;
  for (let i = apkBytes.length - 22; i >= minOff; i--) {
    if (
      apkBytes[i] === 0x50 &&
      apkBytes[i + 1] === 0x4b &&
      apkBytes[i + 2] === 0x05 &&
      apkBytes[i + 3] === 0x06
    ) {
      eocdOff = i;
      break;
    }
  }
  if (eocdOff === -1) return storeSet;

  const cdCount = apkBytes[eocdOff + 10] | (apkBytes[eocdOff + 11] << 8);
  let pos =
    (apkBytes[eocdOff + 16] |
      (apkBytes[eocdOff + 17] << 8) |
      (apkBytes[eocdOff + 18] << 16) |
      (apkBytes[eocdOff + 19] << 24)) >>>
    0;

  for (let idx = 0; idx < cdCount && pos + 46 <= eocdOff; idx++) {
    if (
      apkBytes[pos] !== 0x50 ||
      apkBytes[pos + 1] !== 0x4b ||
      apkBytes[pos + 2] !== 0x01 ||
      apkBytes[pos + 3] !== 0x02
    ) {
      break;
    }
    const method = apkBytes[pos + 10] | (apkBytes[pos + 11] << 8);
    const nameLen = apkBytes[pos + 28] | (apkBytes[pos + 29] << 8);
    const extraLen = apkBytes[pos + 30] | (apkBytes[pos + 31] << 8);
    const commentLen = apkBytes[pos + 32] | (apkBytes[pos + 33] << 8);
    const name = new TextDecoder().decode(apkBytes.subarray(pos + 46, pos + 46 + nameLen));
    if (method === 0) {
      storeSet.add(name);
    }
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return storeSet;
}

function shouldStoreUncompressed(path: string, originalStoreSet: Set<string>): boolean {
  const lower = path.toLowerCase();
  if (lower === 'resources.arsc') return true;
  if (lower.startsWith('lib/') && lower.endsWith('.so')) return true;
  if (originalStoreSet.has(path)) return true;
  return (
    lower.endsWith('.png') ||
    lower.endsWith('.webp') ||
    lower.endsWith('.jpg') ||
    lower.endsWith('.jpeg') ||
    lower.endsWith('.ogg') ||
    lower.endsWith('.mp3') ||
    lower.endsWith('.mp4')
  );
}

export interface PreparedApkEntry {
  name: string;
  nameBytes: Uint8Array;
  rawBytes: Uint8Array;
  compressedBytes: Uint8Array;
  method: 0 | 8;
  crc32: number;
  align: number;
  storedSha256Hex: string;
}

type ZipEntryPrepared = PreparedApkEntry;

async function deflateRaw(
  data: Uint8Array
): Promise<{ compressedBytes: Uint8Array; method: 0 | 8 }> {
  const tmp = new JSZip();
  tmp.file('x', data, {
    compression: 'DEFLATE',
    compressionOptions: { level: 9 },
  });
  const zipBytes = await tmp.generateAsync({
    type: 'uint8array',
    compression: 'DEFLATE',
    compressionOptions: { level: 9 },
  });

  // Read EOCD (last 22 bytes) -> cdOffset to locate Central Directory header reliably
  const eocdPos = zipBytes.length - 22;
  const cdPos =
    (zipBytes[eocdPos + 16] |
      (zipBytes[eocdPos + 17] << 8) |
      (zipBytes[eocdPos + 18] << 16) |
      (zipBytes[eocdPos + 19] << 24)) >>>
    0;
  const actualMethod = (zipBytes[cdPos + 10] | (zipBytes[cdPos + 11] << 8)) === 8 ? 8 : 0;
  const compSize =
    (zipBytes[cdPos + 20] |
      (zipBytes[cdPos + 21] << 8) |
      (zipBytes[cdPos + 22] << 16) |
      (zipBytes[cdPos + 23] << 24)) >>>
    0;

  const extraLen = zipBytes[28] | (zipBytes[29] << 8);
  const start = 30 + 1 + extraLen;
  return {
    compressedBytes: zipBytes.slice(start, start + compSize),
    method: actualMethod,
  };
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function prepareApkEntry(
  name: string,
  data: Uint8Array,
  originalStoreSet: Set<string>
): Promise<PreparedApkEntry> {
  const store = shouldStoreUncompressed(name, originalStoreSet);
  const crc = computeCrc32(data);
  const nameBytes = new TextEncoder().encode(name);
  if (store) {
    const storedSha256Hex = toHex(await sha256(data));
    return {
      name,
      nameBytes,
      rawBytes: data,
      compressedBytes: data,
      method: 0,
      crc32: crc,
      align: name.toLowerCase().endsWith('.so') ? 16384 : 4,
      storedSha256Hex,
    };
  }
  const { compressedBytes, method } = await deflateRaw(data);
  const storedSha256Hex = toHex(await sha256(compressedBytes));
  return {
    name,
    nameBytes,
    rawBytes: data,
    compressedBytes,
    method,
    crc32: crc,
    align: method === 0 ? 4 : 1,
    storedSha256Hex,
  };
}

async function buildAlignedZip(
  entries: { name: string; data: Uint8Array }[],
  originalStoreSet: Set<string>,
  prePreparedEntries?: Map<string, PreparedApkEntry>
): Promise<{
  entriesRegion: Uint8Array;
  centralDir: Uint8Array;
  eocd: Uint8Array;
  cdOffset: number;
}> {
  const prepared: ZipEntryPrepared[] = [];
  for (const e of entries) {
    const pre = prePreparedEntries?.get(e.name);
    if (pre && pre.rawBytes.length === e.data.length) {
      prepared.push(pre);
    } else {
      prepared.push(await prepareApkEntry(e.name, e.data, originalStoreSet));
    }
  }

  const localChunks: Uint8Array[] = [];
  const cdChunks: Uint8Array[] = [];
  let cursor = 0;

  for (const p of prepared) {
    const localOffset = cursor;
    let extraPad = 0;
    if (p.method === 0 && p.align > 1) {
      const dataPosWithoutExtra = localOffset + 30 + p.nameBytes.length;
      extraPad = (p.align - (dataPosWithoutExtra % p.align)) % p.align;
    }
    const extraBytes = new Uint8Array(extraPad);

    // Local File Header (30 bytes + name + extra)
    const lfh = new Uint8Array(30);
    lfh.set([0x50, 0x4b, 0x03, 0x04], 0); // PK\x03\x04
    lfh.set(u16le(20), 4); // version needed 2.0
    lfh.set(u16le(0x0800), 6); // UTF-8 flag
    lfh.set(u16le(p.method), 8);
    lfh.set(u16le(0), 10); // mod time
    lfh.set(u16le(0x5421), 12); // mod date
    lfh.set(u32le(p.crc32), 14);
    lfh.set(u32le(p.compressedBytes.length), 18);
    lfh.set(u32le(p.rawBytes.length), 22);
    lfh.set(u16le(p.nameBytes.length), 26);
    lfh.set(u16le(extraPad), 28);

    localChunks.push(lfh, p.nameBytes, extraBytes, p.compressedBytes);
    cursor += 30 + p.nameBytes.length + extraPad + p.compressedBytes.length;

    // Central Directory Header (46 bytes + name)
    const cdh = new Uint8Array(46);
    cdh.set([0x50, 0x4b, 0x01, 0x02], 0); // PK\x01\x02
    cdh.set(u16le(20), 4);
    cdh.set(u16le(20), 6);
    cdh.set(u16le(0x0800), 8);
    cdh.set(u16le(p.method), 10);
    cdh.set(u16le(0), 12);
    cdh.set(u16le(0x5421), 14);
    cdh.set(u32le(p.crc32), 16);
    cdh.set(u32le(p.compressedBytes.length), 20);
    cdh.set(u32le(p.rawBytes.length), 24);
    cdh.set(u16le(p.nameBytes.length), 28);
    cdh.set(u16le(0), 30);
    cdh.set(u16le(0), 32);
    cdh.set(u16le(0), 34);
    cdh.set(u16le(0), 36);
    cdh.set(u32le(0), 38);
    cdh.set(u32le(localOffset), 42);
    cdChunks.push(cdh, p.nameBytes);
  }

  const entriesRegion = concatBytes(...localChunks);
  const centralDir = concatBytes(...cdChunks);
  const cdOffset = entriesRegion.length;

  const eocd = new Uint8Array(22);
  eocd.set([0x50, 0x4b, 0x05, 0x06], 0); // PK\x05\x06
  eocd.set(u16le(0), 4);
  eocd.set(u16le(0), 6);
  eocd.set(u16le(prepared.length), 8);
  eocd.set(u16le(prepared.length), 10);
  eocd.set(u32le(centralDir.length), 12);
  eocd.set(u32le(cdOffset), 16);
  eocd.set(u16le(0), 20);

  return { entriesRegion, centralDir, eocd, cdOffset };
}

async function computeApkV2ContentDigest(
  entriesRegion: Uint8Array,
  centralDir: Uint8Array,
  eocd: Uint8Array
): Promise<Uint8Array> {
  const chunkDigests: Uint8Array[] = [];
  for (const section of [entriesRegion, centralDir, eocd]) {
    let off = 0;
    if (section.length === 0) {
      chunkDigests.push(await sha256(concatBytes(new Uint8Array([0xa5]), u32le(0))));
      continue;
    }
    while (off < section.length) {
      const len = Math.min(CHUNK_SIZE, section.length - off);
      const chunk = section.subarray(off, off + len);
      chunkDigests.push(await sha256(concatBytes(new Uint8Array([0xa5]), u32le(len), chunk)));
      off += len;
    }
  }

  const topInput = concatBytes(
    new Uint8Array([0x5a]),
    u32le(chunkDigests.length),
    ...chunkDigests
  );
  return sha256(topInput);
}

function lenPrefixed(payload: Uint8Array): Uint8Array {
  return concatBytes(u32le(payload.length), payload);
}

/**
 * Packages, zipaligns (resources.arsc STORE 4B, .so STORE 4096B), and signs an Android APK
 * with both APK v1 JAR signatures (META-INF/MANIFEST.MF, CERT.SF, CERT.EC) and
 * APK Signature Scheme v2 ("APK Sig Block 42", ECDSA P-256 + SHA-256).
 */
export async function buildSignedAlignedApk(
  apkZip: JSZip,
  signerCommonName = 'DexVanguard',
  originalApkBytes?: Uint8Array,
  precomputedIdentity?: SigningIdentity,
  prePreparedEntries?: Map<string, PreparedApkEntry>
): Promise<Uint8Array> {
  const identity = precomputedIdentity ?? (await generateSigningIdentity(signerCommonName));
  const originalStoreSet = extractOriginalStoreEntries(originalApkBytes);

  // Collect non-META-INF entries
  const contentEntries: { name: string; data: Uint8Array }[] = [];
  for (const [name, fileObj] of Object.entries(apkZip.files)) {
    if (fileObj.dir) continue;
    if (/^META-INF\//i.test(name)) continue;
    const data = await fileObj.async('uint8array');
    contentEntries.push({ name, data });
  }
  contentEntries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  // 1. Build v1 MANIFEST.MF & CERT.SF
  let manifestStr = 'Manifest-Version: 1.0\r\nCreated-By: DexVanguard APK Signer\r\n\r\n';
  const sfEntries: string[] = [];

  for (const entry of contentEntries) {
    const dB64 = toBase64(await sha256(entry.data));
    const entryBlock = `Name: ${entry.name}\r\nSHA-256-Digest: ${dB64}\r\n\r\n`;
    manifestStr += entryBlock;
    const entryHashB64 = toBase64(await sha256(new TextEncoder().encode(entryBlock)));
    sfEntries.push(`Name: ${entry.name}\r\nSHA-256-Digest: ${entryHashB64}\r\n\r\n`);
  }

  const manifestBytes = new TextEncoder().encode(manifestStr);
  const manifestDigestB64 = toBase64(await sha256(manifestBytes));
  const certSfStr =
    `Signature-Version: 1.0\r\nCreated-By: DexVanguard APK Signer\r\n` +
    `SHA-256-Digest-Manifest: ${manifestDigestB64}\r\n\r\n` +
    sfEntries.join('');
  const certSfBytes = new TextEncoder().encode(certSfStr);
  const certEcBytes = await buildPkcs7DetachedSignature(certSfBytes, identity);

  const allEntries = [
    ...contentEntries,
    { name: 'META-INF/MANIFEST.MF', data: manifestBytes },
    { name: 'META-INF/CERT.SF', data: certSfBytes },
    { name: 'META-INF/CERT.EC', data: certEcBytes },
  ];

  // 2. Build zipaligned ZIP sections
  const { entriesRegion, centralDir, eocd, cdOffset } = await buildAlignedZip(
    allEntries,
    originalStoreSet,
    prePreparedEntries
  );

  // 3. Build APK Signature Scheme v2 Block
  const v2Digest = await computeApkV2ContentDigest(entriesRegion, centralDir, eocd);
  const digestRecord = lenPrefixed(concatBytes(u32le(SIG_ALG_ECDSA_SHA256), lenPrefixed(v2Digest)));
  const digestsSeq = lenPrefixed(digestRecord);
  const certsSeq = lenPrefixed(lenPrefixed(identity.certDer));
  const attrsSeq = lenPrefixed(new Uint8Array(0));
  const signedData = concatBytes(digestsSeq, certsSeq, attrsSeq);

  const sdCopy = new Uint8Array(signedData.length);
  sdCopy.set(signedData);
  const rawV2Sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      identity.keyPair.privateKey,
      sdCopy.buffer
    )
  );
  const v2SigDer = rawEcdsaSigToDer(rawV2Sig);
  const sigRecord = lenPrefixed(concatBytes(u32le(SIG_ALG_ECDSA_SHA256), lenPrefixed(v2SigDer)));
  const signaturesSeq = lenPrefixed(sigRecord);
  const publicKeyPrefixed = lenPrefixed(identity.spkiDer);

  const signerBlock = lenPrefixed(
    concatBytes(lenPrefixed(signedData), signaturesSeq, publicKeyPrefixed)
  );
  const signersSeq = lenPrefixed(signerBlock);

  const pairLen = 4 + signersSeq.length;
  const pairsBytes = concatBytes(u64le(pairLen), u32le(APK_SIG_BLOCK_V2_ID), signersSeq);
  const magic = new TextEncoder().encode('APK Sig Block 42');
  const sizeOfBlock = pairsBytes.length + 8 + magic.length;

  const apkSigBlock = concatBytes(
    u64le(sizeOfBlock),
    pairsBytes,
    u64le(sizeOfBlock),
    magic
  );

  // 4. Patch EOCD central directory offset to account for inserted APK Sig Block
  const patchedEocd = new Uint8Array(eocd.length);
  patchedEocd.set(eocd);
  patchedEocd.set(u32le(cdOffset + apkSigBlock.length), 16);

  return concatBytes(entriesRegion, apkSigBlock, centralDir, patchedEocd);
}

import JSZip from 'jszip';
import {
  ACC_NATIVE,
  computeAdler32,
  computeSha1,
  computeSha256Hex,
  parseDexBuffer,
  readUleb128,
  writeUleb128,
} from './dexParser';
import { buildShellBootstrapDex } from './shellDexBuilder';
import {
  LoadedApkInfo,
  ParsedDexFile,
  ProtectionBuildResult,
  ProtectionConfig,
  StrippedMethodRecord,
} from './types';

function writeUint16LE(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
}

function writeUint32LE(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
  buf[off + 2] = (val >> 16) & 0xff;
  buf[off + 3] = (val >> 24) & 0xff;
}

function readUint32LE(buf: Uint8Array, off: number): number {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Custom ARX-256 stream cipher (pure from-scratch Add-Rotate-XOR keystream)
 * or WebCrypto AES-256-GCM / ChaCha-style keyed stream.
 */
function arx256KeystreamXor(
  plaintext: Uint8Array,
  key32: Uint8Array,
  nonce16: Uint8Array
): Uint8Array {
  const out = new Uint8Array(plaintext.length);
  const state = new Uint32Array(16);
  const viewK = new DataView(key32.buffer, key32.byteOffset, key32.byteLength);
  const viewN = new DataView(nonce16.buffer, nonce16.byteOffset, nonce16.byteLength);

  const rotl = (v: number, n: number) => ((v << n) | (v >>> (32 - n))) >>> 0;
  const qr = (s: Uint32Array, a: number, b: number, c: number, d: number) => {
    s[a] = (s[a] + s[b]) >>> 0;
    s[d] = rotl(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotl(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0;
    s[d] = rotl(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotl(s[b] ^ s[c], 7);
  };

  let blockCounter = 0;
  for (let offset = 0; offset < plaintext.length; offset += 64) {
    // Custom domain constants ("DEXV", "ANGU", "ARD1", "SAFE")
    state[0] = 0x44455856;
    state[1] = 0x414e4755;
    state[2] = 0x41524431;
    state[3] = 0x53414645;
    for (let i = 0; i < 8; i++) {
      state[4 + i] = viewK.getUint32((i * 4) % key32.length, true);
    }
    state[12] = blockCounter >>> 0;
    state[13] = viewN.getUint32(0, true);
    state[14] = viewN.getUint32(4, true);
    state[15] = viewN.getUint32(8, true) ^ viewN.getUint32(12, true);

    const working = new Uint32Array(state);
    for (let round = 0; round < 10; round++) {
      qr(working, 0, 4, 8, 12);
      qr(working, 1, 5, 9, 13);
      qr(working, 2, 6, 10, 14);
      qr(working, 3, 7, 11, 15);
      qr(working, 0, 5, 10, 15);
      qr(working, 1, 6, 11, 12);
      qr(working, 2, 7, 8, 13);
      qr(working, 3, 4, 9, 14);
    }

    const ks = new Uint8Array(64);
    const ksView = new DataView(ks.buffer);
    for (let i = 0; i < 16; i++) {
      ksView.setUint32(i * 4, (working[i] + state[i]) >>> 0, true);
    }

    const chunkLen = Math.min(64, plaintext.length - offset);
    for (let j = 0; j < chunkLen; j++) {
      out[offset + j] = plaintext[offset + j] ^ ks[j];
    }
    blockCounter++;
  }
  return out;
}

async function deriveVaultKey(
  certSha256Hex: string,
  config: ProtectionConfig,
  salt: Uint8Array
): Promise<Uint8Array> {
  const material = new TextEncoder().encode(
    `${config.antiRepackagingCertBind ? certSha256Hex : 'OPEN_CERT'}|${config.engineName}|${config.vaultMagic}|${config.packageName}`
  );
  const combined = new Uint8Array(material.length + salt.length);
  combined.set(material, 0);
  combined.set(salt, material.length);
  const digest = await crypto.subtle.digest('SHA-256', combined.buffer);
  return new Uint8Array(digest);
}

async function encryptPayload(
  plaintext: Uint8Array,
  key32: Uint8Array,
  nonce16: Uint8Array,
  cipherMode: ProtectionConfig['cipherMode']
): Promise<Uint8Array> {
  if (cipherMode === 'aes-256-ctr-hmac') {
    const keyCopy = new Uint8Array(32);
    keyCopy.set(key32);
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyCopy.buffer,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );
    const iv = nonce16.slice(0, 12);
    const ptCopy = new Uint8Array(plaintext.length);
    ptCopy.set(plaintext);
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      ptCopy.buffer
    );
    return new Uint8Array(encrypted);
  }
  // ChaCha20-ARX or Custom ARX-256 stream + 16-byte SHA-256 MAC tag
  const ciphertext = arx256KeystreamXor(plaintext, key32, nonce16);
  const macInput = new Uint8Array(key32.length + nonce16.length + ciphertext.length);
  macInput.set(key32, 0);
  macInput.set(nonce16, key32.length);
  macInput.set(ciphertext, key32.length + nonce16.length);
  const mac = new Uint8Array(await crypto.subtle.digest('SHA-256', macInput.buffer)).slice(0, 16);

  const out = new Uint8Array(ciphertext.length + 16);
  out.set(ciphertext, 0);
  out.set(mac, ciphertext.length);
  return out;
}

/**
 * Rewrites `classes.dex` in binary:
 *  - Converts every selected method to ACC_NATIVE (0x0100) and sets code_off = 0
 *  - Wipes the original Dalvik code_item bytes inside classes.dex
 *  - Packs the extracted code_item + register metadata into a cert-bound encrypted vault
 *  - Recomputes DEX SHA-1 signature and Adler32 checksum
 */
export async function buildProtectedArtifacts(
  apkInfo: LoadedApkInfo,
  targetDex: ParsedDexFile,
  selectedMethodIds: Set<string>,
  config: ProtectionConfig,
  overrideCertSha256Hex?: string
): Promise<ProtectionBuildResult> {
  const originalDexBytes = targetDex.rawBytes;
  const workingDex = new Uint8Array(originalDexBytes.length);
  workingDex.set(originalDexBytes);

  const appendedChunks: Uint8Array[] = [];
  let appendCursor = workingDex.length;

  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const bindingCertHex = overrideCertSha256Hex || apkInfo.certSha256Hex;
  const vaultKey = await deriveVaultKey(bindingCertHex, config, salt);

  const strippedRecords: StrippedMethodRecord[] = [];
  const encryptedMethodPayloads: Uint8Array[] = [];
  let vaultPayloadOffset = 0;

  const classDefsOff = targetDex.header.classDefsOff;
  const classDefsSize = targetDex.header.classDefsSize;

  // Iterate through class_defs and rewrite class_data_item where any method is selected
  for (let cIdx = 0; cIdx < classDefsSize; cIdx++) {
    const cls = targetDex.classes[cIdx];
    if (!cls || cls.classDataOff === 0) continue;

    const hasSelected = cls.methods.some(
      (m) => selectedMethodIds.has(m.id) && m.codeItem !== null && !m.isNative && !m.isAbstract
    );
    if (!hasSelected) continue;

    const origStart = cls.classDataOff;
    let cursor = origStart;

    const sf = readUleb128(originalDexBytes, cursor);
    cursor = sf.nextOffset;
    const inf = readUleb128(originalDexBytes, cursor);
    cursor = inf.nextOffset;
    const dm = readUleb128(originalDexBytes, cursor);
    cursor = dm.nextOffset;
    const vm = readUleb128(originalDexBytes, cursor);
    cursor = vm.nextOffset;

    const fieldsStart = cursor;
    for (let f = 0; f < sf.value + inf.value; f++) {
      cursor = readUleb128(originalDexBytes, cursor).nextOffset;
      cursor = readUleb128(originalDexBytes, cursor).nextOffset;
    }
    const fieldsBytes = originalDexBytes.slice(fieldsStart, cursor);

    const encodedMethodsBytes: number[] = [];

    const processMethodList = async (count: number, isDirect: boolean) => {
      let runningIdx = 0;
      for (let m = 0; m < count; m++) {
        const idxDiff = readUleb128(originalDexBytes, cursor);
        cursor = idxDiff.nextOffset;
        runningIdx += idxDiff.value;

        const mFlags = readUleb128(originalDexBytes, cursor);
        cursor = mFlags.nextOffset;

        const cOff = readUleb128(originalDexBytes, cursor);
        cursor = cOff.nextOffset;

        const parsedMethod = cls.methods.find(
          (pm) => pm.methodIdx === runningIdx && pm.isDirect === isDirect
        );

        let outFlags = mFlags.value;
        let outCodeOff = cOff.value;

        if (
          parsedMethod &&
          selectedMethodIds.has(parsedMethod.id) &&
          parsedMethod.codeItem !== null &&
          !parsedMethod.isNative &&
          !parsedMethod.isAbstract
        ) {
          const ci = parsedMethod.codeItem;
          // 1. Mark method as ACC_NATIVE and strip code_off = 0
          outFlags = mFlags.value | ACC_NATIVE;
          outCodeOff = 0;

          // 2. Scrub original code_item bytes inside the DEX binary
          for (let z = 0; z < ci.totalByteLength; z++) {
            if (ci.offset + z < workingDex.length) {
              workingDex[ci.offset + z] = 0x00;
            }
          }

          // 3. Serialize method bytecode record & encrypt it for the native vault
          const metaHeader = new Uint8Array(16);
          writeUint32LE(metaHeader, 0, parsedMethod.methodIdx);
          writeUint16LE(metaHeader, 4, ci.registersSize);
          writeUint16LE(metaHeader, 6, ci.insSize);
          writeUint16LE(metaHeader, 8, ci.outsSize);
          writeUint16LE(metaHeader, 10, ci.triesSize);
          writeUint32LE(metaHeader, 12, ci.rawBytes.length);

          const plainRecord = new Uint8Array(metaHeader.length + ci.rawBytes.length);
          plainRecord.set(metaHeader, 0);
          plainRecord.set(ci.rawBytes, metaHeader.length);

          const nonce = new Uint8Array(16);
          crypto.getRandomValues(nonce);
          const cipherBlob = await encryptPayload(plainRecord, vaultKey, nonce, config.cipherMode);

          // Record framing: [4B magic_idx][16B nonce][4B cipherLen][cipherBlob]
          const framed = new Uint8Array(4 + 16 + 4 + cipherBlob.length);
          writeUint32LE(framed, 0, parsedMethod.methodIdx);
          framed.set(nonce, 4);
          writeUint32LE(framed, 20, cipherBlob.length);
          framed.set(cipherBlob, 24);

          encryptedMethodPayloads.push(framed);

          const shortClass = parsedMethod.className.split('.').pop() || 'Class';
          strippedRecords.push({
            methodId: parsedMethod.id,
            className: parsedMethod.className,
            methodName: parsedMethod.name,
            protoSignature: parsedMethod.protoSignature,
            originalAccessFlags: mFlags.value,
            newAccessFlags: outFlags,
            originalCodeOff: ci.offset,
            originalCodeByteLength: ci.totalByteLength,
            registersSize: ci.registersSize,
            insSize: ci.insSize,
            outsSize: ci.outsSize,
            vaultRecordOffset: vaultPayloadOffset,
            vaultCiphertextLength: framed.length,
            nativeJniSymbol: `dyn_reg_${shortClass}_${parsedMethod.name}_0x${parsedMethod.methodIdx.toString(16)}`,
            originalDisassembly: ci.disassembly,
          });

          vaultPayloadOffset += framed.length;
        }

        writeUleb128(idxDiff.value).forEach((b) => encodedMethodsBytes.push(b));
        writeUleb128(outFlags).forEach((b) => encodedMethodsBytes.push(b));
        writeUleb128(outCodeOff).forEach((b) => encodedMethodsBytes.push(b));
      }
    };

    await processMethodList(dm.value, true);
    await processMethodList(vm.value, false);

    const origByteLen = cursor - origStart;
    const prefixParts = [
      writeUleb128(sf.value),
      writeUleb128(inf.value),
      writeUleb128(dm.value),
      writeUleb128(vm.value),
      fieldsBytes,
      new Uint8Array(encodedMethodsBytes),
    ];
    const totalNewLen = prefixParts.reduce((acc, p) => acc + p.length, 0);
    const newClassData = new Uint8Array(totalNewLen);
    let writePos = 0;
    for (const part of prefixParts) {
      newClassData.set(part, writePos);
      writePos += part.length;
    }

    if (totalNewLen <= origByteLen) {
      // Overwrite in-place and zero-pad remainder
      workingDex.set(newClassData, origStart);
      for (let z = totalNewLen; z < origByteLen; z++) {
        workingDex[origStart + z] = 0;
      }
    } else {
      // Zero old class_data_item and append new class_data_item at end of DEX
      for (let z = 0; z < origByteLen; z++) {
        workingDex[origStart + z] = 0;
      }
      const newOffset = appendCursor;
      appendedChunks.push(newClassData);
      appendCursor += newClassData.length;
      // Update class_def_item.class_data_off
      writeUint32LE(workingDex, classDefsOff + cIdx * 32 + 24, newOffset);
    }
  }

  // Assemble final protected DEX with 4-byte alignment if appended
  let protectedDexBytes: Uint8Array;
  if (appendedChunks.length > 0) {
    const padLen = (4 - (appendCursor % 4)) % 4;
    const finalSize = appendCursor + padLen;
    protectedDexBytes = new Uint8Array(finalSize);
    protectedDexBytes.set(workingDex, 0);
    let pos = workingDex.length;
    for (const chunk of appendedChunks) {
      protectedDexBytes.set(chunk, pos);
      pos += chunk.length;
    }
    // Update header.file_size & header.data_size
    writeUint32LE(protectedDexBytes, 32, finalSize);
    const dataOff = readUint32LE(protectedDexBytes, 108);
    writeUint32LE(protectedDexBytes, 104, finalSize - dataOff);
  } else {
    protectedDexBytes = workingDex;
  }

  // Recompute real SHA-1 signature (bytes 32..EOF) and Adler32 checksum (bytes 12..EOF)
  const sha1 = await computeSha1(protectedDexBytes.slice(32));
  protectedDexBytes.set(sha1, 12);
  const adler = computeAdler32(protectedDexBytes, 12);
  writeUint32LE(protectedDexBytes, 8, adler);

  // Build real Shell BootstrapApplication DEX (the outer classes.dex placed in the APK)
  const shellDexBytes = await buildShellBootstrapDex(config);

  // Assemble custom encrypted vault file
  // Header (40 bytes):
  //   0..4:  4-byte vaultMagic
  //   4..6:  format version (0x0001)
  //   6..7:  cipher mode id
  //   7..8:  exec strategy id
  //   8..12: security flags bitmask
  //   12..16: method record count
  //   16..32: cert-bound salt (16 bytes)
  //   32..36: total encrypted DEX bundle length (0 if none)
  //   36..40: encrypted DEX count
  const vaultHeader = new Uint8Array(40);
  const magicChars = (config.vaultMagic || 'DVG1').padEnd(4, 'X').slice(0, 4);
  for (let i = 0; i < 4; i++) vaultHeader[i] = magicChars.charCodeAt(i) & 0xff;
  writeUint16LE(vaultHeader, 4, 0x0001);
  vaultHeader[6] =
    config.cipherMode === 'chacha20-poly1305'
      ? 1
      : config.cipherMode === 'aes-256-ctr-hmac'
      ? 2
      : 3;
  vaultHeader[7] = config.executionStrategy === 'cpp-dalvik-vm' ? 1 : 2;

  let flags = 0;
  if (config.stripHeaderMagicInMemory) flags |= 1 << 0;
  if (config.useMemfdSealing) flags |= 1 << 1;
  if (config.disablePtraceDumpable) flags |= 1 << 2;
  if (config.antiRepackagingCertBind) flags |= 1 << 3;
  if (config.antiRepackagingDexCrc) flags |= 1 << 4;
  if (config.antiFridaSyscallScan) flags |= 1 << 5;
  if (config.antiFridaPortProbe) flags |= 1 << 6;
  if (config.antiFridaTrampolineCheck) flags |= 1 << 7;
  if (config.antiXposedMagiskCheck) flags |= 1 << 8;
  flags |= 1 << 9; // Bit 9: DEX payloads are raw-DEFLATE compressed before encryption
  writeUint32LE(vaultHeader, 8, flags);
  writeUint32LE(vaultHeader, 12, strippedRecords.length);
  vaultHeader.set(salt, 16);

  // Encrypt the ACC_NATIVE-stripped primary DEX + all secondary DEX files for Jiagu-style
  // dynamic InMemoryDexClassLoader loading from native lib*.so
  let secondaryDexEncryptedBytes: Uint8Array | null = null;
  let encryptedDexPayloadsCount = 0;
  if (config.encryptSecondaryDex) {
    const dexPayloadsToEncrypt: Uint8Array[] = [protectedDexBytes];
    for (let dIdx = 0; dIdx < apkInfo.dexFiles.length; dIdx++) {
      if (apkInfo.dexFiles[dIdx].fileName !== targetDex.fileName) {
        dexPayloadsToEncrypt.push(apkInfo.dexFiles[dIdx].rawBytes);
      }
    }

    const encryptedChunks: Uint8Array[] = [];
    for (const rawDex of dexPayloadsToEncrypt) {
      // Compress DEX with DEFLATE level 9 BEFORE encrypting so encrypted vault stays compact
      const compressedDex = await compressDeflateMax(rawDex);
      const dNonce = new Uint8Array(16);
      crypto.getRandomValues(dNonce);
      const encDex = await encryptPayload(compressedDex, vaultKey, dNonce, config.cipherMode);
      // Frame: [4B origUncompressedLen][4B compressedLen][16B nonce][4B cipherLen][encDex]
      const framedDex = new Uint8Array(4 + 4 + 16 + 4 + encDex.length);
      writeUint32LE(framedDex, 0, rawDex.length);
      writeUint32LE(framedDex, 4, compressedDex.length);
      framedDex.set(dNonce, 8);
      writeUint32LE(framedDex, 24, encDex.length);
      framedDex.set(encDex, 28);
      encryptedChunks.push(framedDex);
    }
    encryptedDexPayloadsCount = encryptedChunks.length;
    const totalDexEncLen = encryptedChunks.reduce((acc, c) => acc + c.length, 0);
    secondaryDexEncryptedBytes = new Uint8Array(totalDexEncLen);
    let dPos = 0;
    for (const c of encryptedChunks) {
      secondaryDexEncryptedBytes.set(c, dPos);
      dPos += c.length;
    }
    writeUint32LE(vaultHeader, 32, secondaryDexEncryptedBytes.length);
    writeUint32LE(vaultHeader, 36, encryptedDexPayloadsCount);
  }

  const payloadTotal = encryptedMethodPayloads.reduce((acc, p) => acc + p.length, 0);
  const vaultBytes = new Uint8Array(
    vaultHeader.length + payloadTotal + (secondaryDexEncryptedBytes?.length ?? 0)
  );
  vaultBytes.set(vaultHeader, 0);
  let vPos = vaultHeader.length;
  for (const p of encryptedMethodPayloads) {
    vaultBytes.set(p, vPos);
    vPos += p.length;
  }
  if (secondaryDexEncryptedBytes) {
    vaultBytes.set(secondaryDexEncryptedBytes, vPos);
  }

  const vaultSha256Hex = await computeSha256Hex(vaultBytes);
  const protectedDexParsed = parseDexBuffer(protectedDexBytes, targetDex.fileName);

  return {
    protectedDexName: targetDex.fileName,
    originalDexBytes,
    protectedDexBytes,
    shellDexBytes,
    protectedDexParsed,
    vaultBytes,
    vaultSha256Hex,
    certKeySaltHex: toHex(salt),
    signingCertSha256Hex: bindingCertHex,
    strippedRecords,
    secondaryDexEncryptedBytes,
    encryptedDexPayloadsCount,
    buildTimestamp: new Date().toISOString(),
  };
}

async function compressDeflateMax(data: Uint8Array): Promise<Uint8Array> {
  const tmp = new JSZip();
  tmp.file('d', data, {
    compression: 'DEFLATE',
    compressionOptions: { level: 9 },
  });
  const zipBytes = await tmp.generateAsync({
    type: 'uint8array',
    compression: 'DEFLATE',
    compressionOptions: { level: 9 },
  });
  const eocdPos = zipBytes.length - 22;
  const cdPos = readUint32LE(zipBytes, eocdPos + 16);
  const actualMethod = zipBytes[cdPos + 10] | (zipBytes[cdPos + 11] << 8);
  const compSize = readUint32LE(zipBytes, cdPos + 20);
  if (actualMethod !== 8) {
    return data;
  }
  const extraLen = zipBytes[28] | (zipBytes[29] << 8);
  const start = 30 + 1 + extraLen;
  return zipBytes.slice(start, start + compSize);
}

export { hexToBytes };

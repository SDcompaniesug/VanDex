import {
  ACC_NATIVE,
  computeAdler32,
  computeSha1,
  readUleb128,
  writeUleb128,
} from './dexParser';
import {
  LoadedApkInfo,
  ParsedDexFile,
  ProtectionBuildResult,
  ProtectionConfig,
  StrippedMethodRecord,
} from './types';

function writeUint32LE(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
  buf[off + 2] = (val >> 16) & 0xff;
  buf[off + 3] = (val >> 24) & 0xff;
}

function readUint32LE(buf: Uint8Array, off: number): number {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

/**
 * Guards essential Android framework and startup methods from being replaced with
 * minimal scalar native stubs (which do not forward arbitrary invoke-* calls).
 */
export function isEssentialStartupMethod(
  className: string,
  methodName: string,
  superClassName?: string
): boolean {
  if (methodName === '<init>' || methodName === '<clinit>') return true;
  if (methodName === 'attachBaseContext') return true;
  if (
    /^(android|androidx|kotlin|kotlinx|dalvik|java|javax|sun|org\.apache|com\.google\.android\.material)\./.test(
      className
    )
  ) {
    return true;
  }
  if (
    methodName === 'onCreate' &&
    superClassName &&
    /(Application|ContentProvider|Service|BroadcastReceiver);?$/.test(superClassName)
  ) {
    return true;
  }
  return false;
}

/**
 * Protects selected methods strictly through native protected methods embedded in lib<name>.so:
 *  - Leaves all original classes*.dex unencrypted so Android's PathClassLoader loads them normally.
 *  - Converts each selected non-startup method to ACC_NATIVE (0x0100), code_off = 0, and wipes its
 *    original code_item bytes in classes.dex.
 *  - Embeds the raw code_item bytecode records directly inside lib<name>.so (.rodata) to be
 *    registered via JNI RegisterNatives on JNI_OnLoad.
 */
export async function buildProtectedArtifacts(
  apkInfo: LoadedApkInfo,
  targetDex: ParsedDexFile,
  selectedMethodIds: Set<string>,
  _config: ProtectionConfig,
  signingCertSha256Hex: string
): Promise<ProtectionBuildResult> {
  const originalDexBytes = targetDex.rawBytes;
  const workingDex = new Uint8Array(originalDexBytes.length);
  workingDex.set(originalDexBytes);

  const appendedChunks: Uint8Array[] = [];
  let appendCursor = workingDex.length;

  const strippedRecords: StrippedMethodRecord[] = [];
  let nativeRodataCursor = 0;

  if (selectedMethodIds.size > 0) {
    const classDefsOff = targetDex.header.classDefsOff;
    const classDefsSize = targetDex.header.classDefsSize;

    for (let cIdx = 0; cIdx < classDefsSize; cIdx++) {
      const cls = targetDex.classes[cIdx];
      if (!cls || cls.classDataOff === 0) continue;

      const hasSelected = cls.methods.some(
        (m) =>
          selectedMethodIds.has(m.id) &&
          m.codeItem !== null &&
          !m.isNative &&
          !m.isAbstract &&
          !isEssentialStartupMethod(m.className, m.name, cls.superClass)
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

      const processMethodList = (count: number, isDirect: boolean) => {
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
            !parsedMethod.isAbstract &&
            !isEssentialStartupMethod(parsedMethod.className, parsedMethod.name, cls.superClass)
          ) {
            const ci = parsedMethod.codeItem;
            // Mark method as ACC_NATIVE and zero code_off
            outFlags = mFlags.value | ACC_NATIVE;
            outCodeOff = 0;

            // Scrub original code_item bytes inside classes.dex
            for (let z = 0; z < ci.totalByteLength; z++) {
              if (ci.offset + z < workingDex.length) {
                workingDex[ci.offset + z] = 0x00;
              }
            }

            const rawCodeItemCopy = new Uint8Array(ci.rawBytes.length);
            rawCodeItemCopy.set(ci.rawBytes);
            const paddedLen = (rawCodeItemCopy.length + 3) & ~3;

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
              nativeRodataOffset: nativeRodataCursor,
              rawCodeItemBytes: rawCodeItemCopy,
              nativeJniSymbol: `dyn_reg_${shortClass}_${parsedMethod.name}_0x${parsedMethod.methodIdx.toString(16)}`,
              originalDisassembly: ci.disassembly,
            });

            nativeRodataCursor += paddedLen;
          }

          writeUleb128(idxDiff.value).forEach((b) => encodedMethodsBytes.push(b));
          writeUleb128(outFlags).forEach((b) => encodedMethodsBytes.push(b));
          writeUleb128(outCodeOff).forEach((b) => encodedMethodsBytes.push(b));
        }
      };

      processMethodList(dm.value, true);
      processMethodList(vm.value, false);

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
        workingDex.set(newClassData, origStart);
        for (let z = totalNewLen; z < origByteLen; z++) {
          workingDex[origStart + z] = 0;
        }
      } else {
        for (let z = 0; z < origByteLen; z++) {
          workingDex[origStart + z] = 0;
        }
        const newOffset = appendCursor;
        appendedChunks.push(newClassData);
        appendCursor += newClassData.length;
        writeUint32LE(workingDex, classDefsOff + cIdx * 32 + 24, newOffset);
      }
    }
  }

  // Reassemble protected DEX (4-byte aligned if appended)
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

  const { parseDexBuffer } = await import('./dexParser');
  const protectedDexParsed = parseDexBuffer(protectedDexBytes, targetDex.fileName);

  void apkInfo;
  return {
    protectedDexName: targetDex.fileName,
    originalDexBytes,
    protectedDexBytes,
    protectedDexParsed,
    signingCertSha256Hex,
    integrityEntries: [],
    strippedRecords,
    buildTimestamp: new Date().toISOString(),
  };
}

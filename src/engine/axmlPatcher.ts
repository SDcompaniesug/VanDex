function u16le(buf: Uint8Array, off: number): number {
  return buf[off] | (buf[off + 1] << 8);
}

function u32le(buf: Uint8Array, off: number): number {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function writeU16le(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
}

function writeU32le(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
  buf[off + 2] = (val >> 16) & 0xff;
  buf[off + 3] = (val >> 24) & 0xff;
}

interface ParsedStringPool {
  chunkStart: number;
  chunkSize: number;
  headerSize: number;
  stringCount: number;
  styleCount: number;
  flags: number;
  isUtf8: boolean;
  stringsStart: number;
  stylesStart: number;
  strings: string[];
  rawStyleOffsetsBytes: Uint8Array;
  rawStylesBytes: Uint8Array;
}

function readLengthPrefixedUtf8(buf: Uint8Array, off: number): { str: string } {
  let pos = off;
  // charLen (1 or 2 bytes)
  const c0 = buf[pos++];
  if (c0 & 0x80) pos++;
  // byteLen (1 or 2 bytes)
  let bLen = buf[pos++];
  if (bLen & 0x80) {
    bLen = ((bLen & 0x7f) << 8) | buf[pos++];
  }
  const str = new TextDecoder('utf-8', { fatal: false }).decode(buf.subarray(pos, pos + bLen));
  return { str };
}

function readLengthPrefixedUtf16(buf: Uint8Array, off: number): { str: string } {
  let pos = off;
  let cLen = u16le(buf, pos);
  pos += 2;
  if (cLen & 0x8000) {
    cLen = ((cLen & 0x7fff) << 16) | u16le(buf, pos);
    pos += 2;
  }
  const chars: number[] = [];
  for (let i = 0; i < cLen && pos + 1 < buf.length; i++) {
    chars.push(u16le(buf, pos));
    pos += 2;
  }
  return { str: String.fromCharCode(...chars) };
}

function encodePoolString(str: string, isUtf8: boolean): Uint8Array {
  if (isUtf8) {
    const utf8 = new TextEncoder().encode(str);
    const lenBytes: number[] = [];
    const cLen = str.length;
    if (cLen >= 0x80) {
      lenBytes.push(((cLen >> 8) & 0x7f) | 0x80, cLen & 0xff);
    } else {
      lenBytes.push(cLen);
    }
    const bLen = utf8.length;
    if (bLen >= 0x80) {
      lenBytes.push(((bLen >> 8) & 0x7f) | 0x80, bLen & 0xff);
    } else {
      lenBytes.push(bLen);
    }
    const out = new Uint8Array(lenBytes.length + utf8.length + 1);
    out.set(lenBytes, 0);
    out.set(utf8, lenBytes.length);
    out[out.length - 1] = 0;
    return out;
  }

  const lenWords: number[] = [];
  const cLen = str.length;
  if (cLen >= 0x8000) {
    lenWords.push(((cLen >> 16) & 0x7fff) | 0x8000, cLen & 0xffff);
  } else {
    lenWords.push(cLen);
  }
  const out = new Uint8Array((lenWords.length + cLen + 1) * 2);
  let p = 0;
  for (const w of lenWords) {
    writeU16le(out, p, w);
    p += 2;
  }
  for (let i = 0; i < cLen; i++) {
    writeU16le(out, p, str.charCodeAt(i));
    p += 2;
  }
  writeU16le(out, p, 0);
  return out;
}

function parseStringPool(buf: Uint8Array, chunkStart: number): ParsedStringPool | null {
  if (chunkStart + 28 > buf.length) return null;
  if (u16le(buf, chunkStart) !== 0x0001) return null;
  const headerSize = u16le(buf, chunkStart + 2);
  const chunkSize = u32le(buf, chunkStart + 4);
  const stringCount = u32le(buf, chunkStart + 8);
  const styleCount = u32le(buf, chunkStart + 12);
  const flags = u32le(buf, chunkStart + 16);
  const isUtf8 = (flags & 0x00000100) !== 0;
  const stringsStart = u32le(buf, chunkStart + 20);
  const stylesStart = u32le(buf, chunkStart + 24);

  const absStringsStart = chunkStart + stringsStart;
  const strings: string[] = [];
  const offTableBase = chunkStart + headerSize;
  for (let i = 0; i < stringCount; i++) {
    const rel = u32le(buf, offTableBase + i * 4);
    const abs = absStringsStart + rel;
    if (abs >= chunkStart + chunkSize) {
      strings.push('');
      continue;
    }
    strings.push(
      isUtf8 ? readLengthPrefixedUtf8(buf, abs).str : readLengthPrefixedUtf16(buf, abs).str
    );
  }

  let rawStyleOffsetsBytes = new Uint8Array(0);
  if (styleCount > 0) {
    const styleOffStart = offTableBase + stringCount * 4;
    const styleOffEnd = styleOffStart + styleCount * 4;
    if (styleOffEnd <= chunkStart + chunkSize) {
      rawStyleOffsetsBytes = buf.slice(styleOffStart, styleOffEnd);
    }
  }

  let rawStylesBytes = new Uint8Array(0);
  if (styleCount > 0 && stylesStart > 0 && chunkStart + stylesStart < chunkStart + chunkSize) {
    rawStylesBytes = buf.slice(chunkStart + stylesStart, chunkStart + chunkSize);
  }

  return {
    chunkStart,
    chunkSize,
    headerSize,
    stringCount,
    styleCount,
    flags,
    isUtf8,
    stringsStart,
    stylesStart,
    strings,
    rawStyleOffsetsBytes,
    rawStylesBytes,
  };
}

function rebuildStringPool(
  pool: ParsedStringPool,
  newStrings: string[],
  stylesOverrideBytes?: Uint8Array
): Uint8Array {
  const offsets: number[] = [];
  const dataParts: Uint8Array[] = [];
  let dataLen = 0;
  for (const s of newStrings) {
    offsets.push(dataLen);
    const enc = encodePoolString(s, pool.isUtf8);
    dataParts.push(enc);
    dataLen += enc.length;
  }
  const padLen = (4 - (dataLen % 4)) % 4;
  const paddedStringsLen = dataLen + padLen;

  const rawStyles = stylesOverrideBytes ?? pool.rawStylesBytes;
  const headerSize = 28;
  const offsetsTableBytes = (newStrings.length + pool.styleCount) * 4;
  const stringsStart = headerSize + offsetsTableBytes;
  const stylesStart = pool.styleCount > 0 && pool.stylesStart > 0 ? stringsStart + paddedStringsLen : 0;
  const totalChunkSize = stringsStart + paddedStringsLen + rawStyles.length;

  const out = new Uint8Array(totalChunkSize);
  writeU16le(out, 0, 0x0001);
  writeU16le(out, 2, headerSize);
  writeU32le(out, 4, totalChunkSize);
  writeU32le(out, 8, newStrings.length);
  writeU32le(out, 12, pool.styleCount);
  writeU32le(out, 16, pool.flags);
  writeU32le(out, 20, stringsStart);
  writeU32le(out, 24, stylesStart);

  for (let i = 0; i < newStrings.length; i++) {
    writeU32le(out, headerSize + i * 4, offsets[i]);
  }
  if (pool.styleCount > 0 && pool.rawStyleOffsetsBytes.length > 0) {
    out.set(pool.rawStyleOffsetsBytes, headerSize + newStrings.length * 4);
  }

  let cursor = stringsStart;
  for (const part of dataParts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  if (rawStyles.length > 0 && stylesStart > 0) {
    out.set(rawStyles, stylesStart);
  }
  return out;
}

export interface AxmlMetadata {
  packageName: string | null;
  applicationClassName: string | null;
  extractNativeLibs: boolean | null;
  isValidAxml: boolean;
}

export function inspectBinaryAxml(axml: Uint8Array): AxmlMetadata {
  if (axml.length < 16 || u16le(axml, 0) !== 0x0003) {
    return {
      packageName: null,
      applicationClassName: null,
      extractNativeLibs: null,
      isValidAxml: false,
    };
  }
  const pool = parseStringPool(axml, u16le(axml, 2));
  if (!pool) {
    return {
      packageName: null,
      applicationClassName: null,
      extractNativeLibs: null,
      isValidAxml: false,
    };
  }

  let pos = pool.chunkStart + pool.chunkSize;
  let packageName: string | null = null;
  let applicationClassName: string | null = null;
  let extractNativeLibs: boolean | null = null;

  while (pos + 8 <= axml.length) {
    const cType = u16le(axml, pos);
    const cSize = u32le(axml, pos + 4);
    if (cSize < 8 || pos + cSize > axml.length) break;

    if (cType === 0x0102 && pos + 36 <= axml.length) {
      const tagNameIdx = u32le(axml, pos + 20);
      const tagName = pool.strings[tagNameIdx] ?? '';
      const attrStart = u16le(axml, pos + 24);
      const attrSize = u16le(axml, pos + 26);
      const attrCount = u16le(axml, pos + 28);

      if (tagName === 'manifest' || tagName === 'application') {
        for (let a = 0; a < attrCount; a++) {
          const aOff = pos + 16 + attrStart + a * attrSize;
          if (aOff + 20 > pos + cSize) break;
          const aNameIdx = u32le(axml, aOff + 4);
          const aName = pool.strings[aNameIdx] ?? '';
          const dataType = axml[aOff + 15];
          const dataVal = u32le(axml, aOff + 16);
          if (tagName === 'manifest' && aName === 'package' && dataType === 0x03) {
            packageName = pool.strings[dataVal] ?? null;
          }
          if (tagName === 'application' && aName === 'name' && dataType === 0x03) {
            applicationClassName = pool.strings[dataVal] ?? null;
          }
          if (tagName === 'application' && aName === 'extractNativeLibs' && dataType === 0x12) {
            extractNativeLibs = dataVal !== 0;
          }
        }
      }
    }
    pos += cSize;
  }

  if (applicationClassName && applicationClassName.startsWith('.') && packageName) {
    applicationClassName = `${packageName}${applicationClassName}`;
  }

  return { packageName, applicationClassName, extractNativeLibs, isValidAxml: true };
}

function concatAxmlChunks(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

/**
 * Safely patches compiled binary AXML AndroidManifest.xml so:
 *  1. `<application android:name>` points to `bootstrapClassName` (inserting `name` into
 *     ResourceMap if absent).
 *  2. Removes `android:appComponentFactory` (`0x0101057a`) so AndroidX `CoreComponentFactory`
 *     does not load before the DEX unpacker runs.
 *  3. Registers `<activity android:name="${crashActivityClassName}" android:exported="false" android:process=":vg_crash" />`
 *     inside `<application>` when `crashActivityClassName` is supplied.
 */
export function patchBinaryAxmlApplication(
  axml: Uint8Array,
  bootstrapClassName: string,
  crashActivityClassName?: string
): Uint8Array {
  if (axml.length < 16 || u16le(axml, 0) !== 0x0003) {
    return axml;
  }
  const xmlHeaderSize = u16le(axml, 2);
  const pool = parseStringPool(axml, xmlHeaderSize);
  if (!pool) return axml;

  const chunks: { type: number; bytes: Uint8Array }[] = [];
  let pos = pool.chunkStart + pool.chunkSize;
  let resMapChunkIdx = -1;
  let resMapIds: number[] = [];
  let androidNsIdx = -1;
  let hasAppTag = false;

  while (pos + 8 <= axml.length) {
    const cType = u16le(axml, pos);
    const cSize = u32le(axml, pos + 4);
    if (cSize < 8 || pos + cSize > axml.length) break;

    const bytes = axml.slice(pos, pos + cSize);
    if (cType === 0x0180 && resMapChunkIdx === -1) {
      resMapChunkIdx = chunks.length;
      const count = Math.floor((cSize - 8) / 4);
      resMapIds = [];
      for (let i = 0; i < count; i++) {
        resMapIds.push(u32le(bytes, 8 + i * 4));
      }
    } else if (cType === 0x0100 && androidNsIdx === -1 && bytes.length >= 24) {
      const uriIdx = u32le(bytes, 20);
      if (pool.strings[uriIdx] === 'http://schemas.android.com/apk/res/android') {
        androidNsIdx = uriIdx;
      }
    } else if (cType === 0x0102 && bytes.length >= 36) {
      const tagNameIdx = u32le(bytes, 20);
      if (pool.strings[tagNameIdx] === 'application') {
        hasAppTag = true;
      }
    }
    chunks.push({ type: cType, bytes });
    pos += cSize;
  }

  if (!hasAppTag) return axml;

  // Determine which android:attr IDs must be mapped in ResMap
  const requiredAttrs: { id: number; name: string }[] = [
    { id: 0x01010003, name: 'name' },
  ];
  if (crashActivityClassName) {
    requiredAttrs.push({ id: 0x01010010, name: 'exported' });
    requiredAttrs.push({ id: 0x01010011, name: 'process' });
  }

  const insertAt = resMapIds.length;
  const addedResAttrs: { id: number; name: string }[] = [];
  const attrIdxById = new Map<number, number>();
  resMapIds.forEach((id, i) => attrIdxById.set(id, i));

  for (const req of requiredAttrs) {
    if (!attrIdxById.has(req.id)) {
      const idx = insertAt + addedResAttrs.length;
      addedResAttrs.push(req);
      attrIdxById.set(req.id, idx);
    }
  }

  const shift = addedResAttrs.length;
  const remap = (idx: number): number => {
    if (idx === 0xffffffff || shift === 0 || idx < insertAt) return idx;
    return idx + shift;
  };
  const remapU32At = (buf: Uint8Array, off: number) => {
    writeU32le(buf, off, remap(u32le(buf, off)));
  };

  if (androidNsIdx !== -1) {
    androidNsIdx = remap(androidNsIdx);
  }

  // Assemble updated StringPool
  const newStrings: string[] = [
    ...pool.strings.slice(0, insertAt),
    ...addedResAttrs.map((a) => a.name),
    ...pool.strings.slice(insertAt),
  ];
  const allocStr = (s: string): number => {
    // Re-use non-ResMap string if already at index >= resMapLen, else append
    for (let i = insertAt + shift; i < newStrings.length; i++) {
      if (newStrings[i] === s) return i;
    }
    newStrings.push(s);
    return newStrings.length - 1;
  };

  const bootstrapStrIdx = allocStr(bootstrapClassName);
  const crashActStrIdx = crashActivityClassName ? allocStr(crashActivityClassName) : -1;
  const crashProcStrIdx = crashActivityClassName ? allocStr(':vg_crash') : -1;
  const activityTagStrIdx = crashActivityClassName ? allocStr('activity') : -1;

  // Remap string indices inside style spans if any exist
  let remappedStylesBytes = pool.rawStylesBytes;
  if (shift > 0 && pool.styleCount > 0 && pool.rawStylesBytes.length >= 4) {
    remappedStylesBytes = new Uint8Array(pool.rawStylesBytes);
    let sp = 0;
    while (sp + 4 <= remappedStylesBytes.length) {
      const spanName = u32le(remappedStylesBytes, sp);
      if (spanName === 0xffffffff) {
        sp += 4;
      } else if (sp + 12 <= remappedStylesBytes.length) {
        writeU32le(remappedStylesBytes, sp, remap(spanName));
        sp += 12;
      } else {
        break;
      }
    }
  }

  // Update ResMap chunk (or create one if missing)
  const finalResMapIds = [...resMapIds, ...addedResAttrs.map((a) => a.id)];
  const resMapBytes = new Uint8Array(8 + finalResMapIds.length * 4);
  writeU16le(resMapBytes, 0, 0x0180);
  writeU16le(resMapBytes, 2, 8);
  writeU32le(resMapBytes, 4, resMapBytes.length);
  finalResMapIds.forEach((id, i) => writeU32le(resMapBytes, 8 + i * 4, id));

  if (resMapChunkIdx !== -1) {
    chunks[resMapChunkIdx] = { type: 0x0180, bytes: resMapBytes };
  } else {
    chunks.unshift({ type: 0x0180, bytes: resMapBytes });
  }

  // Remap all XML chunks in tail + track <application> & </application>
  let appStartChunkIdx = -1;
  let appEndChunkIdx = -1;
  let appDepth = 0;
  let hasCrashActivityAlready = false;

  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i];
    const b = ch.bytes;
    if (shift > 0) {
      if ((ch.type === 0x0100 || ch.type === 0x0101) && b.length >= 24) {
        remapU32At(b, 12);
        remapU32At(b, 16);
        remapU32At(b, 20);
      } else if (ch.type === 0x0102 && b.length >= 36) {
        remapU32At(b, 12);
        remapU32At(b, 16);
        remapU32At(b, 20);
        const attrStart = u16le(b, 24);
        const attrSize = u16le(b, 26);
        const attrCount = u16le(b, 28);
        for (let a = 0; a < attrCount; a++) {
          const aOff = 16 + attrStart + a * attrSize;
          if (aOff + 20 > b.length) break;
          remapU32At(b, aOff + 0);
          remapU32At(b, aOff + 4);
          remapU32At(b, aOff + 8);
          if (b[aOff + 15] === 0x03) {
            remapU32At(b, aOff + 16);
          }
        }
      } else if (ch.type === 0x0103 && b.length >= 24) {
        remapU32At(b, 12);
        remapU32At(b, 16);
        remapU32At(b, 20);
      } else if (ch.type === 0x0104 && b.length >= 28) {
        remapU32At(b, 12);
        remapU32At(b, 16);
        if (b[23] === 0x03) remapU32At(b, 24);
      }
    }

    if (ch.type === 0x0102 && b.length >= 36) {
      const tag = newStrings[u32le(b, 20)] ?? '';
      if (tag === 'application' && appStartChunkIdx === -1) {
        appStartChunkIdx = i;
        appDepth = 1;
      } else if (appStartChunkIdx !== -1 && appEndChunkIdx === -1) {
        appDepth++;
        if (tag === 'activity' && crashActivityClassName) {
          const attrStart = u16le(b, 24);
          const attrSize = u16le(b, 26);
          const attrCount = u16le(b, 28);
          for (let a = 0; a < attrCount; a++) {
            const aOff = 16 + attrStart + a * attrSize;
            const aNameIdx = u32le(b, aOff + 4);
            const rId = aNameIdx < finalResMapIds.length ? finalResMapIds[aNameIdx] : 0;
            if ((rId === 0x01010003 || newStrings[aNameIdx] === 'name') && b[aOff + 15] === 0x03) {
              const val = newStrings[u32le(b, aOff + 16)] ?? '';
              if (val === crashActivityClassName) hasCrashActivityAlready = true;
            }
          }
        }
      }
    } else if (ch.type === 0x0103 && b.length >= 24 && appStartChunkIdx !== -1 && appEndChunkIdx === -1) {
      appDepth--;
      if (appDepth === 0) {
        appEndChunkIdx = i;
      }
    }
  }

  if (appStartChunkIdx === -1 || androidNsIdx === -1) return axml;

  // Rebuild <application> START_ELEMENT:
  // - Replace/insert android:name = bootstrapStrIdx
  // - Strip android:appComponentFactory (0x0101057a) to prevent AndroidX CoreComponentFactory crash
  {
    const appBuf = chunks[appStartChunkIdx].bytes;
    const attrStart = u16le(appBuf, 24);
    const attrSize = u16le(appBuf, 26);
    const attrCount = u16le(appBuf, 28);
    const attrsBase = 16 + attrStart;

    const keptAttrs: { resId: number; bytes: Uint8Array }[] = [];
    for (let a = 0; a < attrCount; a++) {
      const aOff = attrsBase + a * attrSize;
      if (aOff + attrSize > appBuf.length) break;
      const aNameIdx = u32le(appBuf, aOff + 4);
      const rId = aNameIdx < finalResMapIds.length ? finalResMapIds[aNameIdx] : 0xffffffff;
      const attrName = newStrings[aNameIdx] ?? '';
      if (rId === 0x01010003 || attrName === 'name') continue; // replaced below
      if (rId === 0x0101057a || attrName === 'appComponentFactory') continue; // strip AndroidX factory
      keptAttrs.push({ resId: rId, bytes: appBuf.slice(aOff, aOff + attrSize) });
    }

    const nameAttrIdx = attrIdxById.get(0x01010003)!;
    const nameAttr = new Uint8Array(attrSize);
    writeU32le(nameAttr, 0, androidNsIdx);
    writeU32le(nameAttr, 4, nameAttrIdx);
    writeU32le(nameAttr, 8, bootstrapStrIdx);
    writeU16le(nameAttr, 12, 8);
    nameAttr[14] = 0;
    nameAttr[15] = 0x03;
    writeU32le(nameAttr, 16, bootstrapStrIdx);

    // Insert sorted by ResID ascending
    let inserted = false;
    for (let k = 0; k < keptAttrs.length; k++) {
      if (0x01010003 < keptAttrs[k].resId) {
        keptAttrs.splice(k, 0, { resId: 0x01010003, bytes: nameAttr });
        inserted = true;
        break;
      }
    }
    if (!inserted) keptAttrs.push({ resId: 0x01010003, bytes: nameAttr });

    const newChunkSize = attrsBase + keptAttrs.length * attrSize;
    const newAppBuf = new Uint8Array(newChunkSize);
    newAppBuf.set(appBuf.subarray(0, attrsBase), 0);
    writeU32le(newAppBuf, 4, newChunkSize);
    writeU16le(newAppBuf, 28, keptAttrs.length);
    let wr = attrsBase;
    for (const ka of keptAttrs) {
      newAppBuf.set(ka.bytes, wr);
      wr += attrSize;
    }
    chunks[appStartChunkIdx] = { type: 0x0102, bytes: newAppBuf };
  }

  // Inject <activity android:name="${crashActivityClassName}" android:exported="false" android:process=":vg_crash" />
  if (crashActivityClassName && !hasCrashActivityAlready && appEndChunkIdx !== -1) {
    const startEl = new Uint8Array(36 + 3 * 20);
    writeU16le(startEl, 0, 0x0102);
    writeU16le(startEl, 2, 16);
    writeU32le(startEl, 4, startEl.length);
    writeU32le(startEl, 8, 0);
    writeU32le(startEl, 12, 0xffffffff);
    writeU32le(startEl, 16, 0xffffffff);
    writeU32le(startEl, 20, activityTagStrIdx);
    writeU16le(startEl, 24, 20);
    writeU16le(startEl, 26, 20);
    writeU16le(startEl, 28, 3);
    writeU16le(startEl, 30, 0);
    writeU16le(startEl, 32, 0);
    writeU16le(startEl, 34, 0);

    const writeAttr = (slot: number, nameIdx: number, raw: number, dataType: number, data: number) => {
      const off = 36 + slot * 20;
      writeU32le(startEl, off + 0, androidNsIdx);
      writeU32le(startEl, off + 4, nameIdx);
      writeU32le(startEl, off + 8, raw);
      writeU16le(startEl, off + 12, 8);
      startEl[off + 14] = 0;
      startEl[off + 15] = dataType;
      writeU32le(startEl, off + 16, data);
    };

    // Attributes strictly sorted by resource ID: name (0x01010003) < exported (0x01010010) < process (0x01010011)
    writeAttr(0, attrIdxById.get(0x01010003)!, crashActStrIdx, 0x03, crashActStrIdx);
    writeAttr(1, attrIdxById.get(0x01010010)!, 0xffffffff, 0x12, 0);
    writeAttr(2, attrIdxById.get(0x01010011)!, crashProcStrIdx, 0x03, crashProcStrIdx);

    const endEl = new Uint8Array(24);
    writeU16le(endEl, 0, 0x0103);
    writeU16le(endEl, 2, 16);
    writeU32le(endEl, 4, 24);
    writeU32le(endEl, 8, 0);
    writeU32le(endEl, 12, 0xffffffff);
    writeU32le(endEl, 16, 0xffffffff);
    writeU32le(endEl, 20, activityTagStrIdx);

    chunks.splice(
      appEndChunkIdx,
      0,
      { type: 0x0102, bytes: startEl },
      { type: 0x0103, bytes: endEl }
    );
  }

  const newPoolBytes = rebuildStringPool(pool, newStrings, remappedStylesBytes);
  const patchedTail = concatAxmlChunks(chunks.map((c) => c.bytes));

  const totalSize = xmlHeaderSize + newPoolBytes.length + patchedTail.length;
  const out = new Uint8Array(totalSize);
  out.set(axml.subarray(0, xmlHeaderSize), 0);
  writeU32le(out, 4, totalSize);
  out.set(newPoolBytes, xmlHeaderSize);
  out.set(patchedTail, xmlHeaderSize + newPoolBytes.length);
  return out;
}


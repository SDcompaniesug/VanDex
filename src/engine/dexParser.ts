import {
  DexHeader,
  ParsedClass,
  ParsedCodeItem,
  ParsedDexFile,
  ParsedMethod,
} from './types';

export const ACC_PUBLIC = 0x0001;
export const ACC_PRIVATE = 0x0002;
export const ACC_PROTECTED = 0x0004;
export const ACC_STATIC = 0x0008;
export const ACC_FINAL = 0x0010;
export const ACC_SYNCHRONIZED = 0x0020;
export const ACC_VOLATILE = 0x0040;
export const ACC_BRIDGE = 0x0040;
export const ACC_VARARGS = 0x0080;
export const ACC_NATIVE = 0x0100;
export const ACC_INTERFACE = 0x0200;
export const ACC_ABSTRACT = 0x0400;
export const ACC_STRICT = 0x0800;
export const ACC_SYNTHETIC = 0x1000;
export const ACC_CONSTRUCTOR = 0x10000;
export const ACC_DECLARED_SYNCHRONIZED = 0x20000;

export function formatAccessFlags(flags: number, isClass = false): string[] {
  const out: string[] = [];
  if (flags & ACC_PUBLIC) out.push('public');
  if (flags & ACC_PRIVATE) out.push('private');
  if (flags & ACC_PROTECTED) out.push('protected');
  if (flags & ACC_STATIC) out.push('static');
  if (flags & ACC_FINAL) out.push('final');
  if (!isClass && flags & ACC_SYNCHRONIZED) out.push('synchronized');
  if (!isClass && flags & ACC_NATIVE) out.push('native');
  if (isClass && flags & ACC_INTERFACE) out.push('interface');
  if (flags & ACC_ABSTRACT) out.push('abstract');
  if (flags & ACC_CONSTRUCTOR) out.push('constructor');
  return out;
}

export function descriptorToJavaName(desc: string): string {
  if (!desc) return 'void';
  if (desc === 'V') return 'void';
  if (desc === 'Z') return 'boolean';
  if (desc === 'B') return 'byte';
  if (desc === 'S') return 'short';
  if (desc === 'C') return 'char';
  if (desc === 'I') return 'int';
  if (desc === 'J') return 'long';
  if (desc === 'F') return 'float';
  if (desc === 'D') return 'double';
  if (desc.startsWith('[')) {
    return `${descriptorToJavaName(desc.slice(1))}[]`;
  }
  if (desc.startsWith('L') && desc.endsWith(';')) {
    return desc.slice(1, -1).replace(/\//g, '.');
  }
  return desc;
}

export function readUleb128(buf: Uint8Array, offset: number): { value: number; nextOffset: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const b = buf[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
    if (shift > 35) break;
  }
  return { value: result >>> 0, nextOffset: pos };
}

export function readSleb128(buf: Uint8Array, offset: number): { value: number; nextOffset: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;
  let b = 0;
  while (pos < buf.length) {
    b = buf[pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) === 0) break;
  }
  if (shift < 32 && (b & 0x40) !== 0) {
    result |= ~0 << shift;
  }
  return { value: result, nextOffset: pos };
}

export function writeUleb128(value: number): Uint8Array {
  const bytes: number[] = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (v !== 0);
  return new Uint8Array(bytes);
}

function readMutf8String(buf: Uint8Array, dataOffset: number): string {
  const { nextOffset } = readUleb128(buf, dataOffset);
  let pos = nextOffset;
  const bytes: number[] = [];
  while (pos < buf.length && buf[pos] !== 0) {
    bytes.push(buf[pos++]);
  }
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
  } catch {
    return bytes.map((b) => String.fromCharCode(b)).join('');
  }
}

function readUint16LE(buf: Uint8Array, off: number): number {
  return buf[off] | (buf[off + 1] << 8);
}

function readUint32LE(buf: Uint8Array, off: number): number {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const DALVIK_OPCODES: Record<number, { name: string; widthUnits: number }> = {
  0x00: { name: 'nop', widthUnits: 1 },
  0x01: { name: 'move', widthUnits: 1 },
  0x02: { name: 'move/from16', widthUnits: 2 },
  0x0a: { name: 'move-result', widthUnits: 1 },
  0x0c: { name: 'move-result-object', widthUnits: 1 },
  0x0e: { name: 'return-void', widthUnits: 1 },
  0x0f: { name: 'return', widthUnits: 1 },
  0x11: { name: 'return-object', widthUnits: 1 },
  0x12: { name: 'const/4', widthUnits: 1 },
  0x13: { name: 'const/16', widthUnits: 2 },
  0x14: { name: 'const', widthUnits: 3 },
  0x1a: { name: 'const-string', widthUnits: 2 },
  0x1c: { name: 'const-class', widthUnits: 2 },
  0x22: { name: 'new-instance', widthUnits: 2 },
  0x27: { name: 'throw', widthUnits: 1 },
  0x28: { name: 'goto', widthUnits: 1 },
  0x32: { name: 'if-eq', widthUnits: 2 },
  0x33: { name: 'if-ne', widthUnits: 2 },
  0x38: { name: 'if-eqz', widthUnits: 2 },
  0x39: { name: 'if-nez', widthUnits: 2 },
  0x54: { name: 'iget-object', widthUnits: 2 },
  0x5b: { name: 'iput-object', widthUnits: 2 },
  0x62: { name: 'sget-object', widthUnits: 2 },
  0x6e: { name: 'invoke-virtual', widthUnits: 3 },
  0x6f: { name: 'invoke-super', widthUnits: 3 },
  0x70: { name: 'invoke-direct', widthUnits: 3 },
  0x71: { name: 'invoke-static', widthUnits: 3 },
  0x72: { name: 'invoke-interface', widthUnits: 3 },
  0x90: { name: 'add-int', widthUnits: 2 },
  0xd8: { name: 'add-int/lit8', widthUnits: 2 },
  0xd9: { name: 'rsub-int/lit8', widthUnits: 2 },
};

function disassembleDalvik(
  insnsBytes: Uint8Array,
  strings: string[],
  methodLabels: string[]
): string[] {
  const lines: string[] = [];
  const totalUnits = Math.floor(insnsBytes.length / 2);
  let u = 0;
  let guard = 0;
  while (u < totalUnits && guard < 120) {
    guard++;
    const word0 = readUint16LE(insnsBytes, u * 2);
    const op = word0 & 0xff;
    const info = DALVIK_OPCODES[op];
    const pcHex = `0x${(u * 2).toString(16).padStart(4, '0')}`;

    if (!info) {
      lines.push(`${pcHex}: op_0x${op.toString(16).padStart(2, '0')} [0x${word0.toString(16).padStart(4, '0')}]`);
      u += 1;
      continue;
    }

    const width = Math.min(info.widthUnits, totalUnits - u);
    const units: number[] = [];
    for (let k = 0; k < width; k++) {
      units.push(readUint16LE(insnsBytes, (u + k) * 2));
    }

    let operandDesc = '';
    if (op === 0x12) {
      const vA = (word0 >> 8) & 0x0f;
      const lit = (word0 >> 12) & 0x0f;
      const signed = lit >= 8 ? lit - 16 : lit;
      operandDesc = `v${vA}, #${signed}`;
    } else if (op === 0x13 && units.length >= 2) {
      const vA = (word0 >> 8) & 0xff;
      const lit = units[1] >= 0x8000 ? units[1] - 0x10000 : units[1];
      operandDesc = `v${vA}, #${lit}`;
    } else if (op === 0x1a && units.length >= 2) {
      const vA = (word0 >> 8) & 0xff;
      const strIdx = units[1];
      const strVal = strings[strIdx] !== undefined ? JSON.stringify(strings[strIdx].slice(0, 40)) : `string@${strIdx}`;
      operandDesc = `v${vA}, ${strVal}`;
    } else if (op >= 0x6e && op <= 0x72 && units.length >= 3) {
      const methodIdx = units[1];
      const argCount = (word0 >> 12) & 0x0f;
      const argRegs: string[] = [];
      const regWord = units[2];
      for (let r = 0; r < Math.min(argCount, 4); r++) {
        argRegs.push(`v${(regWord >> (r * 4)) & 0x0f}`);
      }
      if (argCount === 5) argRegs.push(`v${(word0 >> 8) & 0x0f}`);
      const mLabel = methodLabels[methodIdx] || `method@${methodIdx}`;
      operandDesc = `{${argRegs.join(', ')}}, ${mLabel}`;
    } else if (op === 0x38 || op === 0x39) {
      const vA = (word0 >> 8) & 0xff;
      const target = units[1] >= 0x8000 ? units[1] - 0x10000 : units[1];
      operandDesc = `v${vA}, +${target}`;
    } else if (op === 0x0c || op === 0x0a || op === 0x0f || op === 0x11) {
      operandDesc = `v${(word0 >> 8) & 0xff}`;
    }

    lines.push(`${pcHex}: ${info.name}${operandDesc ? ' ' + operandDesc : ''}`);
    u += Math.max(1, width);
  }
  return lines;
}

function parseCodeItem(
  buf: Uint8Array,
  codeOff: number,
  strings: string[],
  methodLabels: string[]
): ParsedCodeItem | null {
  if (codeOff <= 0 || codeOff + 16 > buf.length) return null;
  const registersSize = readUint16LE(buf, codeOff);
  const insSize = readUint16LE(buf, codeOff + 2);
  const outsSize = readUint16LE(buf, codeOff + 4);
  const triesSize = readUint16LE(buf, codeOff + 6);
  const debugInfoOff = readUint32LE(buf, codeOff + 8);
  const insnsSize = readUint32LE(buf, codeOff + 12);

  const insnsStart = codeOff + 16;
  const insnsByteLen = insnsSize * 2;
  if (insnsStart + insnsByteLen > buf.length) return null;

  let endOffset = insnsStart + insnsByteLen;
  if (triesSize > 0) {
    if (insnsSize % 2 === 1 && endOffset + 2 <= buf.length) {
      endOffset += 2; // 4-byte padding before try_item[]
    }
    endOffset += triesSize * 8; // try_item is 8 bytes
    if (endOffset < buf.length) {
      const { value: handlersSize, nextOffset: hStart } = readUleb128(buf, endOffset);
      let cursor = hStart;
      for (let i = 0; i < handlersSize && cursor < buf.length; i++) {
        const { value: size, nextOffset: afterSize } = readSleb128(buf, cursor);
        cursor = afterSize;
        const absCount = Math.abs(size);
        for (let p = 0; p < absCount && cursor < buf.length; p++) {
          cursor = readUleb128(buf, cursor).nextOffset;
          cursor = readUleb128(buf, cursor).nextOffset;
        }
        if (size <= 0 && cursor < buf.length) {
          cursor = readUleb128(buf, cursor).nextOffset; // catch_all_addr
        }
      }
      endOffset = cursor;
    }
  }

  const totalByteLength = Math.min(buf.length - codeOff, endOffset - codeOff);
  const insnsBytes = buf.slice(insnsStart, insnsStart + insnsByteLen);
  const rawBytes = buf.slice(codeOff, codeOff + totalByteLength);

  return {
    offset: codeOff,
    totalByteLength,
    registersSize,
    insSize,
    outsSize,
    triesSize,
    debugInfoOff,
    insnsSize,
    insnsBytes,
    rawBytes,
    disassembly: disassembleDalvik(insnsBytes, strings, methodLabels),
  };
}

export function parseDexBuffer(rawBytes: Uint8Array, fileName = 'classes.dex'): ParsedDexFile {
  if (rawBytes.length < 112) {
    throw new Error(`${fileName} is too small (${rawBytes.length} bytes) to be a valid DEX binary.`);
  }
  const magic = String.fromCharCode(...rawBytes.slice(0, 8));
  if (!magic.startsWith('dex\n')) {
    throw new Error(`${fileName} has invalid DEX magic header.`);
  }

  const header: DexHeader = {
    magic: magic.replace(/\n/g, '\\n').replace(/\0/g, ''),
    version: magic.slice(4, 7),
    checksum: readUint32LE(rawBytes, 8),
    signatureHex: toHex(rawBytes.slice(12, 32)),
    fileSize: readUint32LE(rawBytes, 32),
    headerSize: readUint32LE(rawBytes, 36),
    endianTag: readUint32LE(rawBytes, 40),
    stringIdsSize: readUint32LE(rawBytes, 56),
    stringIdsOff: readUint32LE(rawBytes, 60),
    typeIdsSize: readUint32LE(rawBytes, 64),
    typeIdsOff: readUint32LE(rawBytes, 68),
    protoIdsSize: readUint32LE(rawBytes, 72),
    protoIdsOff: readUint32LE(rawBytes, 76),
    fieldIdsSize: readUint32LE(rawBytes, 80),
    fieldIdsOff: readUint32LE(rawBytes, 84),
    methodIdsSize: readUint32LE(rawBytes, 88),
    methodIdsOff: readUint32LE(rawBytes, 92),
    classDefsSize: readUint32LE(rawBytes, 96),
    classDefsOff: readUint32LE(rawBytes, 100),
    dataSize: readUint32LE(rawBytes, 104),
    dataOff: readUint32LE(rawBytes, 108),
  };

  // Parse string_ids
  const strings: string[] = [];
  for (let i = 0; i < header.stringIdsSize; i++) {
    const pos = header.stringIdsOff + i * 4;
    if (pos + 4 > rawBytes.length) break;
    const strDataOff = readUint32LE(rawBytes, pos);
    strings.push(strDataOff < rawBytes.length ? readMutf8String(rawBytes, strDataOff) : '');
  }

  // Parse type_ids
  const types: string[] = [];
  for (let i = 0; i < header.typeIdsSize; i++) {
    const pos = header.typeIdsOff + i * 4;
    if (pos + 4 > rawBytes.length) break;
    const descriptorIdx = readUint32LE(rawBytes, pos);
    types.push(strings[descriptorIdx] ?? `type@${descriptorIdx}`);
  }

  // Parse proto_ids
  const protos: { returnType: string; params: string[]; signature: string }[] = [];
  for (let i = 0; i < header.protoIdsSize; i++) {
    const pos = header.protoIdsOff + i * 12;
    if (pos + 12 > rawBytes.length) break;
    const returnTypeIdx = readUint32LE(rawBytes, pos + 4);
    const parametersOff = readUint32LE(rawBytes, pos + 8);
    const returnTypeDesc = types[returnTypeIdx] ?? 'V';
    const params: string[] = [];
    if (parametersOff > 0 && parametersOff + 4 <= rawBytes.length) {
      const paramCount = readUint32LE(rawBytes, parametersOff);
      for (let p = 0; p < paramCount; p++) {
        const typeIdxOff = parametersOff + 4 + p * 2;
        if (typeIdxOff + 2 <= rawBytes.length) {
          const typeIdx = readUint16LE(rawBytes, typeIdxOff);
          params.push(types[typeIdx] ?? 'Ljava/lang/Object;');
        }
      }
    }
    protos.push({
      returnType: descriptorToJavaName(returnTypeDesc),
      params: params.map(descriptorToJavaName),
      signature: `(${params.join('')})${returnTypeDesc}`,
    });
  }

  // Parse method_ids
  const methodEntries: {
    classDescriptor: string;
    name: string;
    protoIdx: number;
  }[] = [];
  const methodLabels: string[] = [];
  for (let i = 0; i < header.methodIdsSize; i++) {
    const pos = header.methodIdsOff + i * 8;
    if (pos + 8 > rawBytes.length) break;
    const classIdx = readUint16LE(rawBytes, pos);
    const protoIdx = readUint16LE(rawBytes, pos + 2);
    const nameIdx = readUint32LE(rawBytes, pos + 4);
    const classDescriptor = types[classIdx] ?? 'Ljava/lang/Object;';
    const name = strings[nameIdx] ?? `m_${i}`;
    const protoSig = protos[protoIdx]?.signature ?? '()V';
    methodEntries.push({ classDescriptor, name, protoIdx });
    methodLabels.push(`${descriptorToJavaName(classDescriptor)}.${name}${protoSig}`);
  }

  // Parse class_defs
  const classes: ParsedClass[] = [];
  let totalMethods = 0;
  let concreteMethods = 0;
  let nativeMethods = 0;

  for (let i = 0; i < header.classDefsSize; i++) {
    const pos = header.classDefsOff + i * 32;
    if (pos + 32 > rawBytes.length) break;
    const classIdx = readUint32LE(rawBytes, pos);
    const accessFlags = readUint32LE(rawBytes, pos + 4);
    const superclassIdx = readUint32LE(rawBytes, pos + 8);
    const sourceFileIdx = readUint32LE(rawBytes, pos + 16);
    const classDataOff = readUint32LE(rawBytes, pos + 24);

    const descriptor = types[classIdx] ?? `LClass_${i};`;
    const superClass =
      superclassIdx === 0xffffffff ? 'none' : descriptorToJavaName(types[superclassIdx] ?? 'Ljava/lang/Object;');
    const sourceFile =
      sourceFileIdx === 0xffffffff ? 'UnknownSource' : strings[sourceFileIdx] ?? 'UnknownSource';

    let staticFieldsCount = 0;
    let instanceFieldsCount = 0;
    const methods: ParsedMethod[] = [];

    if (classDataOff > 0 && classDataOff < rawBytes.length) {
      let cursor = classDataOff;
      const sf = readUleb128(rawBytes, cursor);
      staticFieldsCount = sf.value;
      cursor = sf.nextOffset;

      const inf = readUleb128(rawBytes, cursor);
      instanceFieldsCount = inf.value;
      cursor = inf.nextOffset;

      const dm = readUleb128(rawBytes, cursor);
      const directMethodsCount = dm.value;
      cursor = dm.nextOffset;

      const vm = readUleb128(rawBytes, cursor);
      const virtualMethodsCount = vm.value;
      cursor = vm.nextOffset;

      // Skip encoded_field entries
      for (let f = 0; f < staticFieldsCount + instanceFieldsCount && cursor < rawBytes.length; f++) {
        cursor = readUleb128(rawBytes, cursor).nextOffset;
        cursor = readUleb128(rawBytes, cursor).nextOffset;
      }

      const readMethodsBlock = (count: number, isDirect: boolean) => {
        let runningIdx = 0;
        for (let m = 0; m < count && cursor < rawBytes.length; m++) {
          const idxDiff = readUleb128(rawBytes, cursor);
          cursor = idxDiff.nextOffset;
          runningIdx += idxDiff.value;

          const mFlags = readUleb128(rawBytes, cursor);
          cursor = mFlags.nextOffset;

          const cOff = readUleb128(rawBytes, cursor);
          cursor = cOff.nextOffset;

          const mMeta = methodEntries[runningIdx];
          const proto = mMeta ? protos[mMeta.protoIdx] : undefined;
          const mName = mMeta ? mMeta.name : `method_${runningIdx}`;
          const mClassDesc = mMeta ? mMeta.classDescriptor : descriptor;
          const mProtoSig = proto ? proto.signature : '()V';

          const isNative = (mFlags.value & ACC_NATIVE) !== 0;
          const isAbstract = (mFlags.value & ACC_ABSTRACT) !== 0;
          const codeItem =
            cOff.value > 0 ? parseCodeItem(rawBytes, cOff.value, strings, methodLabels) : null;

          totalMethods++;
          if (isNative) nativeMethods++;
          if (codeItem && !isNative && !isAbstract) concreteMethods++;

          methods.push({
            id: `${mClassDesc}->${mName}${mProtoSig}`,
            methodIdx: runningIdx,
            classDescriptor: mClassDesc,
            className: descriptorToJavaName(mClassDesc),
            name: mName,
            protoSignature: mProtoSig,
            returnType: proto ? proto.returnType : 'void',
            parameters: proto ? proto.params : [],
            accessFlags: mFlags.value,
            accessFlagsText: formatAccessFlags(mFlags.value, false),
            isDirect,
            isNative,
            isAbstract,
            codeOff: cOff.value,
            codeItem,
          });
        }
      };

      readMethodsBlock(directMethodsCount, true);
      readMethodsBlock(virtualMethodsCount, false);
    }

    classes.push({
      classIdx,
      descriptor,
      name: descriptorToJavaName(descriptor),
      superClass,
      accessFlags,
      accessFlagsText: formatAccessFlags(accessFlags, true),
      sourceFile,
      classDataOff,
      staticFieldsCount,
      instanceFieldsCount,
      methods,
    });
  }

  return {
    fileName,
    rawBytes,
    header,
    strings,
    types,
    classes,
    totalMethods,
    concreteMethods,
    nativeMethods,
  };
}

export function computeAdler32(data: Uint8Array, start = 0): number {
  let a = 1;
  let b = 0;
  const MOD_ADLER = 65521;
  for (let i = start; i < data.length; i++) {
    a = (a + data[i]) % MOD_ADLER;
    b = (b + a) % MOD_ADLER;
  }
  return ((b << 16) | a) >>> 0;
}

export async function computeSha1(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  const hash = await crypto.subtle.digest('SHA-1', copy.buffer);
  return new Uint8Array(hash);
}

export async function computeSha256Hex(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  const hash = await crypto.subtle.digest('SHA-256', copy.buffer);
  return toHex(new Uint8Array(hash));
}

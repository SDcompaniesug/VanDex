export type CipherMode = 'chacha20-poly1305' | 'aes-256-ctr-hmac' | 'custom-arx-256';
export type ExecutionStrategy = 'cpp-dalvik-vm' | 'ephemeral-art-restore';

export interface ProtectionConfig {
  engineName: string;
  nativeLibName: string;
  vaultAssetName: string;
  vaultMagic: string; // 4-char ASCII magic e.g. "DVG1"
  packageName: string;
  originalApplicationClass: string;
  bootstrapApplicationClass: string;
  cipherMode: CipherMode;
  executionStrategy: ExecutionStrategy;
  encryptSecondaryDex: boolean;
  stripHeaderMagicInMemory: boolean;
  useMemfdSealing: boolean;
  disablePtraceDumpable: boolean;
  antiRepackagingCertBind: boolean;
  antiRepackagingDexCrc: boolean;
  antiFridaSyscallScan: boolean;
  antiFridaPortProbe: boolean;
  antiFridaTrampolineCheck: boolean;
  antiXposedMagiskCheck: boolean;
  crashOnTamperMode: 'corrupt-kdf-key' | 'sigsegv-trap' | 'silent-exit';
}

export interface DexHeader {
  magic: string;
  version: string;
  checksum: number;
  signatureHex: string;
  fileSize: number;
  headerSize: number;
  endianTag: number;
  stringIdsSize: number;
  stringIdsOff: number;
  typeIdsSize: number;
  typeIdsOff: number;
  protoIdsSize: number;
  protoIdsOff: number;
  fieldIdsSize: number;
  fieldIdsOff: number;
  methodIdsSize: number;
  methodIdsOff: number;
  classDefsSize: number;
  classDefsOff: number;
  dataSize: number;
  dataOff: number;
}

export interface ParsedCodeItem {
  offset: number;
  totalByteLength: number;
  registersSize: number;
  insSize: number;
  outsSize: number;
  triesSize: number;
  debugInfoOff: number;
  insnsSize: number; // number of 16-bit code units
  insnsBytes: Uint8Array;
  rawBytes: Uint8Array;
  disassembly: string[];
}

export interface ParsedMethod {
  id: string; // unique stable id: classDescriptor + '->' + name + proto
  methodIdx: number;
  classDescriptor: string;
  className: string;
  name: string;
  protoSignature: string;
  returnType: string;
  parameters: string[];
  accessFlags: number;
  accessFlagsText: string[];
  isDirect: boolean;
  isNative: boolean;
  isAbstract: boolean;
  codeOff: number;
  codeItem: ParsedCodeItem | null;
}

export interface ParsedClass {
  classIdx: number;
  descriptor: string;
  name: string;
  superClass: string;
  accessFlags: number;
  accessFlagsText: string[];
  sourceFile: string;
  classDataOff: number;
  staticFieldsCount: number;
  instanceFieldsCount: number;
  methods: ParsedMethod[];
}

export interface ParsedDexFile {
  fileName: string;
  rawBytes: Uint8Array;
  header: DexHeader;
  strings: string[];
  types: string[];
  classes: ParsedClass[];
  totalMethods: number;
  concreteMethods: number;
  nativeMethods: number;
}

export interface LoadedApkInfo {
  fileName: string;
  isApk: boolean;
  totalSize: number;
  dexFiles: ParsedDexFile[];
  manifestFound: boolean;
  detectedPackageName?: string | null;
  detectedApplicationClass?: string | null;
  certFiles: string[];
  certSha256Hex: string;
  nativeAbis: string[];
  allEntriesCount: number;
  rawApkBytes?: Uint8Array;
}

export interface StrippedMethodRecord {
  methodId: string;
  className: string;
  methodName: string;
  protoSignature: string;
  originalAccessFlags: number;
  newAccessFlags: number;
  originalCodeOff: number;
  originalCodeByteLength: number;
  registersSize: number;
  insSize: number;
  outsSize: number;
  vaultRecordOffset: number;
  vaultCiphertextLength: number;
  nativeJniSymbol: string;
  originalDisassembly: string[];
}

export interface ProtectionBuildResult {
  protectedDexName: string;
  originalDexBytes: Uint8Array;
  protectedDexBytes: Uint8Array;
  shellDexBytes: Uint8Array;
  protectedDexParsed: ParsedDexFile;
  vaultBytes: Uint8Array;
  vaultSha256Hex: string;
  certKeySaltHex: string;
  signingCertSha256Hex: string;
  strippedRecords: StrippedMethodRecord[];
  secondaryDexEncryptedBytes: Uint8Array | null;
  encryptedDexPayloadsCount: number;
  buildTimestamp: string;
}

export interface AttachedNativeLib {
  abi: string;
  fileName: string;
  bytes: Uint8Array;
}

export interface GeneratedSourceFile {
  path: string;
  language: 'cpp' | 'c' | 'java' | 'cmake' | 'xml' | 'json' | 'md';
  description: string;
  content: string;
}

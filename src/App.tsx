import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Download,
  FileCode2,
  FolderUp,
  Layers,
  Lock,
  Play,
  RotateCcw,
  Search,
  Settings,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import JSZip from 'jszip';
import { SettingsDrawer } from './components/SettingsDrawer';
import { loadApkOrDexFile } from './engine/apkLoader';
import {
  buildSignedAlignedApk,
  extractOriginalStoreEntries,
  generateSigningIdentity,
  PreparedApkEntry,
  prepareApkEntry,
} from './engine/apkSigner';
import {
  buildProtectedArtifacts,
  isEssentialStartupMethod,
} from './engine/dexProtector';
import { ElfAbi } from './engine/elfAssembler';
import { buildNativeShieldElf } from './engine/nativeElfBuilder';
import { generateCustomNdkProject } from './engine/ndkGenerator';
import {
  buildBinaryAxmlManifest,
  buildMinimalResourcesArsc,
} from './engine/sampleApk';
import {
  AttachedNativeLib,
  IntegrityEntrySpec,
  LoadedApkInfo,
  ParsedClass,
  ProtectionBuildResult,
  ProtectionConfig,
} from './engine/types';

const INITIAL_CONFIG: ProtectionConfig = {
  engineName: 'DexVanguard',
  nativeLibName: 'vanguard_core',
  packageName: 'com.vaultbank.app',
  enableNativeSignatureVerification: true,
  enableNativeIntegrityVerification: true,
  enablePackageNameVerification: true,
  tamperAction: 'exit',
};

interface LogEntry {
  id: number;
  time: string;
  level: 'info' | 'success' | 'warning' | 'error';
  message: string;
}

interface ClassRowInfo {
  cls: ParsedClass;
  simpleName: string;
  packageName: string;
  superSimpleName: string;
  eligibleMethodIds: string[];
  isSystemClass: boolean;
}

function nowTime(): string {
  return new Date().toTimeString().slice(0, 8);
}

function triggerBlobDownload(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function isFrameworkClassName(name: string): boolean {
  return /^(android|androidx|kotlin|kotlinx|dalvik|java|javax|sun|org\.apache|com\.google\.android\.material)\./.test(
    name
  );
}

function formatShortType(desc: string): string {
  if (!desc) return '';
  let clean = desc;
  if (clean.startsWith('L') && clean.endsWith(';')) {
    clean = clean.slice(1, -1).replace(/\//g, '.');
  }
  const parts = clean.split('.');
  return parts[parts.length - 1] || clean;
}

export default function App() {
  const [config, setConfig] = useState<ProtectionConfig>(INITIAL_CONFIG);
  const [apkInfo, setApkInfo] = useState<LoadedApkInfo | null>(null);
  const [activeDexIndex, setActiveDexIndex] = useState(0);
  const [selectedClassNames, setSelectedClassNames] = useState<Set<string>>(new Set());
  const [classSearch, setClassSearch] = useState('');
  const [showProtectableOnly, setShowProtectableOnly] = useState(true);
  const [attachedNativeLibs, setAttachedNativeLibs] = useState<AttachedNativeLib[]>([]);

  const [isLoadingApk, setIsLoadingApk] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);

  const [isRunning, setIsRunning] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [buildResult, setBuildResult] = useState<ProtectionBuildResult | null>(null);
  const [signedApkBytes, setSignedApkBytes] = useState<Uint8Array | null>(null);
  const [isExporting, setIsExporting] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const logEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const logSeq = useRef(1);

  const cleanLibName = config.nativeLibName.replace(/[^a-zA-Z0-9_]/g, '') || 'vanguard_core';

  useEffect(() => {
    if (logs.length > 0 && logEndRef.current) {
      logEndRef.current.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [logs]);

  const appendLog = useCallback((message: string, level: LogEntry['level'] = 'info') => {
    setLogs((prev) => [
      ...prev,
      { id: logSeq.current++, time: nowTime(), level, message },
    ]);
  }, []);

  const activeDex = apkInfo?.dexFiles[activeDexIndex] ?? null;

  const classRows = useMemo<ClassRowInfo[]>(() => {
    if (!activeDex) return [];
    return activeDex.classes.map((cls) => {
      const dotIdx = cls.name.lastIndexOf('.');
      const simpleName = dotIdx >= 0 ? cls.name.slice(dotIdx + 1) : cls.name;
      const packageName = dotIdx >= 0 ? cls.name.slice(0, dotIdx) : '(default)';
      const isSystemClass = isFrameworkClassName(cls.name);
      const eligibleMethodIds = cls.methods
        .filter(
          (m) =>
            m.codeItem !== null &&
            !m.isNative &&
            !m.isAbstract &&
            !isEssentialStartupMethod(cls.name, m.name, cls.superClass)
        )
        .map((m) => m.id);
      return {
        cls,
        simpleName,
        packageName,
        superSimpleName: formatShortType(cls.superClass),
        eligibleMethodIds,
        isSystemClass,
      };
    });
  }, [activeDex]);

  const filteredRows = useMemo(() => {
    const q = classSearch.trim().toLowerCase();
    return classRows
      .filter((row) => (showProtectableOnly ? row.eligibleMethodIds.length > 0 : true))
      .filter((row) => {
        if (!q) return true;
        return (
          row.cls.name.toLowerCase().includes(q) ||
          row.superSimpleName.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const aCan = a.eligibleMethodIds.length > 0 ? 1 : 0;
        const bCan = b.eligibleMethodIds.length > 0 ? 1 : 0;
        if (aCan !== bCan) return bCan - aCan;
        return a.cls.name.localeCompare(b.cls.name);
      });
  }, [classRows, classSearch, showProtectableOnly]);

  const selectedMethodIds = useMemo(() => {
    const set = new Set<string>();
    for (const row of classRows) {
      if (selectedClassNames.has(row.cls.name)) {
        for (const id of row.eligibleMethodIds) {
          set.add(id);
        }
      }
    }
    return set;
  }, [classRows, selectedClassNames]);

  const protectableClassesCount = useMemo(
    () => classRows.filter((r) => r.eligibleMethodIds.length > 0).length,
    [classRows]
  );

  const selectedProtectableClassesCount = useMemo(
    () =>
      classRows.filter((r) => r.eligibleMethodIds.length > 0 && selectedClassNames.has(r.cls.name))
        .length,
    [classRows, selectedClassNames]
  );

  const applyLoadedApk = useCallback((loaded: LoadedApkInfo) => {
    setApkInfo(loaded);
    setActiveDexIndex(0);
    setClassSearch('');
    setShowProtectableOnly(true);
    setBuildResult(null);
    setSignedApkBytes(null);
    setLogs([]);
    setLoadError(null);

    if (loaded.detectedPackageName) {
      const detectedPkg = loaded.detectedPackageName;
      setConfig((prev) => ({
        ...prev,
        packageName: detectedPkg,
      }));
    }

    // Auto-select none initially except if it's a tiny sample APK with <= 6 classes so user gets immediate clarity
    const firstDex = loaded.dexFiles[0];
    const autoClasses = new Set<string>();
    if (firstDex) {
      const pkgPrefix = loaded.detectedPackageName ? `${loaded.detectedPackageName}.` : '';
      const protectable = firstDex.classes.filter((cls) =>
        cls.methods.some(
          (m) =>
            m.codeItem !== null &&
            !m.isNative &&
            !m.isAbstract &&
            !isEssentialStartupMethod(cls.name, m.name, cls.superClass)
        )
      );
      if (pkgPrefix) {
        for (const cls of protectable) {
          if (cls.name.startsWith(pkgPrefix)) {
            autoClasses.add(cls.name);
          }
        }
      }
      if (autoClasses.size === 0 && protectable.length <= 5) {
        for (const cls of protectable) autoClasses.add(cls.name);
      }
    }
    setSelectedClassNames(autoClasses);
  }, []);

  const handleUploadFile = async (file: File) => {
    setIsLoadingApk(true);
    setLoadError(null);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const loaded = await loadApkOrDexFile(buf, file.name);
      applyLoadedApk(loaded);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to parse APK or DEX file.');
    } finally {
      setIsLoadingApk(false);
    }
  };

  const handleSelectDex = (idx: number) => {
    setActiveDexIndex(idx);
    setSelectedClassNames(new Set());
    setBuildResult(null);
    setSignedApkBytes(null);
    setLogs([]);
  };

  const handleToggleClass = (className: string, eligibleCount: number) => {
    if (eligibleCount === 0) return;
    setSelectedClassNames((prev) => {
      const next = new Set(prev);
      if (next.has(className)) next.delete(className);
      else next.add(className);
      return next;
    });
  };

  const handleSelectAllFiltered = () => {
    setSelectedClassNames((prev) => {
      const next = new Set(prev);
      for (const row of filteredRows) {
        if (row.eligibleMethodIds.length > 0) {
          next.add(row.cls.name);
        }
      }
      return next;
    });
  };

  const handleClearSelection = () => {
    setSelectedClassNames(new Set());
  };

  const handleAttachNativeLib = async (abi: string, file: File) => {
    const bytes = new Uint8Array(await file.arrayBuffer());
    setAttachedNativeLibs((prev) => [
      ...prev.filter((item) => item.abi !== abi),
      { abi, fileName: file.name, bytes },
    ]);
  };

  const handleRemoveNativeLib = (abi: string) => {
    setAttachedNativeLibs((prev) => prev.filter((item) => item.abi !== abi));
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void handleUploadFile(file);
  };

  const waitTick = (ms = 60) => new Promise((r) => setTimeout(r, ms));

  const handleStartProtection = async () => {
    if (!apkInfo || !activeDex || isRunning || selectedMethodIds.size === 0) return;

    setIsRunning(true);
    setBuildResult(null);
    setSignedApkBytes(null);
    setLogs([]);

    try {
      appendLog(`Loading ${apkInfo.fileName} (${(apkInfo.totalSize / 1024).toFixed(1)} KB)...`);
      await waitTick();

      const signingIdentity = await generateSigningIdentity(config.engineName);
      appendLog(
        `Generated ECDSA P-256 signing identity (cert SHA-256 ${signingIdentity.certSha256Hex.slice(0, 16)}...).`
      );

      const patchedApk =
        apkInfo.isApk && apkInfo.rawApkBytes
          ? await JSZip.loadAsync(apkInfo.rawApkBytes)
          : new JSZip();

      appendLog(
        `Converting ${selectedMethodIds.size} methods across ${selectedProtectableClassesCount} class(es) in ${activeDex.fileName} to ACC_NATIVE...`
      );
      await waitTick();

      const result = await buildProtectedArtifacts(
        apkInfo,
        activeDex,
        selectedMethodIds,
        config,
        signingIdentity.certSha256Hex
      );

      appendLog(
        `Embedded ${result.strippedRecords.length} code_item payloads directly into lib${cleanLibName}.so (.rodata).`
      );

      if (!apkInfo.isApk) {
        const baseAxml = buildBinaryAxmlManifest(config.packageName, config.engineName);
        patchedApk.file('AndroidManifest.xml', baseAxml);
        patchedApk.file('resources.arsc', buildMinimalResourcesArsc());
      } else {
        appendLog('Preserved original AndroidManifest.xml and Application class untouched.');
      }

      patchedApk.file(result.protectedDexName, result.protectedDexBytes);

      const originalStoreSet = extractOriginalStoreEntries(apkInfo.rawApkBytes);
      const prePreparedEntries = new Map<string, PreparedApkEntry>();
      const integrityEntries: IntegrityEntrySpec[] = [];

      const criticalEntryNames = [
        'AndroidManifest.xml',
        result.protectedDexName,
        'resources.arsc',
      ];
      for (const entryName of criticalEntryNames) {
        const f = patchedApk.file(entryName);
        if (!f) continue;
        const rawBytes = await f.async('uint8array');
        const prepared = await prepareApkEntry(entryName, rawBytes, originalStoreSet);
        prePreparedEntries.set(entryName, prepared);
        integrityEntries.push({
          name: prepared.name,
          method: prepared.method,
          crc32: prepared.crc32,
          uncompressedSize: prepared.rawBytes.length,
          compressedSize: prepared.compressedBytes.length,
          storedSha256Hex: prepared.storedSha256Hex,
        });
      }

      if (config.enableNativeIntegrityVerification) {
        appendLog(
          `Bound ZIP Central Directory SHA-256 integrity records for ${integrityEntries.length} critical entries.`
        );
      }

      const finalResult: ProtectionBuildResult = {
        ...result,
        integrityEntries,
      };

      const targetAbis: ElfAbi[] = ['arm64-v8a', 'armeabi-v7a', 'x86_64'];
      const unsupportedSourceAbis = apkInfo.nativeAbis.filter(
        (abi) =>
          !targetAbis.includes(abi as ElfAbi) && !attachedNativeLibs.some((l) => l.abi === abi)
      );
      if (unsupportedSourceAbis.length > 0) {
        appendLog(
          `Warning: source APK includes ABI(s) [${unsupportedSourceAbis.join(', ')}] without built-in lib${cleanLibName}.so synthesis.`,
          'warning'
        );
      }

      for (const abi of targetAbis) {
        const customOverride = attachedNativeLibs.find((item) => item.abi === abi);
        const soPath = `lib/${abi}/lib${cleanLibName}.so`;
        if (customOverride) {
          patchedApk.file(soPath, customOverride.bytes);
          appendLog(
            `Bundled custom ${soPath} (${(customOverride.bytes.length / 1024).toFixed(1)} KB).`
          );
        } else {
          const generatedSo = buildNativeShieldElf({
            abi,
            config,
            expectedCertSha256Hex: signingIdentity.certSha256Hex,
            strippedRecords: finalResult.strippedRecords,
            integrityEntries,
          });
          patchedApk.file(soPath, generatedSo);
          appendLog(
            `Built ${soPath} (${(generatedSo.length / 1024).toFixed(1)} KB, DT_NEEDED=libc.so, 16 KB aligned).`
          );
        }
      }

      appendLog('Signing & aligning APK (Scheme v2 + v1 JAR, DEFLATE-9, 16 KB .so alignment)...');
      const signedBytes = await buildSignedAlignedApk(
        patchedApk,
        config.engineName,
        apkInfo.rawApkBytes,
        signingIdentity,
        prePreparedEntries
      );

      appendLog(
        `Protected APK ready: ${(signedBytes.length / 1024).toFixed(1)} KB signed & aligned.`,
        'success'
      );
      appendLog(
        `Note: No bootstrap Application injected; load lib${cleanLibName}.so (System.loadLibrary("${cleanLibName}")) before invoking protected methods.`
      );
      setBuildResult(finalResult);
      setSignedApkBytes(signedBytes);
    } catch (err) {
      appendLog(err instanceof Error ? err.message : 'Protection build failed.', 'error');
    } finally {
      setIsRunning(false);
    }
  };

  const handleDownloadProtectedApk = async () => {
    if (!apkInfo || !signedApkBytes) return;
    setIsExporting(true);
    try {
      const apkCopy = new Uint8Array(signedApkBytes.length);
      apkCopy.set(signedApkBytes);
      const blob = new Blob([apkCopy.buffer], {
        type: 'application/vnd.android.package-archive',
      });
      const base = apkInfo.fileName.replace(/\.(apk|dex)$/i, '');
      triggerBlobDownload(blob, `${base}-protected.apk`);
    } finally {
      setIsExporting(false);
    }
  };

  const handleDownloadCppSources = async () => {
    const sources = generateCustomNdkProject(config, apkInfo, buildResult);
    const zip = new JSZip();
    for (const file of sources) {
      zip.file(file.path, file.content);
    }
    const blob = await zip.generateAsync({ type: 'blob' });
    triggerBlobDownload(blob, `lib${cleanLibName}-ndk-sources.zip`);
  };

  return (
    <div className="min-h-screen bg-canvas text-ink flex flex-col">
      {/* Minimal Top Bar */}
      <header className="h-14 bg-[#0F1914]/90 backdrop-blur-sm sticky top-0 z-30">
        <div className="max-w-5xl h-full mx-auto px-5 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-lg bg-accent-soft border border-[#2C543E] flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4 text-accent" />
            </div>
            <span className="font-display text-[15px] font-semibold tracking-tight text-ink whitespace-nowrap">
              {config.engineName}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            aria-label="Open settings"
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface border border-line text-xs font-medium text-ink-secondary hover:text-ink hover:bg-soft hover:border-line-strong transition-colors whitespace-nowrap shrink-0"
          >
            <Settings className="w-3.5 h-3.5" />
            <span>Settings</span>
          </button>
        </div>
      </header>

      <input
        ref={fileInputRef}
        type="file"
        accept=".apk,.dex"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) void handleUploadFile(file);
          e.target.value = '';
        }}
      />

      {/* Main Workspace */}
      <main className="flex-1 w-full max-w-5xl mx-auto px-5 sm:px-8 py-8 space-y-6">
        {!apkInfo ? (
          /* Initial APK Selection Workspace */
          <div className="pt-8 sm:pt-14 max-w-2xl mx-auto space-y-8">
            <div className="bg-surface border border-line rounded-2xl p-6 space-y-4">
              <div
                role="button"
                tabIndex={0}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragOver(true);
                }}
                onDragLeave={() => setIsDragOver(false)}
                onDrop={handleDrop}
                className={`rounded-xl border border-dashed px-6 py-12 text-center cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                  isDragOver
                    ? 'border-accent bg-selected'
                    : 'border-line-strong bg-soft hover:bg-soft-hover hover:border-[#3A6A50]'
                }`}
              >
                <div className="w-11 h-11 rounded-xl bg-surface border border-line flex items-center justify-center mx-auto">
                  <FolderUp className="w-5 h-5 text-accent" />
                </div>
                <div className="mt-4 text-sm font-medium text-ink">
                  {isLoadingApk ? 'Parsing package...' : 'Drop an APK or DEX file here, or browse'}
                </div>
                <div className="mt-1.5 text-xs text-ink-muted">
                  Processed locally in your browser · Supports multi-DEX APKs and standalone .dex files
                </div>
              </div>

              {loadError && (
                <div className="px-4 py-3 rounded-xl border border-[#4C2A2A] bg-[#241414] text-xs text-[#E28D8D]">
                  {loadError}
                </div>
              )}

              <div className="flex items-center justify-start pt-1 text-xs text-ink-muted">
                <span className="truncate">
                  Output: <span className="font-mono text-ink-secondary">lib{cleanLibName}.so</span> · ARM64, ARM32, x86_64
                </span>
              </div>
            </div>

            {/* Clean Unboxed Feature Strip */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 pt-4 border-t border-line">
              <div>
                <div className="text-xs font-medium text-ink">Class-level dex2c</div>
                <p className="mt-1 text-xs text-ink-muted leading-relaxed">
                  Select classes to move all eligible concrete methods into embedded native code items.
                </p>
              </div>
              <div>
                <div className="text-xs font-medium text-ink">Native v2 Signature Check</div>
                <p className="mt-1 text-xs text-ink-muted leading-relaxed">
                  Verifies signing certificate SHA-256 and 1 MiB chunked digests inside libc-only code.
                </p>
              </div>
              <div>
                <div className="text-xs font-medium text-ink">ZIP Integrity Check</div>
                <p className="mt-1 text-xs text-ink-muted leading-relaxed">
                  Validates Central Directory CRC32, sizes, and entry SHA-256 before method registration.
                </p>
              </div>
            </div>
          </div>
        ) : (
          /* Loaded APK — Class Selection & Build Workspace */
          <>
            {/* Compact Package Header Bar */}
            <section className="bg-surface border border-line rounded-2xl px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <div className="min-w-0 space-y-1">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Layers className="w-4 h-4 text-accent shrink-0" />
                  <h1 className="font-mono text-sm font-semibold text-ink truncate">
                    {apkInfo.fileName}
                  </h1>
                </div>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-ink-secondary">
                  <span className="font-mono">{config.packageName}</span>
                  <span aria-hidden="true" className="text-ink-muted">·</span>
                  <span className="tabular-nums">{(apkInfo.totalSize / 1024).toFixed(1)} KB</span>
                  <span aria-hidden="true" className="text-ink-muted">·</span>
                  <span className="tabular-nums">
                    {apkInfo.dexFiles.length} DEX
                  </span>
                  <span aria-hidden="true" className="text-ink-muted">·</span>
                  <span className="tabular-nums">
                    {protectableClassesCount} protectable classes
                  </span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={isRunning || isLoadingApk}
                className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-soft border border-line text-xs font-medium text-ink-secondary hover:text-ink hover:bg-soft-hover transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Replace APK</span>
              </button>
            </section>

            {/* Class Selector Panel */}
            <section className="bg-surface border border-line rounded-2xl overflow-hidden">
              {/* Selector Header */}
              <div className="px-5 py-4 border-b border-line flex flex-col gap-3.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold text-ink tracking-tight">
                      Select Classes to Protect
                    </h2>
                    <p className="text-xs text-ink-muted mt-0.5">
                      Every eligible concrete method in selected classes is converted to native{' '}
                      <span className="font-mono text-ink-secondary">lib{cleanLibName}.so</span>.
                    </p>
                  </div>

                  <div className="text-xs text-ink-secondary tabular-nums whitespace-nowrap">
                    <span className="font-semibold text-ink">{selectedProtectableClassesCount}</span>{' '}
                    class{selectedProtectableClassesCount === 1 ? '' : 'es'}
                    <span className="mx-2 text-ink-muted">·</span>
                    <span className="font-semibold text-accent">{selectedMethodIds.size}</span>{' '}
                    method{selectedMethodIds.size === 1 ? '' : 's'}
                  </div>
                </div>

                {/* DEX Tabs (shown only for multidex APKs) */}
                {apkInfo.dexFiles.length > 1 && (
                  <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
                    {apkInfo.dexFiles.map((dex, idx) => {
                      const active = idx === activeDexIndex;
                      return (
                        <button
                          key={dex.fileName}
                          type="button"
                          onClick={() => handleSelectDex(idx)}
                          className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors whitespace-nowrap shrink-0 border ${
                            active
                              ? 'bg-selected border-[#3D7C5A] text-ink font-medium'
                              : 'bg-soft border-line text-ink-secondary hover:text-ink hover:bg-soft-hover'
                          }`}
                        >
                          {dex.fileName}
                        </button>
                      );
                    })}
                  </div>
                )}

                {/* Search + Quick Actions */}
                <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                  <div className="relative flex-1 min-w-0">
                    <Search className="w-3.5 h-3.5 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={classSearch}
                      onChange={(e) => setClassSearch(e.target.value)}
                      placeholder="Filter classes by name or package..."
                      className="w-full pl-9 pr-3 py-2 rounded-xl bg-soft border border-line text-xs text-ink placeholder:text-ink-muted focus:outline-none focus:border-accent transition-colors"
                    />
                  </div>

                  <div className="flex items-center gap-3 text-xs whitespace-nowrap shrink-0">
                    <button
                      type="button"
                      onClick={() => setShowProtectableOnly((v) => !v)}
                      className={`px-2.5 py-1.5 rounded-lg border transition-colors ${
                        showProtectableOnly
                          ? 'bg-selected border-[#3D7C5A] text-ink'
                          : 'bg-soft border-line text-ink-secondary hover:text-ink'
                      }`}
                    >
                      Protectable only
                    </button>
                    <button
                      type="button"
                      onClick={handleSelectAllFiltered}
                      className="font-medium text-accent hover:text-accent-hover transition-colors"
                    >
                      Select all
                    </button>
                    <button
                      type="button"
                      onClick={handleClearSelection}
                      className="font-medium text-ink-muted hover:text-ink transition-colors"
                    >
                      Clear
                    </button>
                  </div>
                </div>
              </div>

              {/* Class List Table */}
              <div className="max-h-[420px] overflow-y-auto p-3 space-y-1.5">
                {filteredRows.length === 0 ? (
                  <div className="py-12 text-center text-xs text-ink-muted">
                    No matching classes found in {activeDex?.fileName}.
                  </div>
                ) : (
                  filteredRows.map((row) => {
                    const count = row.eligibleMethodIds.length;
                    const disabled = count === 0;
                    const checked = !disabled && selectedClassNames.has(row.cls.name);

                    return (
                      <button
                        key={row.cls.name}
                        type="button"
                        disabled={disabled}
                        onClick={() => handleToggleClass(row.cls.name, count)}
                        className={`w-full text-left rounded-xl px-3.5 py-3 border transition-colors flex items-center justify-between gap-4 ${
                          disabled
                            ? 'bg-[#101A15] border-transparent opacity-55 cursor-not-allowed'
                            : checked
                            ? 'bg-selected border-[#3D7C5A]'
                            : 'bg-soft border-line hover:bg-soft-hover hover:border-line-strong cursor-pointer'
                        }`}
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <span
                            className={`w-4 h-4 rounded-[5px] border flex items-center justify-center shrink-0 transition-colors ${
                              disabled
                                ? 'border-line bg-transparent'
                                : checked
                                ? 'bg-accent border-accent text-accent-ink'
                                : 'border-line-strong bg-[#0E1813]'
                            }`}
                          >
                            {checked && <Check className="w-3 h-3 stroke-[3]" />}
                          </span>

                          <div className="min-w-0">
                            <div className="flex items-baseline gap-2 min-w-0">
                              <span className="font-mono text-[13px] font-medium text-ink truncate">
                                {row.simpleName}
                              </span>
                              {row.superSimpleName && row.superSimpleName !== 'Object' && (
                                <span className="text-[11px] font-mono text-ink-muted truncate hidden sm:inline">
                                  extends {row.superSimpleName}
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-ink-muted truncate mt-0.5">
                              {row.packageName}
                            </div>
                          </div>
                        </div>

                        <div className="text-right shrink-0 whitespace-nowrap">
                          {disabled ? (
                            <span className="text-[11px] text-ink-muted">
                              {row.isSystemClass ? 'Framework' : 'No eligible methods'}
                            </span>
                          ) : (
                            <span
                              className={`font-mono text-xs tabular-nums ${
                                checked ? 'text-accent font-medium' : 'text-ink-secondary'
                              }`}
                            >
                              {count} method{count === 1 ? '' : 's'}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>

              {/* Action Footer */}
              <div className="px-5 py-4 border-t border-line bg-[#101A15] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-ink-secondary">
                  <Lock className="w-3.5 h-3.5 text-ink-muted shrink-0" />
                  <span className="font-mono">lib{cleanLibName}.so</span>
                  <span className="text-ink-muted">·</span>
                  <span>
                    {[
                      config.enableNativeSignatureVerification && 'Sig v2',
                      config.enableNativeIntegrityVerification && 'Integrity',
                      config.enablePackageNameVerification && 'Package',
                    ]
                      .filter(Boolean)
                      .join(', ') || 'No checks'}
                  </span>
                  <span className="text-ink-muted">·</span>
                  <span>{config.tamperAction === 'sigsegv' ? 'SIGSEGV' : 'Exit(1)'}</span>
                </div>

                <button
                  type="button"
                  onClick={handleStartProtection}
                  disabled={isRunning || selectedMethodIds.size === 0}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-accent hover:bg-accent-hover text-accent-ink text-sm font-semibold transition-colors disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>{isRunning ? 'Protecting...' : 'Protect APK'}</span>
                </button>
              </div>
            </section>

            {/* Build Output */}
            {logs.length > 0 && (
              <section className="bg-[#09100C] border border-line rounded-2xl overflow-hidden">
                <div className="px-5 py-3 border-b border-line flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2 text-xs font-medium text-ink">
                    {buildResult ? (
                      <CheckCircle2 className="w-4 h-4 text-accent" />
                    ) : logs.some((l) => l.level === 'error') ? (
                      <XCircle className="w-4 h-4 text-[#E28D8D]" />
                    ) : null}
                    <span>Build Output</span>
                  </div>
                  <span className="text-[11px] font-mono tabular-nums text-ink-muted">
                    {logs.length} lines
                  </span>
                </div>

                <div className="px-5 py-4 font-mono text-xs leading-relaxed max-h-64 overflow-y-auto space-y-1.5">
                  {logs.map((entry) => (
                    <div
                      key={entry.id}
                      className={
                        entry.level === 'success'
                          ? 'text-[#6CCF96]'
                          : entry.level === 'warning'
                          ? 'text-[#E0C37C]'
                          : entry.level === 'error'
                          ? 'text-[#E28D8D]'
                          : 'text-ink-secondary'
                      }
                    >
                      <span className="text-[#566C5F] mr-2.5 select-none">{entry.time}</span>
                      <span>{entry.message}</span>
                    </div>
                  ))}
                  <div ref={logEndRef} />
                </div>

                {buildResult && signedApkBytes && (
                  <div className="px-5 py-4 bg-surface border-t border-line flex flex-wrap items-center justify-between gap-3">
                    <div className="text-xs text-ink-secondary tabular-nums">
                      <span className="text-ink font-medium">{buildResult.strippedRecords.length}</span>{' '}
                      methods moved to native
                      <span className="mx-2 text-ink-muted">·</span>
                      <span className="font-mono text-ink">
                        {(signedApkBytes.length / 1024).toFixed(1)} KB
                      </span>
                    </div>

                    <div className="flex items-center gap-2.5">
                      <button
                        type="button"
                        onClick={handleDownloadCppSources}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-soft border border-line text-xs font-medium text-ink-secondary hover:text-ink hover:bg-soft-hover transition-colors whitespace-nowrap shrink-0"
                      >
                        <FileCode2 className="w-3.5 h-3.5" />
                        <span>C++ Sources</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleDownloadProtectedApk}
                        disabled={isExporting}
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-accent hover:bg-accent-hover text-accent-ink text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>{isExporting ? 'Exporting...' : 'Download Protected APK'}</span>
                      </button>
                    </div>
                  </div>
                )}
              </section>
            )}
          </>
        )}
      </main>

      <SettingsDrawer
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        config={config}
        onChangeConfig={setConfig}
        attachedNativeLibs={attachedNativeLibs}
        onAttachNativeLib={handleAttachNativeLib}
        onRemoveNativeLib={handleRemoveNativeLib}
      />
    </div>
  );
}

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  FolderUp,
  Play,
  Settings,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { DrawerTab, SettingsDrawer } from './components/SettingsDrawer';
import { loadApkOrDexFile } from './engine/apkLoader';
import { buildSignedAlignedApk, generateSigningIdentity } from './engine/apkSigner';
import { patchBinaryAxmlApplication } from './engine/axmlPatcher';
import { buildProtectedArtifacts } from './engine/dexProtector';
import { ElfAbi } from './engine/elfAssembler';
import { buildNativeShieldElf } from './engine/nativeElfBuilder';
import { generateCustomNdkProject } from './engine/ndkGenerator';
import {
  buildBinaryAxmlManifest,
  buildMinimalResourcesArsc,
  generateSampleApkFile,
} from './engine/sampleApk';
import {
  AttachedNativeLib,
  LoadedApkInfo,
  ProtectionBuildResult,
  ProtectionConfig,
} from './engine/types';
import JSZip from 'jszip';

const INITIAL_CONFIG: ProtectionConfig = {
  engineName: 'DexVanguard',
  nativeLibName: 'vanguard_core',
  vaultAssetName: 'vg_bytecode.vault',
  vaultMagic: 'DVG1',
  packageName: 'com.vaultbank.app',
  originalApplicationClass: 'android.app.Application',
  bootstrapApplicationClass: 'com.vaultbank.app.VanguardBootstrapApp',
  cipherMode: 'custom-arx-256',
  executionStrategy: 'cpp-dalvik-vm',
  encryptSecondaryDex: true,
  stripHeaderMagicInMemory: true,
  useMemfdSealing: true,
  disablePtraceDumpable: true,
  antiRepackagingCertBind: true,
  antiRepackagingDexCrc: true,
  antiFridaSyscallScan: true,
  antiFridaPortProbe: true,
  antiFridaTrampolineCheck: true,
  antiXposedMagiskCheck: true,
  crashOnTamperMode: 'corrupt-kdf-key',
};

interface LogEntry {
  id: number;
  time: string;
  level: 'info' | 'success' | 'warning' | 'error';
  message: string;
}

function nowTime(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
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

export default function App() {
  const [config, setConfig] = useState<ProtectionConfig>(INITIAL_CONFIG);
  const [apkInfo, setApkInfo] = useState<LoadedApkInfo | null>(null);
  const [activeDexIndex, setActiveDexIndex] = useState(0);
  const [selectedMethodIds, setSelectedMethodIds] = useState<Set<string>>(new Set());
  const [attachedNativeLibs, setAttachedNativeLibs] = useState<AttachedNativeLib[]>([]);

  const [isLoadingApk, setIsLoadingApk] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);

  const [isRunning, setIsRunning] = useState(false);
  const [showLogs, setShowLogs] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [buildResult, setBuildResult] = useState<ProtectionBuildResult | null>(null);
  const [signedApkBytes, setSignedApkBytes] = useState<Uint8Array | null>(null);
  const [missingNativeLibInOutput, setMissingNativeLibInOutput] = useState(false);
  const [isExporting, setIsExporting] = useState(false);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('policy');

  const logEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const logSeq = useRef(1);

  useEffect(() => {
    if (showLogs && logEndRef.current) {
      logEndRef.current.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [logs, showLogs]);

  const appendLog = useCallback((message: string, level: LogEntry['level'] = 'info') => {
    setLogs((prev) => [
      ...prev,
      { id: logSeq.current++, time: nowTime(), level, message },
    ]);
  }, []);

  const applyLoadedApk = useCallback((loaded: LoadedApkInfo) => {
    setApkInfo(loaded);
    setActiveDexIndex(0);
    setBuildResult(null);
    setSignedApkBytes(null);
    setMissingNativeLibInOutput(false);
    setLoadError(null);

    if (loaded.detectedPackageName) {
      const detectedPkg = loaded.detectedPackageName;
      const detectedApp = loaded.detectedApplicationClass;
      setConfig((prev) => {
        const defaultApp =
          detectedApp && !detectedApp.endsWith('.VanguardBootstrapApp')
            ? detectedApp
            : 'android.app.Application';
        return {
          ...prev,
          packageName: detectedPkg,
          originalApplicationClass: defaultApp,
          bootstrapApplicationClass: `${detectedPkg}.VanguardBootstrapApp`,
        };
      });
    }

    const firstDex = loaded.dexFiles[0];
    const autoSelected = new Set<string>();
    if (firstDex) {
      for (const cls of firstDex.classes) {
        for (const m of cls.methods) {
          if (
            m.codeItem &&
            !m.isNative &&
            !m.isAbstract &&
            /^(onCreate|onResume|verifyPinChallenge|checkSignatureIntegrity|isPremiumUnlocked|decryptAuthToken|deriveDeviceKey|attachBaseContext|check|verify|auth|login)/i.test(
              m.name
            )
          ) {
            autoSelected.add(m.id);
          }
        }
      }
      if (autoSelected.size === 0) {
        for (const cls of firstDex.classes) {
          for (const m of cls.methods) {
            if (m.codeItem && !m.isNative && !m.isAbstract && m.name !== '<init>') {
              autoSelected.add(m.id);
              if (autoSelected.size >= 5) break;
            }
          }
          if (autoSelected.size >= 5) break;
        }
      }
    }
    setSelectedMethodIds(autoSelected);
  }, []);

  const handleLoadSampleApk = useCallback(async () => {
    setIsLoadingApk(true);
    setLoadError(null);
    try {
      const sample = await generateSampleApkFile();
      const loaded = await loadApkOrDexFile(sample.bytes, sample.fileName);
      applyLoadedApk(loaded);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load sample APK.');
    } finally {
      setIsLoadingApk(false);
    }
  }, [applyLoadedApk]);

  const handleUploadFile = async (file: File) => {
    setIsLoadingApk(true);
    setLoadError(null);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const loaded = await loadApkOrDexFile(buf, file.name);
      applyLoadedApk(loaded);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to parse APK/DEX file.');
    } finally {
      setIsLoadingApk(false);
    }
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

  const handleToggleMethod = (methodId: string) => {
    setSelectedMethodIds((prev) => {
      const next = new Set(prev);
      if (next.has(methodId)) next.delete(methodId);
      else next.add(methodId);
      return next;
    });
  };

  const handleSelectMethodsBatch = (ids: string[], selected: boolean) => {
    setSelectedMethodIds((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (selected) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  };

  const activeDex = apkInfo?.dexFiles[activeDexIndex] ?? null;

  const generatedSources = useMemo(() => {
    return generateCustomNdkProject(config, apkInfo, buildResult);
  }, [config, apkInfo, buildResult]);

  const waitTick = (ms = 110) => new Promise((r) => setTimeout(r, ms));

  const handleStartProtection = async () => {
    if (!apkInfo || !activeDex || isRunning) return;

    setShowLogs(true);
    setIsRunning(true);
    setBuildResult(null);
    setSignedApkBytes(null);
    setMissingNativeLibInOutput(false);
    setLogs([]);

    try {
      appendLog(
        `Initializing ${config.engineName} pipeline for ${apkInfo.fileName} (${(apkInfo.totalSize / 1024).toFixed(1)} KB)...`
      );
      await waitTick(90);

      appendLog(
        `Target package: ${config.packageName} | Original Application: ${config.originalApplicationClass}`
      );
      appendLog(
        `Target DEX ${activeDex.fileName} v${activeDex.header.version} parsed: ${activeDex.classes.length} classes, ${activeDex.concreteMethods} concrete methods.`
      );
      await waitTick(90);

      // Generate the output APK signing key FIRST so the vault KDF & anti-repack check match the signed APK
      const signingIdentity = await generateSigningIdentity(config.engineName);
      appendLog(
        `Binding final APK ECDSA signing certificate SHA-256 (${signingIdentity.certSha256Hex.slice(0, 16)}...) to vault KDF.`
      );
      await waitTick(90);

      appendLog(
        `Stripping ${selectedMethodIds.size} methods (including onCreate) to ACC_NATIVE (0x0100) with code_off = 0...`
      );

      const result = await buildProtectedArtifacts(
        apkInfo,
        activeDex,
        selectedMethodIds,
        config,
        signingIdentity.certSha256Hex
      );

      await waitTick(100);
      for (const rec of result.strippedRecords.slice(0, 6)) {
        appendLog(
          `  -> ${rec.className}.${rec.methodName}${rec.protoSignature} [orig code_off=0x${rec.originalCodeOff.toString(16)} -> native, ${rec.originalCodeByteLength} B wiped]`
        );
      }
      if (result.strippedRecords.length > 6) {
        appendLog(
          `  -> ...and ${result.strippedRecords.length - 6} additional methods moved to encrypted vault.`
        );
      }

      await waitTick(90);
      appendLog(
        `Recomputed ${result.protectedDexName} Adler32 (0x${result.protectedDexParsed.header.checksum.toString(16).padStart(8, '0')}) and SHA-1 signature.`
      );

      await waitTick(90);
      if (config.encryptSecondaryDex) {
        appendLog(
          `Built outer Shell classes.dex (${result.shellDexBytes.length} bytes) for ${config.bootstrapApplicationClass}.`
        );
        appendLog(
          `Encrypted ${result.encryptedDexPayloadsCount} DEFLATE-compressed DEX payload(s) + method bytecode into ${config.vaultAssetName} (${result.vaultBytes.length} bytes).`
        );
      } else {
        appendLog(
          `Encrypted ${result.strippedRecords.length} method records into ${config.vaultAssetName} (${result.vaultBytes.length} bytes).`
        );
      }

      await waitTick(90);
      const patchedApk =
        apkInfo.isApk && apkInfo.rawApkBytes
          ? await JSZip.loadAsync(apkInfo.rawApkBytes)
          : new JSZip();

      const crashActivityClass = `${config.packageName || 'com.vaultbank.app'}.VanguardCrashActivity`;
      if (!apkInfo.isApk) {
        const baseAxml = buildBinaryAxmlManifest(config.packageName, config.engineName);
        patchedApk.file(
          'AndroidManifest.xml',
          config.encryptSecondaryDex
            ? patchBinaryAxmlApplication(
                baseAxml,
                config.bootstrapApplicationClass,
                crashActivityClass
              )
            : baseAxml
        );
        patchedApk.file('resources.arsc', buildMinimalResourcesArsc());
      } else if (config.encryptSecondaryDex) {
        const manifestFile = patchedApk.file('AndroidManifest.xml');
        if (manifestFile) {
          const origAxml = await manifestFile.async('uint8array');
          const patchedAxml = patchBinaryAxmlApplication(
            origAxml,
            config.bootstrapApplicationClass,
            crashActivityClass
          );
          patchedApk.file('AndroidManifest.xml', patchedAxml);
          appendLog(
            `Patched AndroidManifest.xml (<application android:name="${config.bootstrapApplicationClass}">) & registered ${crashActivityClass} (:vg_crash).`
          );
        }
      }

      if (config.encryptSecondaryDex) {
        for (const key of Object.keys(patchedApk.files)) {
          if (/^classes(\d*)\.dex$/i.test(key)) {
            patchedApk.remove(key);
          }
        }
        patchedApk.file('classes.dex', result.shellDexBytes);
        appendLog(
          `Injected built-in Crash Catcher (VanguardCrashHandler + VanguardCrashActivity with Copy button).`
        );
      } else {
        patchedApk.file(result.protectedDexName, result.protectedDexBytes);
      }
      patchedApk.file(`assets/${config.vaultAssetName}`, result.vaultBytes);

      const cleanLibName = config.nativeLibName.replace(/[^a-zA-Z0-9_]/g, '') || 'vanguard_core';
      const targetAbis: ElfAbi[] = ['arm64-v8a', 'armeabi-v7a', 'x86_64'];
      for (const abi of targetAbis) {
        const customOverride = attachedNativeLibs.find((item) => item.abi === abi);
        const soPath = `lib/${abi}/lib${cleanLibName}.so`;
        if (customOverride) {
          patchedApk.file(soPath, customOverride.bytes);
          appendLog(
            `Bundled custom native override ${soPath} (${(customOverride.bytes.length / 1024).toFixed(1)} KB, 16384-byte aligned).`
          );
        } else {
          const generatedSo = buildNativeShieldElf({
            abi,
            config,
            expectedCertSha256Hex: signingIdentity.certSha256Hex,
            strippedRecords: result.strippedRecords,
          });
          patchedApk.file(soPath, generatedSo);
          appendLog(
            `Synthesized multi-ABI native engine ${soPath} (${(generatedSo.length / 1024).toFixed(1)} KB, 16384-byte aligned).`
          );
        }
      }

      const libRegex = new RegExp(`^lib/[^/]+/lib${cleanLibName}\\.so$`, 'i');
      const hasNativeLib = Object.keys(patchedApk.files).some((name) => libRegex.test(name));
      setMissingNativeLibInOutput(!hasNativeLib);

      appendLog(
        `Signing & compressing APK with ECDSA P-256 (Scheme v2 + v1 JAR, DEFLATE-9 + zipalign)...`
      );
      const signedBytes = await buildSignedAlignedApk(
        patchedApk,
        config.engineName,
        apkInfo.rawApkBytes,
        signingIdentity
      );

      await waitTick(70);
      appendLog(
        `Build finished: ${(signedBytes.length / 1024).toFixed(1)} KB signed & aligned APK ready.`,
        'success'
      );
      setBuildResult(result);
      setSignedApkBytes(signedBytes);
    } catch (err) {
      appendLog(
        err instanceof Error ? err.message : 'Protection build failed.',
        'error'
      );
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

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Top Bar: App Name on left + Settings Icon on right */}
      <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
        <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
          {config.engineName || 'DexVanguard'}
        </span>

        <button
          type="button"
          onClick={() => {
            setDrawerTab('policy');
            setDrawerOpen(true);
          }}
          aria-label="Open protection settings"
          title="Protection Settings"
          className="p-2.5 rounded-lg text-slate-600 hover:text-slate-900 hover:bg-slate-100 transition-colors shrink-0"
        >
          <Settings className="w-5 h-5" />
        </button>
      </header>

      {/* Main Centered Protection Workflow */}
      <main className="flex-1 w-full max-w-3xl mx-auto px-4 sm:px-6 py-10 space-y-6">
        {/* APK Selection Box */}
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h1 className="text-base font-semibold text-slate-900">
                Select APK or DEX Package
              </h1>
              <p className="mt-0.5 text-xs text-slate-500">
                Choose an Android <span className="font-mono">.apk</span> or{' '}
                <span className="font-mono">.dex</span> file to encrypt DEX payloads and convert
                selected methods to native <span className="font-mono">lib{config.nativeLibName}.so</span>.
              </p>
            </div>
            <button
              type="button"
              onClick={handleLoadSampleApk}
              disabled={isLoadingApk || isRunning}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              {isLoadingApk ? 'Loading...' : 'Load Sample APK'}
            </button>
          </div>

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
            className={`border border-dashed rounded-xl px-6 py-8 text-center cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
              isDragOver
                ? 'border-blue-600 bg-blue-50/70'
                : apkInfo
                ? 'border-slate-300 bg-slate-50/60 hover:bg-slate-50'
                : 'border-slate-300 bg-slate-50/40 hover:bg-slate-50 hover:border-slate-400'
            }`}
          >
            <FolderUp className="w-7 h-7 text-slate-500 mx-auto" />
            {apkInfo && activeDex ? (
              <div className="mt-3 space-y-1.5">
                <div className="text-sm font-semibold font-mono text-slate-900">
                  {apkInfo.fileName}
                </div>
                <div className="flex flex-wrap items-center justify-center gap-2 text-xs text-slate-500">
                  <span className="tabular-nums">{(apkInfo.totalSize / 1024).toFixed(1)} KB</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{apkInfo.dexFiles.length} DEX file{apkInfo.dexFiles.length === 1 ? '' : 's'}</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{activeDex.classes.length} classes</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums text-blue-700 font-medium">
                    {selectedMethodIds.size} methods queued for ACC_NATIVE
                  </span>
                </div>
                <div className="pt-1 text-xs text-slate-400">
                  Click or drop another APK / DEX to replace
                </div>
              </div>
            ) : (
              <div className="mt-3 space-y-1">
                <div className="text-sm font-medium text-slate-900">
                  {isLoadingApk ? 'Parsing APK binary...' : 'Drop APK or DEX here, or click to browse'}
                </div>
                <div className="text-xs text-slate-500">
                  Parsed locally in your browser — supports multi-DEX APKs and standalone classes.dex
                </div>
              </div>
            )}
          </div>

          {loadError && (
            <div className="p-3 rounded-lg border border-red-200 bg-red-50 text-xs text-red-700">
              {loadError}
            </div>
          )}

          {/* Secondary Configuration Link + Primary Start Button */}
          <div className="pt-1 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500">
              {apkInfo && (
                <button
                  type="button"
                  onClick={() => {
                    setDrawerTab('methods');
                    setDrawerOpen(true);
                  }}
                  className="font-medium text-slate-700 hover:text-blue-700 transition-colors"
                >
                  Select Methods ({selectedMethodIds.size})
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setDrawerTab('ndk');
                  setDrawerOpen(true);
                }}
                className="font-medium text-slate-700 hover:text-blue-700 transition-colors"
              >
                View NDK Sources
              </button>
              <button
                type="button"
                onClick={() => {
                  setDrawerTab('policy');
                  setDrawerOpen(true);
                }}
                className="font-medium text-slate-700 hover:text-blue-700 transition-colors"
              >
                {attachedNativeLibs.length > 0
                  ? `Custom .so Overrides (${attachedNativeLibs.length})`
                  : 'Native .so (Auto 3-ABI)'}
              </button>
            </div>

            <button
              type="button"
              onClick={handleStartProtection}
              disabled={!apkInfo || selectedMethodIds.size === 0 || isRunning || isLoadingApk}
              className="inline-flex items-center justify-center gap-2 px-6 py-2.5 rounded-lg bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-4 h-4 fill-current" />
              <span>{isRunning ? 'Protecting APK...' : 'Start'}</span>
            </button>
          </div>
        </section>

        {/* Live Logs Panel — automatically shown when Start is tapped */}
        {showLogs && (
          <section className="bg-slate-950 text-slate-100 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
                {buildResult ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : logs.some((l) => l.level === 'error') ? (
                  <XCircle className="w-4 h-4 text-red-400" />
                ) : null}
                <span>Build Output</span>
              </div>
              <span className="text-[11px] font-mono tabular-nums text-slate-400">
                {logs.length} lines
              </span>
            </div>

            <div className="p-4 font-mono text-xs leading-relaxed max-h-80 overflow-y-auto space-y-1.5">
              {logs.map((entry) => (
                <div
                  key={entry.id}
                  className={
                    entry.level === 'success'
                      ? 'text-emerald-400'
                      : entry.level === 'warning'
                      ? 'text-amber-300'
                      : entry.level === 'error'
                      ? 'text-red-400'
                      : 'text-slate-300'
                  }
                >
                  <span className="text-slate-500 mr-2.5 select-none">[{entry.time}]</span>
                  <span>{entry.message}</span>
                </div>
              ))}
              <div ref={logEndRef} />
            </div>

            {buildResult && missingNativeLibInOutput && (
              <div className="px-5 py-3 bg-amber-950/60 border-t border-amber-800/70 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs text-amber-200">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    To run on Android without crashing, compile <span className="font-mono">lib{config.nativeLibName}.so</span> from NDK C++ Sources and attach it in Protection Settings, then click Start again.
                  </span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <button
                    type="button"
                    onClick={() => {
                      setDrawerTab('ndk');
                      setDrawerOpen(true);
                    }}
                    className="font-medium text-amber-300 hover:text-white underline whitespace-nowrap"
                  >
                    NDK C++ Sources
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setDrawerTab('policy');
                      setDrawerOpen(true);
                    }}
                    className="font-medium text-amber-300 hover:text-white underline whitespace-nowrap"
                  >
                    Attach .so
                  </button>
                </div>
              </div>
            )}

            {buildResult && (
              <div className="px-5 py-4 bg-slate-900 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={handleDownloadProtectedApk}
                  disabled={isExporting}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{isExporting ? 'Packaging APK...' : 'Download Protected APK'}</span>
                </button>

                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      setDrawerTab('proof');
                      setDrawerOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white whitespace-nowrap shrink-0"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Dump Proof</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setDrawerTab('ndk');
                      setDrawerOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white whitespace-nowrap shrink-0"
                  >
                    <Code2 className="w-3.5 h-3.5" />
                    <span>NDK Code</span>
                  </button>
                </div>
              </div>
            )}
          </section>
        )}
      </main>

      <SettingsDrawer
        open={drawerOpen}
        initialTab={drawerTab}
        onClose={() => setDrawerOpen(false)}
        config={config}
        onChangeConfig={setConfig}
        apkInfo={apkInfo}
        activeDexIndex={activeDexIndex}
        onSelectDexIndex={setActiveDexIndex}
        selectedMethodIds={selectedMethodIds}
        onToggleMethod={handleToggleMethod}
        onSelectMethodsBatch={handleSelectMethodsBatch}
        onUploadFile={handleUploadFile}
        onLoadSampleApk={handleLoadSampleApk}
        isLoadingApk={isLoadingApk}
        loadError={loadError}
        activeDex={activeDex}
        buildResult={buildResult}
        generatedSources={generatedSources}
        onStartProtection={handleStartProtection}
        attachedNativeLibs={attachedNativeLibs}
        onAttachNativeLib={handleAttachNativeLib}
        onRemoveNativeLib={handleRemoveNativeLib}
      />
    </div>
  );
}

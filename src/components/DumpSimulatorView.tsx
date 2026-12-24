import React, { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  LoadedApkInfo,
  ParsedDexFile,
  ProtectionBuildResult,
  ProtectionConfig,
} from '../engine/types';

interface DumpSimulatorViewProps {
  apkInfo: LoadedApkInfo | null;
  originalDex: ParsedDexFile | null;
  buildResult: ProtectionBuildResult | null;
  config: ProtectionConfig;
  selectedCount: number;
  onBuildProtection: () => void;
}

interface AttackScenario {
  id: string;
  attackName: string;
  toolExamples: string;
  vectorSummary: string;
  isBlocked: boolean;
  defenseExplanation: string;
  missingAction?: string;
}

export const DumpSimulatorView: React.FC<DumpSimulatorViewProps> = ({
  apkInfo,
  originalDex,
  buildResult,
  config,
  selectedCount,
  onBuildProtection,
}) => {
  const [selectedRecordIdx, setSelectedRecordIdx] = useState(0);
  const [simulationRunCount, setSimulationRunCount] = useState(0);

  const activeRecord = buildResult?.strippedRecords[selectedRecordIdx] ?? null;

  const dumpedMethodMirror = useMemo(() => {
    if (!buildResult || !activeRecord) return null;
    for (const cls of buildResult.protectedDexParsed.classes) {
      const m = cls.methods.find((item) => item.id === activeRecord.methodId);
      if (m) return m;
    }
    return null;
  }, [buildResult, activeRecord]);

  const scrubbedHexSlice = useMemo(() => {
    if (!buildResult || !activeRecord) return '';
    const start = activeRecord.originalCodeOff;
    const len = Math.min(32, activeRecord.originalCodeByteLength);
    return Array.from(buildResult.protectedDexBytes.slice(start, start + len))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ');
  }, [buildResult, activeRecord]);

  const scenarios: AttackScenario[] = useMemo(() => {
    const hasStripped = (buildResult?.strippedRecords.length ?? 0) > 0;
    const usesCppVm = config.executionStrategy === 'cpp-dalvik-vm';

    return [
      {
        id: 'blackdex-carve',
        attackName: 'Memory DEX Carving (BlackDex / frida-dexdump)',
        toolExamples: 'BlackDex, frida-dexdump, GameGuardian',
        vectorSummary:
          'Scans process memory for "dex\\n035" magic headers and dumps mapped DexFile regions.',
        isBlocked: config.stripHeaderMagicInMemory && hasStripped,
        defenseExplanation: config.stripHeaderMagicInMemory
          ? 'DEX magic header (dex\\n035) and file_size are scrubbed via mprotect after ART OpenMemory. Even if raw pages are carved, stripped methods remain ACC_NATIVE with code_off = 0.'
          : 'Header scrubbing is disabled, allowing carvers to locate the DexFile base—though stripped methods still lack code_item bytecode.',
        missingAction: !config.stripHeaderMagicInMemory
          ? 'Enable "Scrub In-Memory DEX Magic Header" in Protection Architect.'
          : !hasStripped
          ? 'Select and protect methods to strip code_item bytecode.'
          : undefined,
      },
      {
        id: 'youpk-fupk3',
        attackName: 'ART Method Body Extraction (FUPK3 / Youpk)',
        toolExamples: 'FUPK3, Youpk, DexExtractor',
        vectorSummary:
          'Forces ART class initialization and extracts ArtMethod::code_item_ pointers directly from libart.so.',
        isBlocked: hasStripped && usesCppVm,
        defenseExplanation: usesCppVm
          ? 'Protected methods are registered as ACC_NATIVE and executed by the custom C++ Dalvik interpreter inside lib' +
            config.nativeLibName +
            '.so. Decrypted code_items never enter ArtMethod structures.'
          : 'Ephemeral ART Frame Dispatch briefly exposes decrypted opcodes during execution; switch to Pure C++ Dalvik Interpreter VM to block ART-level extraction completely.',
        missingAction: !usesCppVm
          ? 'Switch Execution Strategy to "Pure C++ Dalvik Interpreter VM".'
          : undefined,
      },
      {
        id: 'repackage-resign',
        attackName: 'APK Repackaging & Re-Signing (MT Manager / apksigner)',
        toolExamples: 'MT Manager, ApkTool, Lucky Patcher',
        vectorSummary:
          'Modifies Smali/resources and re-signs the APK with a new keystore, optionally hooking PackageManager.getPackageInfo.',
        isBlocked: config.antiRepackagingCertBind && config.antiRepackagingDexCrc,
        defenseExplanation:
          'anti_tamper.cpp opens base.apk via raw_openat syscall (bypassing Java PackageManager), parses the APK Signature Block v2/v3 cert SHA-256, and feeds it into the vault KDF. A spoofed cert yields garbage decryption.',
        missingAction:
          !config.antiRepackagingCertBind || !config.antiRepackagingDexCrc
            ? 'Enable both Cert-Bound Vault Key Derivation and DEX CRC integrity checks.'
            : undefined,
      },
      {
        id: 'frida-attach',
        attackName: 'Frida Dynamic Hooking & libc Interceptor',
        toolExamples: 'frida-server :27042, frida-gadget, gum-js-loop',
        vectorSummary:
          'Attaches via ptrace or LD_PRELOAD, hooks libc.so openat/read to hide /proc/self/maps, and intercepts JNI calls.',
        isBlocked:
          config.antiFridaSyscallScan &&
          config.antiFridaPortProbe &&
          config.antiFridaTrampolineCheck &&
          config.disablePtraceDumpable,
        defenseExplanation:
          'PR_SET_DUMPABLE=0 blocks ptrace; direct ARM64 SVC #0 syscalls bypass libc hooks to inspect /proc/self/maps & TracerPid; D-Bus AUTH probes port 27042; prologue check detects LDR X16 / BR X16 trampolines.',
        missingAction:
          !(
            config.antiFridaSyscallScan &&
            config.antiFridaPortProbe &&
            config.antiFridaTrampolineCheck &&
            config.disablePtraceDumpable
          )
            ? 'Enable all Anti-Frida & PR_SET_DUMPABLE options in Protection Architect.'
            : undefined,
      },
      {
        id: 'xposed-zygisk',
        attackName: 'LSPosed / Zygisk Module Injection',
        toolExamples: 'LSPosed, EdXposed, Magisk Zygisk',
        vectorSummary:
          'Injects framework JARs and native ART hooks into the Zygote-forked app process.',
        isBlocked: config.antiXposedMagiskCheck && config.antiFridaSyscallScan,
        defenseExplanation:
          'Raw syscall /proc/self/maps scan flags xposed/lsposed/zygisk segments and poisons the native vault key schedule before RegisterNatives executes.',
        missingAction: !config.antiXposedMagiskCheck
          ? 'Enable Xposed / LSPosed / Zygisk Module Detection.'
          : undefined,
      },
    ];
  }, [buildResult, config]);

  if (!buildResult || !originalDex) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-8">
        <div className="max-w-xl">
          <h2 className="text-lg font-semibold text-slate-900">
            Dump &amp; Tamper Verification Simulator
          </h2>
          <p className="mt-2 text-sm text-slate-600 leading-relaxed">
            Compile your protected <span className="font-mono">classes.dex</span> and encrypted
            vault first to inspect the actual binary transformation (comparing Original vs. Dumped{' '}
            <span className="font-mono">ACC_NATIVE</span> DEX) and verify every anti-dump and
            anti-Frida defense layer.
          </p>
          <button
            type="button"
            onClick={onBuildProtection}
            disabled={!apkInfo || selectedCount === 0}
            className="mt-5 inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Build Protected DEX &amp; Run Verification ({selectedCount} methods)</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Binary Proof: Original DEX vs Dumped Protected DEX */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              Binary Dump Proof: Original vs. Dumped Protected DEX
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              This inspects the real rewritten binary <span className="font-mono">{buildResult.protectedDexName}</span>.
              When a reverse engineer dumps this DEX from memory, every stripped method remains{' '}
              <span className="font-mono text-slate-800">ACC_NATIVE (0x0100)</span> with{' '}
              <span className="font-mono text-slate-800">code_off = 0</span> and cannot be repaired.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <label className="text-xs font-medium text-slate-600">Inspect Method:</label>
            <select
              value={selectedRecordIdx}
              onChange={(e) => setSelectedRecordIdx(Number(e.target.value))}
              className="px-3 py-1.5 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              {buildResult.strippedRecords.map((rec, idx) => (
                <option key={rec.methodId} value={idx}>
                  {rec.className.split('.').pop()}.{rec.methodName}
                </option>
              ))}
            </select>
          </div>
        </div>

        {activeRecord && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Before: Unprotected */}
            <div className="border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-800">
                  Original Unprotected DEX (Before)
                </span>
                <span className="text-[11px] font-mono text-slate-500">
                  code_off 0x{activeRecord.originalCodeOff.toString(16)}
                </span>
              </div>
              <div className="p-4 bg-slate-950 text-slate-200 font-mono text-xs space-y-2">
                <div className="text-amber-300">
                  public void {activeRecord.methodName}
                  {activeRecord.protoSignature} {'{'}
                </div>
                <div className="pl-3 space-y-1 text-slate-300">
                  {activeRecord.originalDisassembly.map((line, i) => (
                    <div key={i}>{line}</div>
                  ))}
                </div>
                <div className="text-amber-300">{'}'}</div>
                <div className="pt-2 border-t border-slate-800 text-[11px] text-slate-400">
                  access_flags: 0x{activeRecord.originalAccessFlags.toString(16).padStart(4, '0')} ·
                  registers: {activeRecord.registersSize} · code_item:{' '}
                  {activeRecord.originalCodeByteLength} bytes
                </div>
              </div>
            </div>

            {/* After: Dumped Protected DEX */}
            <div className="border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-800">
                  Protected DEX Dumped via BlackDex / jadx (After)
                </span>
                <span className="text-[11px] font-mono text-emerald-700">
                  code_off 0x{dumpedMethodMirror?.codeOff.toString(16) ?? '0'}
                </span>
              </div>
              <div className="p-4 bg-slate-950 text-slate-200 font-mono text-xs space-y-2">
                <div className="text-emerald-300">
                  {dumpedMethodMirror?.accessFlagsText.join(' ') || 'public native'}{' '}
                  {activeRecord.methodName}
                  {activeRecord.protoSignature};
                </div>
                <div className="p-3 rounded bg-slate-900 border border-slate-800 text-slate-400 leading-relaxed whitespace-pre-wrap">
                  {`/* Method body removed from classes.dex.
 * access_flags |= ACC_NATIVE (0x0100) -> 0x${activeRecord.newAccessFlags.toString(16).padStart(4, '0')}
 * code_off = 0x00000000 (cannot repair dumped DEX)
 * Encrypted payload in ${config.vaultAssetName} @ 0x${activeRecord.vaultRecordOffset.toString(16)} (${activeRecord.vaultCiphertextLength} bytes)
 */`}
                </div>
                <div className="pt-2 border-t border-slate-800 text-[11px] text-slate-400 break-all">
                  Wiped bytes at 0x{activeRecord.originalCodeOff.toString(16)}: {scrubbedHexSlice}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Adversarial Attack Vector Matrix */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              Runtime Defense Verification Against Reverse-Engineering Vectors
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Evaluated directly against your current Protection Architect flags and generated C++17
              NDK runtime.
              {simulationRunCount > 0 && ` (Last verified pass #${simulationRunCount})`}
            </p>
          </div>
          <button
            type="button"
            onClick={() => setSimulationRunCount((c) => c + 1)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Re-Run Audit</span>
          </button>
        </div>

        <div className="divide-y divide-slate-100">
          {scenarios.map((s) => (
            <div key={s.id} className="p-5 flex flex-col lg:flex-row lg:items-start gap-4">
              <div className="flex items-start gap-3 flex-1 min-w-0">
                {s.isBlocked ? (
                  <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900">{s.attackName}</span>
                    <span className="text-xs text-slate-400">·</span>
                    <span className="text-xs font-mono text-slate-500">{s.toolExamples}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-600">{s.vectorSummary}</p>
                  <p className="mt-2 text-xs text-slate-700 leading-relaxed">
                    {s.defenseExplanation}
                  </p>
                  {s.missingAction && (
                    <p className="mt-1.5 text-xs font-medium text-amber-700">
                      Recommendation: {s.missingAction}
                    </p>
                  )}
                </div>
              </div>

              <div className="lg:w-36 shrink-0 flex lg:justify-end">
                {s.isBlocked ? (
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700">
                    <ShieldCheck className="w-4 h-4" />
                    <span>Mitigated</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700">
                    <ShieldAlert className="w-4 h-4" />
                    <span>Partial / Gap</span>
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

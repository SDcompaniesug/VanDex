import React, { useMemo, useState } from 'react';
import {
  CheckSquare,
  FileCode2,
  FolderArchive,
  Search,
  Shield,
  Square,
  Upload,
} from 'lucide-react';
import { LoadedApkInfo, ParsedClass, ParsedMethod } from '../engine/types';

interface DexInspectorViewProps {
  apkInfo: LoadedApkInfo | null;
  activeDexIndex: number;
  onSelectDexIndex: (idx: number) => void;
  selectedMethodIds: Set<string>;
  onToggleMethod: (methodId: string) => void;
  onSelectMethodsBatch: (ids: string[], selected: boolean) => void;
  onUploadFile: (file: File) => void;
  onLoadSampleApk: () => void;
  isLoading: boolean;
  loadError: string | null;
  onBuildProtection: () => void;
}

export const DexInspectorView: React.FC<DexInspectorViewProps> = ({
  apkInfo,
  activeDexIndex,
  onSelectDexIndex,
  selectedMethodIds,
  onToggleMethod,
  onSelectMethodsBatch,
  onUploadFile,
  onLoadSampleApk,
  isLoading,
  loadError,
  onBuildProtection,
}) => {
  const [classSearch, setClassSearch] = useState('');
  const [selectedClassIdx, setSelectedClassIdx] = useState<number>(0);
  const [inspectedMethod, setInspectedMethod] = useState<ParsedMethod | null>(null);

  const activeDex = apkInfo?.dexFiles[activeDexIndex] ?? null;

  const filteredClasses = useMemo(() => {
    if (!activeDex) return [];
    const q = classSearch.trim().toLowerCase();
    if (!q) return activeDex.classes;
    return activeDex.classes.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.methods.some((m) => m.name.toLowerCase().includes(q))
    );
  }, [activeDex, classSearch]);

  const currentClass: ParsedClass | null = useMemo(() => {
    if (filteredClasses.length === 0) return null;
    const found = filteredClasses.find((c) => c.classIdx === selectedClassIdx);
    return found ?? filteredClasses[0];
  }, [filteredClasses, selectedClassIdx]);

  const activeMethod: ParsedMethod | null = useMemo(() => {
    if (inspectedMethod && currentClass?.methods.some((m) => m.id === inspectedMethod.id)) {
      return inspectedMethod;
    }
    return currentClass?.methods.find((m) => m.codeItem !== null) ?? currentClass?.methods[0] ?? null;
  }, [inspectedMethod, currentClass]);

  const selectLifecyclePreset = () => {
    if (!activeDex) return;
    const targets: string[] = [];
    for (const c of activeDex.classes) {
      for (const m of c.methods) {
        if (
          m.codeItem &&
          !m.isNative &&
          !m.isAbstract &&
          /^(onCreate|onResume|onStart|attachBaseContext|check|verify|decrypt|derive|isPremium|sign)/i.test(
            m.name
          )
        ) {
          targets.push(m.id);
        }
      }
    }
    onSelectMethodsBatch(targets, true);
  };

  const selectAllConcrete = (select: boolean) => {
    if (!activeDex) return;
    const targets: string[] = [];
    for (const c of activeDex.classes) {
      for (const m of c.methods) {
        if (m.codeItem && !m.isNative && !m.isAbstract) {
          targets.push(m.id);
        }
      }
    }
    onSelectMethodsBatch(targets, select);
  };

  if (!apkInfo || !activeDex) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-8">
        <div className="max-w-2xl">
          <h2 className="text-xl font-semibold text-slate-900">
            Load an Android APK or DEX Binary
          </h2>
          <p className="mt-2 text-sm text-slate-600 leading-relaxed">
            Upload a compiled <span className="font-mono text-slate-800">.apk</span> or{' '}
            <span className="font-mono text-slate-800">classes.dex</span> file to parse its
            header, class definitions, and Dalvik bytecode, or generate a spec-compliant sample
            APK to test <span className="font-mono text-slate-800">ACC_NATIVE</span> method
            stripping and encrypted vault packaging immediately.
          </p>

          {loadError && (
            <div className="mt-4 p-3 rounded-lg border border-red-200 bg-red-50 text-sm text-red-700">
              {loadError}
            </div>
          )}

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap shrink-0">
              <Upload className="w-4 h-4" />
              <span>{isLoading ? 'Parsing Binary...' : 'Upload APK / DEX'}</span>
              <input
                type="file"
                accept=".apk,.dex"
                className="hidden"
                disabled={isLoading}
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) onUploadFile(file);
                }}
              />
            </label>

            <button
              type="button"
              onClick={onLoadSampleApk}
              disabled={isLoading}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-sm font-medium hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
            >
              <FolderArchive className="w-4 h-4 text-slate-600" />
              <span>Load Sample APK</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Summary Header & File Controls */}
      <div className="bg-white border border-slate-200 rounded-xl p-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="font-mono text-slate-700">{apkInfo.fileName}</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">{(apkInfo.totalSize / 1024).toFixed(1)} KB</span>
              <span aria-hidden="true">·</span>
              <span>DEX v{activeDex.header.version}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">
                Adler32 0x{activeDex.header.checksum.toString(16).padStart(8, '0')}
              </span>
            </div>
            <h2 className="mt-1 text-lg font-semibold text-slate-900">
              Method Selection &amp; Dalvik Bytecode Inspector
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 cursor-pointer whitespace-nowrap shrink-0">
              <Upload className="w-3.5 h-3.5" />
              <span>Replace APK / DEX</span>
              <input
                type="file"
                accept=".apk,.dex"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) onUploadFile(file);
                }}
              />
            </label>

            <button
              type="button"
              onClick={selectLifecyclePreset}
              className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Select Lifecycle &amp; Auth
            </button>

            <button
              type="button"
              onClick={() => selectAllConcrete(true)}
              className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Select All Concrete
            </button>

            <button
              type="button"
              onClick={() => selectAllConcrete(false)}
              className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Clear Selection
            </button>

            <button
              type="button"
              onClick={onBuildProtection}
              disabled={selectedMethodIds.size === 0}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
            >
              <Shield className="w-3.5 h-3.5" />
              <span>Protect {selectedMethodIds.size} Methods</span>
            </button>
          </div>
        </div>

        {/* Multi-DEX tabs if APK contains multiple DEX files */}
        {apkInfo.dexFiles.length > 1 && (
          <div className="mt-4 pt-4 border-t border-slate-100 flex items-center gap-2 overflow-x-auto">
            {apkInfo.dexFiles.map((df, i) => (
              <button
                key={df.fileName}
                type="button"
                onClick={() => onSelectDexIndex(i)}
                className={`px-3 py-1.5 rounded-md text-xs font-mono whitespace-nowrap shrink-0 transition-colors ${
                  i === activeDexIndex
                    ? 'bg-slate-900 text-white'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                {df.fileName} ({df.classes.length} classes)
              </button>
            ))}
          </div>
        )}

        {/* Factual Binary Metrics Strip */}
        <div className="mt-4 pt-4 border-t border-slate-100 grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div>
            <div className="text-xs text-slate-500">Classes Parsed</div>
            <div className="mt-0.5 text-base font-semibold font-mono tabular-nums text-slate-900">
              {activeDex.classes.length}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500">Concrete Methods</div>
            <div className="mt-0.5 text-base font-semibold font-mono tabular-nums text-slate-900">
              {activeDex.concreteMethods}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500">Marked for ACC_NATIVE</div>
            <div className="mt-0.5 text-base font-semibold font-mono tabular-nums text-blue-700">
              {selectedMethodIds.size}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500">Signing Cert SHA-256</div>
            <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-700 truncate">
              {apkInfo.certSha256Hex.slice(0, 20)}...
            </div>
          </div>
        </div>
      </div>

      {/* Split Workspace: Class Explorer (Left) + Method List & Bytecode Inspector (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Class List */}
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-3 border-b border-slate-200">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={classSearch}
                onChange={(e) => setClassSearch(e.target.value)}
                placeholder="Filter classes or methods..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>
          </div>

          <div className="max-h-[540px] overflow-y-auto divide-y divide-slate-100">
            {filteredClasses.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No classes match &ldquo;{classSearch}&rdquo;.
              </div>
            ) : (
              filteredClasses.map((cls) => {
                const isSelected = currentClass?.classIdx === cls.classIdx;
                const selectedInClass = cls.methods.filter((m) =>
                  selectedMethodIds.has(m.id)
                ).length;
                return (
                  <button
                    key={cls.classIdx}
                    type="button"
                    onClick={() => {
                      setSelectedClassIdx(cls.classIdx);
                      setInspectedMethod(null);
                    }}
                    className={`w-full text-left px-4 py-3 transition-colors ${
                      isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`text-xs font-mono font-medium truncate ${
                          isSelected ? 'text-blue-800' : 'text-slate-900'
                        }`}
                      >
                        {cls.name}
                      </span>
                      {selectedInClass > 0 && (
                        <span className="text-[11px] font-mono tabular-nums text-blue-700 shrink-0">
                          {selectedInClass}/{cls.methods.length}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500">
                      <span>{cls.sourceFile}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{cls.methods.length} methods</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Methods Table & Disassembly */}
        <div className="lg:col-span-8 space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-slate-900 truncate font-mono">
                  {currentClass?.name ?? 'No class selected'}
                </h3>
                {currentClass && (
                  <p className="text-xs text-slate-500 truncate">
                    extends {currentClass.superClass} · class_data_off 0x
                    {currentClass.classDataOff.toString(16)}
                  </p>
                )}
              </div>
              {currentClass && (
                <button
                  type="button"
                  onClick={() => {
                    const eligible = currentClass.methods
                      .filter((m) => m.codeItem && !m.isNative && !m.isAbstract)
                      .map((m) => m.id);
                    const allChecked =
                      eligible.length > 0 && eligible.every((id) => selectedMethodIds.has(id));
                    onSelectMethodsBatch(eligible, !allChecked);
                  }}
                  className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0"
                >
                  Toggle Class Methods
                </button>
              )}
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-medium text-slate-500">
                    <th className="py-2.5 pl-4 pr-2 w-10">Protect</th>
                    <th className="py-2.5 px-3">Method Signature</th>
                    <th className="py-2.5 px-3">Flags</th>
                    <th className="py-2.5 px-3 text-right">code_off</th>
                    <th className="py-2.5 pl-3 pr-4 text-right">Insns</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {currentClass?.methods.map((m) => {
                    const canProtect = Boolean(m.codeItem && !m.isNative && !m.isAbstract);
                    const checked = selectedMethodIds.has(m.id);
                    const isActive = activeMethod?.id === m.id;
                    return (
                      <tr
                        key={m.id}
                        onClick={() => setInspectedMethod(m)}
                        className={`cursor-pointer transition-colors ${
                          isActive ? 'bg-blue-50/60' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td
                          className="py-2.5 pl-4 pr-2"
                          onClick={(e) => {
                            e.stopPropagation();
                            if (canProtect) onToggleMethod(m.id);
                          }}
                        >
                          {canProtect ? (
                            <button
                              type="button"
                              aria-label={`Toggle protection for ${m.name}`}
                              className="text-slate-600 hover:text-blue-700 flex items-center"
                            >
                              {checked ? (
                                <CheckSquare className="w-4 h-4 text-blue-700" />
                              ) : (
                                <Square className="w-4 h-4 text-slate-400" />
                              )}
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-400">—</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-900">
                          <span className="font-medium">{m.name}</span>
                          <span className="text-slate-500">{m.protoSignature}</span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-600">
                          {m.isNative ? (
                            <span className="font-mono text-amber-700">native</span>
                          ) : (
                            <span>{m.accessFlagsText.join(' ')}</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-600">
                          {m.codeOff > 0 ? `0x${m.codeOff.toString(16)}` : '0x0'}
                        </td>
                        <td className="py-2.5 pl-3 pr-4 text-right font-mono tabular-nums text-slate-700">
                          {m.codeItem ? `${m.codeItem.insnsSize * 2} B` : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Disassembly & Raw Dalvik Bytes Preview */}
          <div className="bg-slate-950 text-slate-100 rounded-xl border border-slate-800 overflow-hidden">
            <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2 min-w-0">
                <FileCode2 className="w-4 h-4 text-blue-400 shrink-0" />
                <span className="text-xs font-mono text-slate-200 truncate">
                  {activeMethod
                    ? `${activeMethod.className}.${activeMethod.name}${activeMethod.protoSignature}`
                    : 'Select a method'}
                </span>
              </div>
              {activeMethod?.codeItem && (
                <div className="text-[11px] font-mono tabular-nums text-slate-400 shrink-0">
                  regs={activeMethod.codeItem.registersSize} · ins={activeMethod.codeItem.insSize} ·
                  outs={activeMethod.codeItem.outsSize}
                </div>
              )}
            </div>

            <div className="p-4 font-mono text-xs leading-relaxed max-h-64 overflow-y-auto">
              {activeMethod?.codeItem ? (
                <div className="space-y-1">
                  {activeMethod.codeItem.disassembly.map((line, i) => (
                    <div key={i} className="text-slate-200">
                      <span className="text-slate-500 select-none mr-3">{String(i + 1).padStart(2, '0')}</span>
                      <span>{line}</span>
                    </div>
                  ))}
                  <div className="mt-3 pt-3 border-t border-slate-800 text-[11px] text-slate-400 break-all">
                    Raw code_item ({activeMethod.codeItem.rawBytes.length} bytes):{' '}
                    {Array.from(activeMethod.codeItem.rawBytes)
                      .map((b) => b.toString(16).padStart(2, '0'))
                      .join(' ')}
                  </div>
                </div>
              ) : (
                <div className="text-slate-400">
                  {activeMethod?.isNative
                    ? 'Method is already marked ACC_NATIVE (code_off = 0x0). No Dalvik bytecode exists in classes.dex.'
                    : 'Abstract or empty method — no code_item attached.'}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

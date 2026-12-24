import React, { useState } from 'react';
import { Code2, Layers, ShieldCheck, Sliders, X } from 'lucide-react';
import {
  AttachedNativeLib,
  GeneratedSourceFile,
  LoadedApkInfo,
  ParsedDexFile,
  ProtectionBuildResult,
  ProtectionConfig,
} from '../engine/types';
import { DexInspectorView } from './DexInspectorView';
import { DumpSimulatorView } from './DumpSimulatorView';
import { NdkStudioView } from './NdkStudioView';
import { ProtectionArchitectView } from './ProtectionArchitectView';

export type DrawerTab = 'policy' | 'methods' | 'ndk' | 'proof';

interface SettingsDrawerProps {
  open: boolean;
  initialTab?: DrawerTab;
  onClose: () => void;
  config: ProtectionConfig;
  onChangeConfig: (next: ProtectionConfig) => void;
  apkInfo: LoadedApkInfo | null;
  activeDexIndex: number;
  onSelectDexIndex: (idx: number) => void;
  selectedMethodIds: Set<string>;
  onToggleMethod: (methodId: string) => void;
  onSelectMethodsBatch: (ids: string[], selected: boolean) => void;
  onUploadFile: (file: File) => void;
  onLoadSampleApk: () => void;
  isLoadingApk: boolean;
  loadError: string | null;
  activeDex: ParsedDexFile | null;
  buildResult: ProtectionBuildResult | null;
  generatedSources: GeneratedSourceFile[];
  onStartProtection: () => void;
  attachedNativeLibs: AttachedNativeLib[];
  onAttachNativeLib: (abi: string, file: File) => void;
  onRemoveNativeLib: (abi: string) => void;
}

const TABS: { id: DrawerTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'policy', label: 'Protection Settings', icon: Sliders },
  { id: 'methods', label: 'Methods & DEX', icon: Layers },
  { id: 'ndk', label: 'NDK C++ / Java', icon: Code2 },
  { id: 'proof', label: 'Dump Proof & Audit', icon: ShieldCheck },
];

export const SettingsDrawer: React.FC<SettingsDrawerProps> = ({
  open,
  initialTab = 'policy',
  onClose,
  config,
  onChangeConfig,
  apkInfo,
  activeDexIndex,
  onSelectDexIndex,
  selectedMethodIds,
  onToggleMethod,
  onSelectMethodsBatch,
  onUploadFile,
  onLoadSampleApk,
  isLoadingApk,
  loadError,
  activeDex,
  buildResult,
  generatedSources,
  onStartProtection,
  attachedNativeLibs,
  onAttachNativeLib,
  onRemoveNativeLib,
}) => {
  const [tab, setTab] = useState<DrawerTab>(initialTab);

  React.useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="fixed inset-0 bg-slate-950/45 transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      <div
        role="dialog"
        aria-modal="true"
        aria-label="Protection Settings"
        className="relative w-full max-w-5xl bg-slate-50 h-full shadow-2xl border-l border-slate-200 flex flex-col overflow-hidden"
      >
        {/* Drawer Header */}
        <div className="bg-white border-b border-slate-200 px-6 py-4 flex items-center justify-between gap-4 shrink-0">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Protection Configuration &amp; Runtime Inspector
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Customize encryption, native onCreate binding, anti-Frida defenses, and inspect generated NDK files.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close settings"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Drawer Segmented Navigation */}
        <div className="bg-white border-b border-slate-200 px-6 py-2.5 flex items-center gap-1 overflow-x-auto shrink-0">
          {TABS.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-6">
          {tab === 'policy' && (
            <ProtectionArchitectView
              config={config}
              onChange={onChangeConfig}
              onBuildProtection={() => {
                onClose();
                onStartProtection();
              }}
              selectedCount={selectedMethodIds.size}
              attachedNativeLibs={attachedNativeLibs}
              onAttachNativeLib={onAttachNativeLib}
              onRemoveNativeLib={onRemoveNativeLib}
            />
          )}

          {tab === 'methods' && (
            <DexInspectorView
              apkInfo={apkInfo}
              activeDexIndex={activeDexIndex}
              onSelectDexIndex={onSelectDexIndex}
              selectedMethodIds={selectedMethodIds}
              onToggleMethod={onToggleMethod}
              onSelectMethodsBatch={onSelectMethodsBatch}
              onUploadFile={onUploadFile}
              onLoadSampleApk={onLoadSampleApk}
              isLoading={isLoadingApk}
              loadError={loadError}
              onBuildProtection={() => {
                onClose();
                onStartProtection();
              }}
            />
          )}

          {tab === 'ndk' && <NdkStudioView files={generatedSources} />}

          {tab === 'proof' && (
            <DumpSimulatorView
              apkInfo={apkInfo}
              originalDex={activeDex}
              buildResult={buildResult}
              config={config}
              selectedCount={selectedMethodIds.size}
              onBuildProtection={() => {
                onClose();
                onStartProtection();
              }}
            />
          )}
        </div>
      </div>
    </div>
  );
};

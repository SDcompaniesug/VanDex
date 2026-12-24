import React from 'react';
import { Trash2, Upload, X } from 'lucide-react';
import { AttachedNativeLib, ProtectionConfig, TamperAction } from '../engine/types';

interface SettingsDrawerProps {
  open: boolean;
  onClose: () => void;
  config: ProtectionConfig;
  onChangeConfig: (next: ProtectionConfig) => void;
  attachedNativeLibs: AttachedNativeLib[];
  onAttachNativeLib: (abi: string, file: File) => void;
  onRemoveNativeLib: (abi: string) => void;
}

const TARGET_ABIS = ['arm64-v8a', 'armeabi-v7a', 'x86_64'] as const;

interface ToggleRowProps {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

const ToggleRow: React.FC<ToggleRowProps> = ({ id, label, description, checked, onChange }) => (
  <label
    htmlFor={id}
    className="flex items-start justify-between gap-4 rounded-xl bg-soft border border-line px-4 py-3.5 cursor-pointer hover:bg-soft-hover transition-colors"
  >
    <div className="min-w-0">
      <div className="text-sm font-medium text-ink">{label}</div>
      <div className="text-xs text-ink-secondary mt-0.5 leading-relaxed">{description}</div>
    </div>
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-soft ${
        checked ? 'bg-accent border-accent' : 'bg-[#0E1813] border-line-strong'
      }`}
    >
      <span
        className={`pointer-events-none inline-block h-3.5 w-3.5 rounded-full transition-transform translate-y-[2px] ${
          checked ? 'translate-x-[18px] bg-accent-ink' : 'translate-x-[2px] bg-ink-secondary'
        }`}
      />
    </button>
  </label>
);

export const SettingsDrawer: React.FC<SettingsDrawerProps> = ({
  open,
  onClose,
  config,
  onChangeConfig,
  attachedNativeLibs,
  onAttachNativeLib,
  onRemoveNativeLib,
}) => {
  if (!open) return null;

  const cleanLibName = config.nativeLibName.replace(/[^a-zA-Z0-9_]/g, '') || 'vanguard_core';

  const setTamperAction = (action: TamperAction) => {
    onChangeConfig({ ...config, tamperAction: action });
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="fixed inset-0 bg-[#050A07]/65 backdrop-blur-[2px] transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside
        role="dialog"
        aria-modal="true"
        aria-label="Settings"
        className="relative w-full max-w-md h-full bg-[#101A15] border-l border-line flex flex-col overflow-hidden"
      >
        {/* Header */}
        <div className="px-6 py-4 border-b border-line flex items-center justify-between gap-4 shrink-0">
          <div>
            <h2 className="text-base font-semibold text-ink tracking-tight">Settings</h2>
            <p className="text-xs text-ink-secondary mt-0.5">
              Native library output and runtime verification checks.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close settings"
            className="p-2 rounded-lg text-ink-secondary hover:text-ink hover:bg-soft transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {/* Native Library Name */}
          <div className="space-y-2">
            <label htmlFor="native-lib-name" className="block text-xs font-medium text-ink-secondary uppercase tracking-wider">
              Native Library Name
            </label>
            <div className="flex items-center rounded-xl bg-soft border border-line focus-within:border-accent transition-colors overflow-hidden">
              <span className="px-3 py-2.5 text-xs font-mono text-ink-muted bg-[#101A15] border-r border-line select-none">
                lib
              </span>
              <input
                id="native-lib-name"
                type="text"
                value={config.nativeLibName}
                onChange={(e) => {
                  const sanitized = e.target.value.replace(/[^a-zA-Z0-9_]/g, '');
                  onChangeConfig({ ...config, nativeLibName: sanitized });
                }}
                placeholder="vanguard_core"
                className="flex-1 bg-transparent px-3 py-2.5 text-sm font-mono text-ink placeholder:text-ink-muted focus:outline-none"
              />
              <span className="px-3 py-2.5 text-xs font-mono text-ink-muted bg-[#101A15] border-l border-line select-none">
                .so
              </span>
            </div>
            <p className="text-xs text-ink-muted">
              Embedded at <span className="font-mono text-ink-secondary">lib/&lt;abi&gt;/lib{cleanLibName}.so</span> with 16 KB page alignment.
            </p>
          </div>

          {/* Native Verification Toggles */}
          <div className="space-y-2.5">
            <div className="text-xs font-medium text-ink-secondary uppercase tracking-wider">
              Runtime Verification
            </div>
            <ToggleRow
              id="toggle-sig"
              label="Signature Verification"
              description="Verify APK Signature Scheme v2 certificate SHA-256 and 1 MiB chunked content digest in native code."
              checked={config.enableNativeSignatureVerification}
              onChange={(checked) =>
                onChangeConfig({ ...config, enableNativeSignatureVerification: checked })
              }
            />
            <ToggleRow
              id="toggle-integrity"
              label="Integrity Verification"
              description="Verify ZIP Central Directory CRC32, sizes, and SHA-256 hashes of manifest and DEX entries."
              checked={config.enableNativeIntegrityVerification}
              onChange={(checked) =>
                onChangeConfig({ ...config, enableNativeIntegrityVerification: checked })
              }
            />
            <ToggleRow
              id="toggle-pkg"
              label="Package Name Verification"
              description="Reject execution if the installed package name does not match the original APK."
              checked={config.enablePackageNameVerification}
              onChange={(checked) =>
                onChangeConfig({ ...config, enablePackageNameVerification: checked })
              }
            />
          </div>

          {/* Tamper Response */}
          <div className="space-y-2.5">
            <div className="text-xs font-medium text-ink-secondary uppercase tracking-wider">
              On Tamper Detected
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              {(
                [
                  { id: 'exit', title: 'Exit Process', desc: 'Calls _exit(1) immediately' },
                  { id: 'sigsegv', title: 'SIGSEGV Trap', desc: 'Dereferences null pointer' },
                ] as { id: TamperAction; title: string; desc: string }[]
              ).map((item) => {
                const active = config.tamperAction === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setTamperAction(item.id)}
                    className={`rounded-xl border px-3.5 py-3 text-left transition-colors ${
                      active
                        ? 'bg-selected border-[#3E7E5B] text-ink'
                        : 'bg-soft border-line text-ink-secondary hover:bg-soft-hover hover:text-ink'
                    }`}
                  >
                    <div className="text-sm font-medium text-ink">{item.title}</div>
                    <div className="text-[11px] text-ink-muted mt-0.5">{item.desc}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Optional Custom .so Override */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="text-xs font-medium text-ink-secondary uppercase tracking-wider">
                Custom .so Overrides
              </div>
              <span className="text-[11px] text-ink-muted">Optional</span>
            </div>
            <div className="rounded-xl bg-soft border border-line divide-y divide-line overflow-hidden">
              {TARGET_ABIS.map((abi) => {
                const custom = attachedNativeLibs.find((item) => item.abi === abi);
                return (
                  <div
                    key={abi}
                    className="px-4 py-3 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-medium text-ink">{abi}</div>
                      <div className="text-[11px] text-ink-muted truncate mt-0.5">
                        {custom
                          ? `${custom.fileName} (${(custom.bytes.length / 1024).toFixed(1)} KB)`
                          : `Built-in lib${cleanLibName}.so`}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {custom && (
                        <button
                          type="button"
                          onClick={() => onRemoveNativeLib(abi)}
                          aria-label={`Remove ${abi} override`}
                          className="p-1.5 rounded-lg text-ink-muted hover:text-[#E28D8D] hover:bg-[#291717] transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                      <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#101A15] border border-line-strong text-xs text-ink-secondary hover:text-ink hover:border-[#3E7E5B] cursor-pointer transition-colors whitespace-nowrap">
                        <Upload className="w-3 h-3" />
                        <span>{custom ? 'Replace' : 'Upload'}</span>
                        <input
                          type="file"
                          accept=".so"
                          className="hidden"
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            if (f) onAttachNativeLib(abi, f);
                            e.target.value = '';
                          }}
                        />
                      </label>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-4 border-t border-line shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="w-full py-2.5 px-4 rounded-xl bg-accent hover:bg-accent-hover text-accent-ink text-sm font-semibold transition-colors"
          >
            Done
          </button>
        </div>
      </aside>
    </div>
  );
};

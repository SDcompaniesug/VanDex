import React, { useRef, useState } from 'react';
import { Shield, Trash2, Upload } from 'lucide-react';
import {
  AttachedNativeLib,
  CipherMode,
  ExecutionStrategy,
  ProtectionConfig,
} from '../engine/types';

interface ProtectionArchitectViewProps {
  config: ProtectionConfig;
  onChange: (next: ProtectionConfig) => void;
  onBuildProtection: () => void;
  selectedCount: number;
  attachedNativeLibs: AttachedNativeLib[];
  onAttachNativeLib: (abi: string, file: File) => void;
  onRemoveNativeLib: (abi: string) => void;
}

interface ToggleRowProps {
  label: string;
  detail: string;
  checked: boolean;
  onToggle: (val: boolean) => void;
}

const ToggleRow: React.FC<ToggleRowProps> = ({ label, detail, checked, onToggle }) => (
  <label className="flex items-start justify-between gap-4 py-3.5 cursor-pointer group">
    <div className="min-w-0">
      <div className="text-sm font-medium text-slate-900 group-hover:text-blue-700 transition-colors">
        {label}
      </div>
      <div className="mt-0.5 text-xs text-slate-500 leading-relaxed">{detail}</div>
    </div>
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onToggle(!checked)}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 ${
        checked ? 'bg-blue-700' : 'bg-slate-300'
      }`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
          checked ? 'translate-x-4.5' : 'translate-x-1'
        }`}
      />
    </button>
  </label>
);

export const ProtectionArchitectView: React.FC<ProtectionArchitectViewProps> = ({
  config,
  onChange,
  onBuildProtection,
  selectedCount,
  attachedNativeLibs,
  onAttachNativeLib,
  onRemoveNativeLib,
}) => {
  const [selectedAbi, setSelectedAbi] = useState<'arm64-v8a' | 'armeabi-v7a' | 'x86_64'>('arm64-v8a');
  const soInputRef = useRef<HTMLInputElement | null>(null);

  const update = <K extends keyof ProtectionConfig>(key: K, value: ProtectionConfig[K]) => {
    onChange({ ...config, [key]: value });
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Custom Protection Architecture
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Configure your from-scratch binary format, native execution strategy, anti-DEX-dumping,
            and anti-Frida defenses. Every setting updates the generated C++17 NDK runtime.
          </p>
        </div>
        <button
          type="button"
          onClick={onBuildProtection}
          disabled={selectedCount === 0}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
        >
          <Shield className="w-4 h-4" />
          <span>Compile Protected DEX ({selectedCount})</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* 1. Engine Identity & Custom Binary Format */}
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              01. Custom Engine Identity &amp; Vault Format
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Unique namespaces, ELF library name, and custom 4-byte binary magic prevent static
              signature matching against commercial packers.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Engine Namespace
              </label>
              <input
                type="text"
                value={config.engineName}
                onChange={(e) => update('engineName', e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Native Library Name (.so)
              </label>
              <input
                type="text"
                value={config.nativeLibName}
                onChange={(e) => update('nativeLibName', e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Vault Asset Filename
              </label>
              <input
                type="text"
                value={config.vaultAssetName}
                onChange={(e) => update('vaultAssetName', e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                4-Byte Header Magic
              </label>
              <input
                type="text"
                maxLength={4}
                value={config.vaultMagic}
                onChange={(e) => update('vaultMagic', e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Bootstrap Application Class
              </label>
              <input
                type="text"
                value={config.bootstrapApplicationClass}
                onChange={(e) => update('bootstrapApplicationClass', e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Original Application Class
              </label>
              <input
                type="text"
                value={config.originalApplicationClass}
                onChange={(e) => update('originalApplicationClass', e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>
          </div>

          {/* Native .so Attachment */}
          <div className="pt-3 border-t border-slate-100 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-medium text-slate-700">
                  Compiled Native Engine Binaries (lib{config.nativeLibName || 'vanguard_core'}.so)
                </div>
                <p className="text-[11px] text-slate-500">
                  Auto-synthesized for <span className="font-mono">arm64-v8a</span>,{' '}
                  <span className="font-mono">armeabi-v7a</span>, and{' '}
                  <span className="font-mono">x86_64</span> during every build. Upload a custom{' '}
                  <span className="font-mono">.so</span> below only if you want to override an ABI.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedAbi}
                onChange={(e) =>
                  setSelectedAbi(e.target.value as 'arm64-v8a' | 'armeabi-v7a' | 'x86_64')
                }
                className="px-2.5 py-1.5 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="arm64-v8a">arm64-v8a</option>
                <option value="armeabi-v7a">armeabi-v7a</option>
                <option value="x86_64">x86_64</option>
              </select>

              <input
                ref={soInputRef}
                type="file"
                accept=".so"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) onAttachNativeLib(selectedAbi, file);
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                onClick={() => soInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-xs font-medium text-slate-700 transition-colors"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Attach .so for {selectedAbi}</span>
              </button>
            </div>

            {attachedNativeLibs.length > 0 && (
              <div className="space-y-1.5 pt-1">
                {attachedNativeLibs.map((lib) => (
                  <div
                    key={lib.abi}
                    className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 text-xs"
                  >
                    <span className="font-mono text-slate-700 truncate">
                      lib/{lib.abi}/lib{config.nativeLibName || 'vanguard_core'}.so (
                      {(lib.bytes.length / 1024).toFixed(1)} KB)
                    </span>
                    <button
                      type="button"
                      onClick={() => onRemoveNativeLib(lib.abi)}
                      aria-label={`Remove ${lib.abi} native library`}
                      className="text-slate-400 hover:text-red-600 p-1"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* 2. Native Execution & Cipher Strategy */}
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              02. Native Method Execution &amp; Vault Cipher
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Control how stripped <span className="font-mono">ACC_NATIVE</span> methods execute
              after <span className="font-mono">RegisterNatives</span> binding.
            </p>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-2">
              Native Dispatch Strategy
            </label>
            <div className="grid grid-cols-1 gap-2">
              {(
                [
                  {
                    id: 'cpp-dalvik-vm',
                    title: 'Pure C++ Dalvik Interpreter VM (Recommended)',
                    desc: 'Executes decrypted Dalvik code_items directly in C++ via JNIEnv. Decrypted opcodes never touch ArtMethod or DexFile memory, defeating FUPK3 and Youpk.',
                  },
                  {
                    id: 'ephemeral-art-restore',
                    title: 'Ephemeral ART Frame Dispatch + Zero-Scrub',
                    desc: 'Lower call overhead by temporarily mapping the code_item for the active call frame and immediately wiping memory upon return.',
                  },
                ] as { id: ExecutionStrategy; title: string; desc: string }[]
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => update('executionStrategy', opt.id)}
                  className={`text-left p-3 rounded-lg border transition-colors ${
                    config.executionStrategy === opt.id
                      ? 'border-blue-600 bg-blue-50/60'
                      : 'border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  <div className="text-xs font-semibold text-slate-900">{opt.title}</div>
                  <div className="mt-1 text-xs text-slate-600 leading-relaxed">{opt.desc}</div>
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Vault Stream / AEAD Cipher
              </label>
              <select
                value={config.cipherMode}
                onChange={(e) => update('cipherMode', e.target.value as CipherMode)}
                className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="custom-arx-256">Custom ARX-256 + SHA-256 MAC</option>
                <option value="chacha20-poly1305">ChaCha20-ARX + 128-bit Tag</option>
                <option value="aes-256-ctr-hmac">AES-256-GCM (WebCrypto / BoringSSL)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Tamper Response Policy
              </label>
              <select
                value={config.crashOnTamperMode}
                onChange={(e) =>
                  update(
                    'crashOnTamperMode',
                    e.target.value as ProtectionConfig['crashOnTamperMode']
                  )
                }
                className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="corrupt-kdf-key">Poison KDF Key (Unpatchable Decrypt Fail)</option>
                <option value="sigsegv-trap">SIGSEGV Null-Trap</option>
                <option value="silent-exit">Immediate _exit(137)</option>
              </select>
            </div>
          </div>
        </section>

        {/* 3. Anti-DEX-Recovery & Dynamic Loading */}
        <section className="bg-white border border-slate-200 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-900">
            03. Anti-DEX-Recovery &amp; In-Memory Dynamic Loading
          </h3>
          <div className="mt-2 divide-y divide-slate-100">
            <ToggleRow
              label="Scrub In-Memory DEX Magic Header"
              detail="After libart.so parses the DexFile, mprotect the mapping RW, zero out dex\\n035 and file_size bytes, and restore RO to break BlackDex & frida-dexdump."
              checked={config.stripHeaderMagicInMemory}
              onToggle={(v) => update('stripHeaderMagicInMemory', v)}
            />
            <ToggleRow
              label="Full DEX Encryption + InMemoryDexClassLoader Shell (Jiagu Style)"
              detail="Encrypts all original classes*.dex inside the vault and replaces the APK's outer classes.dex with the BootstrapApplication shell. At launch, lib*.so decrypts the DEXes into ByteBuffer[] and swaps LoadedApk.mClassLoader."
              checked={config.encryptSecondaryDex}
              onToggle={(v) => update('encryptSecondaryDex', v)}
            />
            <ToggleRow
              label="Seal Anonymous Memory Descriptors"
              detail="Apply F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL to prevent ptrace or fd re-writes."
              checked={config.useMemfdSealing}
              onToggle={(v) => update('useMemfdSealing', v)}
            />
            <ToggleRow
              label="Disable Process Dumpability (PR_SET_DUMPABLE = 0)"
              detail="Blocks non-root ptrace attach, core dumps, and /proc/self/mem dumping via direct raw_prctl syscall."
              checked={config.disablePtraceDumpable}
              onToggle={(v) => update('disablePtraceDumpable', v)}
            />
          </div>
        </section>

        {/* 4. Anti-Repackaging & Anti-Frida */}
        <section className="bg-white border border-slate-200 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-900">
            04. Anti-Repackaging &amp; Anti-Frida / Anti-Hook
          </h3>
          <div className="mt-2 divide-y divide-slate-100">
            <ToggleRow
              label="Cert-Bound Vault Key Derivation (Native EOCD Parser)"
              detail="Reads base.apk signing certificate directly via raw_openat syscall (bypassing PackageManager hooks) and mixes its SHA-256 into the decryption key."
              checked={config.antiRepackagingCertBind}
              onToggle={(v) => update('antiRepackagingCertBind', v)}
            />
            <ToggleRow
              label="Verify DEX Adler32 & Manifest Integrity"
              detail="Validates classes.dex checksum inside native code before RegisterNatives binds protected methods."
              checked={config.antiRepackagingDexCrc}
              onToggle={(v) => update('antiRepackagingDexCrc', v)}
            />
            <ToggleRow
              label="Direct ARM64 SVC #0 /proc/self/maps Scanner"
              detail="Uses inline SVC #0 syscalls to scan /proc/self/maps and TracerPid without calling libc.so openat/read, bypassing Frida Interceptor hooks."
              checked={config.antiFridaSyscallScan}
              onToggle={(v) => update('antiFridaSyscallScan', v)}
            />
            <ToggleRow
              label="Frida D-Bus Port Probe (27042 / 27043)"
              detail="Sends non-blocking D-Bus AUTH handshake on loopback ports to detect active frida-server daemons."
              checked={config.antiFridaPortProbe}
              onToggle={(v) => update('antiFridaPortProbe', v)}
            />
            <ToggleRow
              label="ARM64 Inline Hook Trampoline Verification"
              detail="Inspects openat, dlsym, and JNI prologues for LDR X16 / BR X16 and unconditional branch patches."
              checked={config.antiFridaTrampolineCheck}
              onToggle={(v) => update('antiFridaTrampolineCheck', v)}
            />
            <ToggleRow
              label="Xposed / LSPosed / Zygisk Module Detection"
              detail="Flags injected ART hooking frameworks and anonymous RWX ELF segments mapped into the process."
              checked={config.antiXposedMagiskCheck}
              onToggle={(v) => update('antiXposedMagiskCheck', v)}
            />
          </div>
        </section>
      </div>
    </div>
  );
};

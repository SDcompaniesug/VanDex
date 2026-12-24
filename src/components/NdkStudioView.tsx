import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, Search } from 'lucide-react';
import JSZip from 'jszip';
import { GeneratedSourceFile } from '../engine/types';

interface NdkStudioViewProps {
  files: GeneratedSourceFile[];
}

export const NdkStudioView: React.FC<NdkStudioViewProps> = ({ files }) => {
  const [activePath, setActivePath] = useState<string>(files[0]?.path ?? '');
  const [filterText, setFilterText] = useState('');
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [isZipping, setIsZipping] = useState(false);

  const filteredFiles = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return files;
    return files.filter(
      (f) => f.path.toLowerCase().includes(q) || f.content.toLowerCase().includes(q)
    );
  }, [files, filterText]);

  const activeFile = useMemo(() => {
    return files.find((f) => f.path === activePath) ?? filteredFiles[0] ?? files[0] ?? null;
  }, [files, filteredFiles, activePath]);

  const handleCopy = async () => {
    if (!activeFile) return;
    await navigator.clipboard.writeText(activeFile.content);
    setCopiedPath(activeFile.path);
    setTimeout(() => setCopiedPath(null), 1800);
  };

  const handleDownloadNdkZip = async () => {
    setIsZipping(true);
    try {
      const zip = new JSZip();
      for (const f of files) {
        zip.file(f.path, f.content);
      }
      const bytes = await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' });
      const copy = new Uint8Array(bytes.length);
      copy.set(bytes);
      const blob = new Blob([copy.buffer], { type: 'application/zip' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'dexvanguard-ndk-cpp17.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } finally {
      setIsZipping(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Generated C++17 NDK &amp; Java Runtime Sources
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Compile with Android NDK / CMake (<span className="font-mono">arm64-v8a</span> /{' '}
            <span className="font-mono">armeabi-v7a</span>), then attach the built{' '}
            <span className="font-mono">.so</span> in Protection Settings. Only{' '}
            <span className="font-mono">JNI_OnLoad</span> is exported in{' '}
            <span className="font-mono">symbols.map</span>.
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadNdkZip}
          disabled={isZipping || files.length === 0}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
        >
          <Download className="w-3.5 h-3.5" />
          <span>{isZipping ? 'Packaging...' : 'Download C++ NDK Project'}</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* File Tree */}
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-3 border-b border-slate-200">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Search source files..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>
          </div>

          <div className="divide-y divide-slate-100 max-h-[600px] overflow-y-auto">
            {filteredFiles.map((file) => {
              const selected = activeFile?.path === file.path;
              const shortName = file.path.split('/').pop() || file.path;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setActivePath(file.path)}
                  className={`w-full text-left px-4 py-3 transition-colors ${
                    selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`text-xs font-mono font-medium truncate ${
                        selected ? 'text-blue-800' : 'text-slate-900'
                      }`}
                    >
                      {shortName}
                    </span>
                    <span className="text-[11px] font-mono text-slate-400 shrink-0">
                      {file.content.split('\n').length} lines
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 truncate">{file.path}</div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Code Viewer */}
        <div className="lg:col-span-8 bg-slate-950 text-slate-100 border border-slate-800 rounded-xl overflow-hidden">
          {activeFile ? (
            <>
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <FileCode2 className="w-4 h-4 text-blue-400 shrink-0" />
                    <span className="text-xs font-mono font-medium text-slate-100 truncate">
                      {activeFile.path}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400 truncate">
                    {activeFile.description}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition-colors whitespace-nowrap shrink-0"
                >
                  {copiedPath === activeFile.path ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy File</span>
                    </>
                  )}
                </button>
              </div>

              <div className="p-4 overflow-x-auto max-h-[600px] overflow-y-auto">
                <pre className="text-xs font-mono leading-relaxed text-slate-200">
                  {activeFile.content.split('\n').map((line, idx) => (
                    <div key={idx} className="table-row">
                      <span className="table-cell pr-4 text-right text-slate-600 select-none w-10">
                        {idx + 1}
                      </span>
                      <span className="table-cell whitespace-pre">{line}</span>
                    </div>
                  ))}
                </pre>
              </div>
            </>
          ) : (
            <div className="p-8 text-center text-xs text-slate-400">No source file selected.</div>
          )}
        </div>
      </div>
    </div>
  );
};

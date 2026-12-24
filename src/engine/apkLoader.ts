import JSZip from 'jszip';
import { inspectBinaryAxml } from './axmlPatcher';
import { computeSha256Hex, parseDexBuffer } from './dexParser';
import { LoadedApkInfo, ParsedDexFile } from './types';

export async function loadApkOrDexFile(
  bytes: Uint8Array,
  fileName: string
): Promise<LoadedApkInfo> {
  const lower = fileName.toLowerCase();

  // Direct .dex upload
  if (lower.endsWith('.dex') || (bytes.length >= 4 && bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0a)) {
    const parsed = parseDexBuffer(bytes, fileName);
    const pseudoCert = await computeSha256Hex(bytes.slice(0, Math.min(256, bytes.length)));
    return {
      fileName,
      isApk: false,
      totalSize: bytes.length,
      dexFiles: [parsed],
      manifestFound: false,
      certFiles: [],
      certSha256Hex: pseudoCert,
      nativeAbis: [],
      allEntriesCount: 1,
    };
  }

  // .apk / .zip archive
  const zip = await JSZip.loadAsync(bytes);
  const entryNames = Object.keys(zip.files);

  const dexEntryNames = entryNames
    .filter((name) => /^classes(\d*)\.dex$/i.test(name))
    .sort((a, b) => {
      const numA = parseInt(a.replace(/\D/g, '') || '1', 10);
      const numB = parseInt(b.replace(/\D/g, '') || '1', 10);
      return numA - numB;
    });

  if (dexEntryNames.length === 0) {
    throw new Error('No classes.dex files found inside this APK archive.');
  }

  const dexFiles: ParsedDexFile[] = [];
  for (const dexName of dexEntryNames) {
    const dexBytes = await zip.files[dexName].async('uint8array');
    dexFiles.push(parseDexBuffer(dexBytes, dexName));
  }

  const manifestFound = entryNames.includes('AndroidManifest.xml');
  let detectedPackageName: string | null = null;
  let detectedApplicationClass: string | null = null;
  if (manifestFound) {
    const axmlBytes = await zip.files['AndroidManifest.xml'].async('uint8array');
    const meta = inspectBinaryAxml(axmlBytes);
    detectedPackageName = meta.packageName;
    detectedApplicationClass = meta.applicationClassName;
  }

  const certFiles = entryNames.filter((n) =>
    /^META-INF\/.*\.(RSA|DSA|EC)$/i.test(n)
  );

  let certSha256Hex = '';
  if (certFiles.length > 0) {
    const certData = await zip.files[certFiles[0]].async('uint8array');
    certSha256Hex = await computeSha256Hex(certData);
  } else {
    certSha256Hex = await computeSha256Hex(
      new TextEncoder().encode(`UNSIGNED_APK:${fileName}:${bytes.length}`)
    );
  }

  const abiSet = new Set<string>();
  for (const n of entryNames) {
    const match = n.match(/^lib\/([^/]+)\//);
    if (match) abiSet.add(match[1]);
  }

  return {
    fileName,
    isApk: true,
    totalSize: bytes.length,
    dexFiles,
    manifestFound,
    detectedPackageName,
    detectedApplicationClass,
    certFiles,
    certSha256Hex,
    nativeAbis: Array.from(abiSet),
    allEntriesCount: entryNames.length,
    rawApkBytes: bytes,
  };
}

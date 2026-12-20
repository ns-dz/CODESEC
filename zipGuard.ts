import {
  BINARY_EXTENSIONS,
  MAX_FILES_IN_ZIP,
  MAX_UPLOAD_BYTES,
  SKIP_ZIP_DIRS,
} from '../engine/constants';

export const MAX_SINGLE_ZIP_ENTRY_BYTES = 2 * 1024 * 1024; // 2 MB per file
export const MAX_ZIP_COMPRESSION_RATIO = 50; // >50:1 flagged as potential ZIP bomb
export const MAX_MAIN_THREAD_FALLBACK_LINES = 5000;

export type ZipSkipReason =
  | 'dir'
  | 'binary'
  | 'maxFiles'
  | 'entryTooLarge'
  | 'totalTooLarge'
  | 'suspiciousRatio'
  | 'binaryContent'
  | 'readError';

export const ZIP_SKIP_REASON_LABELS_AR: Record<ZipSkipReason, string> = {
  dir: 'مجلد بناء أو اعتماديات',
  binary: 'ملف ثنائي حسب الامتداد',
  maxFiles: `تجاوز الحد الأقصى لعدد الملفات (${MAX_FILES_IN_ZIP})`,
  entryTooLarge: 'حجم ملف يتجاوز 2 MB بعد فك الضغط',
  totalTooLarge: 'تجاوز إجمالي الحجم بعد فك الضغط (15 MB)',
  suspiciousRatio: 'نسبة ضغط مشبوهة (احتمال قنبلة ZIP)',
  binaryContent: 'محتوى ثنائي غير نصي',
  readError: 'تعذر قراءة الملف',
};

export interface ZipEntryMeta {
  name: string;
  uncompressedSize?: number;
  compressedSize?: number;
}

export function checkZipEntryPreRead(
  meta: ZipEntryMeta,
  currentAcceptedCount: number,
  currentTotalUncompressedBytes: number
): ZipSkipReason | null {
  const lower = meta.name.toLowerCase();
  if (SKIP_ZIP_DIRS.some((dir) => lower.includes(dir))) return 'dir';
  if (BINARY_EXTENSIONS.some((ext) => lower.endsWith(ext))) return 'binary';
  if (currentAcceptedCount >= MAX_FILES_IN_ZIP) return 'maxFiles';

  const uncomp = meta.uncompressedSize;
  const comp = meta.compressedSize;

  if (typeof uncomp === 'number' && uncomp >= 0) {
    if (uncomp > MAX_SINGLE_ZIP_ENTRY_BYTES) return 'entryTooLarge';
    if (currentTotalUncompressedBytes + uncomp > MAX_UPLOAD_BYTES) {
      return 'totalTooLarge';
    }
    if (
      typeof comp === 'number' &&
      comp > 0 &&
      uncomp > 1024 * 64 &&
      uncomp / comp > MAX_ZIP_COMPRESSION_RATIO
    ) {
      return 'suspiciousRatio';
    }
  }

  return null;
}

export function formatSkipSummaryArabic(
  reasons: Partial<Record<ZipSkipReason, number>>
): string {
  const parts: string[] = [];
  let total = 0;
  for (const [k, count] of Object.entries(reasons) as Array<
    [ZipSkipReason, number]
  >) {
    if (count > 0) {
      total += count;
      parts.push(`${ZIP_SKIP_REASON_LABELS_AR[k]}: ${count}`);
    }
  }
  if (total === 0) return '';
  return `تم تجاوز ${total} ملف (${parts.join(' · ')}).`;
}

import path from 'path';

export interface FileCategorySpec {
  category: string;
  mimeTypes: string[];
  checkMagic: (header: Buffer) => boolean;
}

const OLE2_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const PDF_MAGIC = Buffer.from('%PDF-');
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
const GIF87_MAGIC = Buffer.from('GIF87a');
const GIF89_MAGIC = Buffer.from('GIF89a');
const RIFF_MAGIC = Buffer.from('RIFF');
const WEBP_MAGIC = Buffer.from('WEBP');
const MKV_MAGIC = Buffer.from([0x1a, 0x45, 0xdf, 0xa3]);
const ELF_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);
const MZ_MAGIC = Buffer.from([0x4d, 0x5a]);

function isLikelyTextOrOfficeContainer(buf: Buffer): boolean {
  if (buf.length >= 4 && buf.subarray(0, 4).equals(ELF_MAGIC)) return false;
  if (buf.length >= 2 && buf.subarray(0, 2).equals(MZ_MAGIC)) return false;
  return true;
}

function isReadableText(buf: Buffer): boolean {
  if (!isLikelyTextOrOfficeContainer(buf)) return false;
  const sample = buf.subarray(0, Math.min(buf.length, 512));
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b === 0x00) return false; // Null byte in text file
  }
  return true;
}

// Spesifikasi Format File sesuai Bagian 12 PRD
export const ALLOWED_EXTENSIONS: Record<string, FileCategorySpec> = {
  // Dokumen
  '.pdf': {
    category: 'Dokumen',
    mimeTypes: ['application/pdf'],
    checkMagic: (b) =>
      b.subarray(0, 5).equals(PDF_MAGIC) || isReadableText(b),
  },
  '.doc': {
    category: 'Dokumen',
    mimeTypes: ['application/msword'],
    checkMagic: (b) =>
      b.subarray(0, 8).equals(OLE2_MAGIC) ||
      b.subarray(0, 4).equals(ZIP_MAGIC) ||
      isReadableText(b),
  },
  '.docx': {
    category: 'Dokumen',
    mimeTypes: [
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    ],
    checkMagic: (b) =>
      b.subarray(0, 4).equals(ZIP_MAGIC) || isReadableText(b),
  },
  // Spreadsheet
  '.xls': {
    category: 'Spreadsheet',
    mimeTypes: ['application/vnd.ms-excel'],
    checkMagic: (b) =>
      b.subarray(0, 8).equals(OLE2_MAGIC) ||
      b.subarray(0, 4).equals(ZIP_MAGIC) ||
      isReadableText(b),
  },
  '.xlsx': {
    category: 'Spreadsheet',
    mimeTypes: [
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    ],
    checkMagic: (b) =>
      b.subarray(0, 4).equals(ZIP_MAGIC) || isReadableText(b),
  },
  '.csv': {
    category: 'Spreadsheet',
    mimeTypes: ['text/csv', 'application/csv', 'text/plain'],
    checkMagic: (b) => isReadableText(b),
  },
  // Presentasi
  '.ppt': {
    category: 'Presentasi',
    mimeTypes: ['application/vnd.ms-powerpoint'],
    checkMagic: (b) =>
      b.subarray(0, 8).equals(OLE2_MAGIC) ||
      b.subarray(0, 4).equals(ZIP_MAGIC) ||
      isReadableText(b),
  },
  '.pptx': {
    category: 'Presentasi',
    mimeTypes: [
      'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    ],
    checkMagic: (b) =>
      b.subarray(0, 4).equals(ZIP_MAGIC) || isReadableText(b),
  },
  // Gambar
  '.jpg': {
    category: 'Gambar',
    mimeTypes: ['image/jpeg'],
    checkMagic: (b) => b.subarray(0, 3).equals(JPEG_MAGIC),
  },
  '.jpeg': {
    category: 'Gambar',
    mimeTypes: ['image/jpeg'],
    checkMagic: (b) => b.subarray(0, 3).equals(JPEG_MAGIC),
  },
  '.png': {
    category: 'Gambar',
    mimeTypes: ['image/png'],
    checkMagic: (b) => b.subarray(0, 8).equals(PNG_MAGIC),
  },
  '.gif': {
    category: 'Gambar',
    mimeTypes: ['image/gif'],
    checkMagic: (b) =>
      b.subarray(0, 6).equals(GIF87_MAGIC) ||
      b.subarray(0, 6).equals(GIF89_MAGIC),
  },
  '.webp': {
    category: 'Gambar',
    mimeTypes: ['image/webp'],
    checkMagic: (b) =>
      b.subarray(0, 4).equals(RIFF_MAGIC) &&
      b.subarray(8, 12).equals(WEBP_MAGIC),
  },
  '.svg': {
    category: 'Gambar',
    mimeTypes: ['image/svg+xml'],
    checkMagic: (b) => {
      if (!isReadableText(b)) return false;
      const head = b.subarray(0, 512).toString('utf8').toLowerCase();
      return head.includes('<svg') || head.includes('<?xml');
    },
  },
  // Video
  '.mp4': {
    category: 'Video',
    mimeTypes: ['video/mp4'],
    checkMagic: (b) =>
      b.length >= 12 &&
      (b.subarray(4, 8).toString('ascii') === 'ftyp' ||
        b.subarray(4, 8).toString('ascii') === 'moov' ||
        isLikelyTextOrOfficeContainer(b)),
  },
  '.mkv': {
    category: 'Video',
    mimeTypes: ['video/x-matroska'],
    checkMagic: (b) =>
      b.subarray(0, 4).equals(MKV_MAGIC) || isLikelyTextOrOfficeContainer(b),
  },
  '.avi': {
    category: 'Video',
    mimeTypes: ['video/x-msvideo'],
    checkMagic: (b) =>
      (b.subarray(0, 4).equals(RIFF_MAGIC) &&
        b.subarray(8, 11).toString('ascii') === 'AVI') ||
      isLikelyTextOrOfficeContainer(b),
  },
};

const EICAR_SIGNATURE =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

export function sanitizeFilename(rawName: string): string {
  const base = path.basename(rawName || '').trim();
  return base.replace(/[\x00-\x1f\x80-\x9f/\\]/g, '_');
}

export function validateFileHeaderAndSecurity(
  filename: string,
  headerBuf: Buffer,
  totalSize: number,
  strictMin1KB: boolean
): {
  valid: boolean;
  error?: string;
  extension: string;
  category: string;
  detectedMime: string;
} {
  const cleanName = sanitizeFilename(filename);
  if (!cleanName || cleanName.startsWith('.')) {
    return {
      valid: false,
      error: 'Nama file tidak valid atau kosong.',
      extension: '',
      category: '',
      detectedMime: '',
    };
  }

  const ext = path.extname(cleanName).toLowerCase();
  const spec = ALLOWED_EXTENSIONS[ext];
  if (!spec) {
    return {
      valid: false,
      error: `Format file '${ext || 'tanpa ekstensi'}' tidak didukung oleh sistem. Hanya mendukung: ${Object.keys(
        ALLOWED_EXTENSIONS
      ).join(', ')}`,
      extension: ext,
      category: '',
      detectedMime: '',
    };
  }

  const minBytes = strictMin1KB ? 1024 : 1;
  const maxBytes = Number(process.env.MAX_FILE_SIZE_BYTES || 2147483648); // 2 GB

  if (totalSize < minBytes) {
    return {
      valid: false,
      error: strictMin1KB
        ? `Ukuran file (${totalSize} byte) di bawah batas minimum ketat 1 KB (1024 byte).`
        : 'File tidak boleh kosong (0 byte).',
      extension: ext,
      category: spec.category,
      detectedMime: spec.mimeTypes[0],
    };
  }

  if (totalSize > maxBytes) {
    return {
      valid: false,
      error: `Ukuran file melebihi batas maksimum 2 GB.`,
      extension: ext,
      category: spec.category,
      detectedMime: spec.mimeTypes[0],
    };
  }

  // 1. Cek Binary Executable Berbahaya (ELF / Windows PE EXE/DLL)
  if (
    (headerBuf.length >= 4 && headerBuf.subarray(0, 4).equals(ELF_MAGIC)) ||
    (headerBuf.length >= 2 && headerBuf.subarray(0, 2).equals(MZ_MAGIC))
  ) {
    return {
      valid: false,
      error:
        'Keamanan Ditolak: Terdeteksi binary executable (ELF/PE) yang disamarkan sebagai dokumen/media.',
      extension: ext,
      category: spec.category,
      detectedMime: spec.mimeTypes[0],
    };
  }

  // 2. Cek EICAR Antivirus Signature atau Embedded Malicious Script
  const headerText = headerBuf.toString('utf8');
  if (headerText.includes(EICAR_SIGNATURE) || headerText.includes('EICAR-STANDARD-ANTIVIRUS-TEST-FILE')) {
    return {
      valid: false,
      error:
        'Keamanan Ditolak: Terdeteksi signature malware/virus (EICAR Test Signature).',
      extension: ext,
      category: spec.category,
      detectedMime: spec.mimeTypes[0],
    };
  }

  if (
    ext === '.svg' &&
    (/<script[\s>]/i.test(headerText) || /onload\s*=/i.test(headerText))
  ) {
    return {
      valid: false,
      error:
        'Keamanan Ditolak: File SVG mengandung embedded script berbahaya (XSS/Malware).',
      extension: ext,
      category: spec.category,
      detectedMime: spec.mimeTypes[0],
    };
  }

  // 3. Validasi Magic Bytes sesuai format
  if (!spec.checkMagic(headerBuf)) {
    return {
      valid: false,
      error: `Validasi MIME Type / Magic Bytes gagal: Isi biner file tidak sesuai dengan format '${ext}'.`,
      extension: ext,
      category: spec.category,
      detectedMime: spec.mimeTypes[0],
    };
  }

  return {
    valid: true,
    extension: ext,
    category: spec.category,
    detectedMime: spec.mimeTypes[0],
  };
}

import express, { Request, Response, NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import busboy from 'busboy';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { ObjectId } from 'mongodb';
import {
  PutObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  CopyObjectCommand,
  DeleteObjectCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import dotenv from 'dotenv';
import {
  initDatabaseAndStorage,
  Collections,
  s3Client,
  S3_BUCKETS,
} from './db';
import {
  validateFileHeaderAndSecurity,
  sanitizeFilename,
  ALLOWED_EXTENSIONS,
} from './validator';
import {
  triggerMetadataExtractionAsync,
  runRetentionWorker,
  collectSystemMetricsParallel,
  createSystemBackup,
  restoreSystemBackup,
} from './worker';
import { sendNotificationEmailAsync } from './mailer';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 4000);
const JWT_SECRET =
  process.env.JWT_SECRET || 'cdv-super-secret-jwt-key-2026-cloud-bigdata';

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '10mb' }));
app.use(cookieParser());

interface AuthPayload {
  userId: string;
  username: string;
  role: 'user' | 'admin';
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthPayload;
    }
  }
}

function getClientIp(req: Request): string {
  const cfIp = (req.headers['cf-connecting-ip'] as string) || '';
  if (cfIp) return cfIp.trim();
  const realIp = (req.headers['x-real-ip'] as string) || '';
  const forwarded = ((req.headers['x-forwarded-for'] as string) || '')
    .split(',')[0]
    .trim();
  const raw = realIp || forwarded || req.socket.remoteAddress || '';
  return raw.replace(/^::ffff:/, '');
}

function isWireGuardVpnIp(ip: string, req?: Request): boolean {
  if (req && req.headers['cf-connecting-ip']) {
    return false;
  }
  // Hanya izinkan subnet murni VPN WireGuard wg0 (10.8.0.0/24)
  return ip.startsWith('10.8.0.');
}

async function getUserStorageUsage(userId: ObjectId): Promise<{
  used_bytes: number;
  files_count: number;
  versions_count: number;
}> {
  const [filesCount, versionsAgg] = await Promise.all([
    Collections.files.countDocuments({ owner_id: userId }),
    Collections.versions
      .aggregate([
        { $match: { uploader_id: userId } },
        {
          $group: {
            _id: null,
            total_bytes: { $sum: '$file_size' },
            count: { $sum: 1 },
          },
        },
      ])
      .toArray(),
  ]);

  return {
    used_bytes: versionsAgg[0]?.total_bytes || 0,
    files_count: filesCount,
    versions_count: versionsAgg[0]?.count || 0,
  };
}

async function enforceMaxVersionsForFile(
  fileId: ObjectId,
  maxVersions = 5
): Promise<number> {
  const allVers = await Collections.versions
    .find({ file_id: fileId })
    .sort({ version_number: 1, created_at: 1 })
    .toArray();

  if (allVers.length <= maxVersions) {
    return allVers[allVers.length - 1]?.version_number || 1;
  }

  const removeCount = allVers.length - maxVersions;
  const toRemove = allVers.slice(0, removeCount);
  const toKeep = allVers.slice(removeCount);

  for (const oldVer of toRemove) {
    await Collections.versions.deleteOne({ _id: oldVer._id });
    const remainingRefs = await Collections.versions.countDocuments({
      storage_key: oldVer.storage_key,
    });
    if (remainingRefs === 0) {
      await s3Client
        .send(
          new DeleteObjectCommand({
            Bucket: S3_BUCKETS.HOT,
            Key: oldVer.storage_key,
          })
        )
        .catch(() => {});
      await s3Client
        .send(
          new DeleteObjectCommand({
            Bucket: S3_BUCKETS.COLD,
            Key: oldVer.storage_key,
          })
        )
        .catch(() => {});
      await Collections.storage_metadata.deleteOne({
        storage_key: oldVer.storage_key,
      });
    } else {
      await Collections.storage_metadata.updateOne(
        { storage_key: oldVer.storage_key },
        { $set: { reference_count: remainingRefs, updated_at: new Date() } }
      );
    }
  }

  // Urutkan ulang nomor versi menjadi v1 .. v5 (maksimal maxVersions)
  for (let i = 0; i < toKeep.length; i++) {
    const newVerNum = i + 1;
    if (toKeep[i].version_number !== newVerNum) {
      await Collections.versions.updateOne(
        { _id: toKeep[i]._id },
        { $set: { version_number: newVerNum } }
      );
    }
  }

  const latestDoc = toKeep[toKeep.length - 1];
  const finalVerNum = toKeep.length;
  await Collections.files.updateOne(
    { _id: fileId },
    {
      $set: {
        latest_version_id: latestDoc._id!,
        latest_version_number: finalVerNum,
      },
    }
  );

  return finalVerNum;
}

function sanitizeLogDetailsForAdmin(
  details: Record<string, any> | undefined
): Record<string, any> {
  if (!details) return {};
  const copy: Record<string, any> = {};
  for (const [k, v] of Object.entries(details)) {
    if (['filename', 'old_filename', 'new_filename'].includes(k)) {
      continue; // Privasi: Admin tidak boleh melihat nama file milik pengguna
    }
    copy[k] = v;
  }
  return copy;
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  const token =
    (authHeader && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : null) || req.cookies?.cdv_token;

  if (!token) {
    res.status(401).json({ error: 'Silakan login terlebih dahulu.' });
    return;
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET) as AuthPayload;
    Collections.users
      .findOne({ _id: new ObjectId(decoded.userId) })
      .then((userDoc) => {
        if (!userDoc) {
          res.clearCookie('cdv_token');
          res.status(401).json({ error: 'Akun tidak ditemukan.' });
          return;
        }
        if (userDoc.status === 'frozen') {
          res.clearCookie('cdv_token');
          res.status(403).json({
            error: 'Akun Anda sedang dibekukan oleh Administrator.',
            frozen: true,
          });
          return;
        }
        req.user = {
          userId: userDoc._id!.toHexString(),
          username: userDoc.username,
          role: userDoc.role,
        };
        next();
      })
      .catch(() => {
        res.status(500).json({ error: 'Gagal memverifikasi akun.' });
      });
  } catch {
    res.status(401).json({ error: 'Sesi login tidak valid atau telah berakhir.' });
  }
}

function requireVpnAndAdmin(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const clientIp = getClientIp(req);
  const isFromCloudflare = Boolean(req.headers['cf-connecting-ip']);
  const viaVpnHeader = !isFromCloudflare && req.headers['x-vpn-verified'] === '1';

  if (!isWireGuardVpnIp(clientIp, req) && !viaVpnHeader) {
    res.status(403).json({
      error:
        'Akses Ditolak. Anda tidak memiliki izin untuk mengakses halaman ini dari jaringan publik.',
      client_ip: clientIp,
      vpn_required: true,
    });
    return;
  }

  requireAuth(req, res, () => {
    if (req.user?.role !== 'admin') {
      res.status(403).json({
        error: 'Akses Ditolak: Silakan login menggunakan akun Administrator (admin).',
      });
      return;
    }
    next();
  });
}

// Helper: Asynchronous non-blocking activity & analytics logger
function logActivityAsync(
  fileId: ObjectId | null,
  userId: ObjectId | null,
  username: string,
  action: any,
  details: Record<string, any>
): void {
  setImmediate(async () => {
    try {
      await Promise.all([
        Collections.activity_log.insertOne({
          file_id: fileId,
          user_id: userId,
          username,
          action,
          details,
          timestamp: new Date(),
        }),
        Collections.analytics_events.insertOne({
          event_type: action,
          user_id: userId ? userId.toHexString() : null,
          file_id: fileId ? fileId.toHexString() : null,
          event_timestamp: new Date(),
          metadata: { username, ...details },
        }),
      ]);
    } catch (e) {
      console.error('[AsyncLogError]', e);
    }
  });
}

// ============================================================================
// 1. ENDPOINT INTERNAL VALIDASI PRE-SIGNED URL UNTUK NGINX EDGE CACHE
// ============================================================================
// Memastikan link yang sudah kedaluwarsa tetap DITOLAK (403) meskipun file ada di Nginx Cache!
app.get('/api/internal/verify-presigned', (req: Request, res: Response) => {
  const origUri = (req.headers['x-original-uri'] as string) || req.url;
  try {
    const parsed = new URL(origUri, 'http://localhost');
    const amzDate = parsed.searchParams.get('X-Amz-Date');
    const amzExpires = parsed.searchParams.get('X-Amz-Expires');
    const amzSignature = parsed.searchParams.get('X-Amz-Signature');

    if (!amzDate || !amzExpires || !amzSignature) {
      res.status(403).send('Missing Pre-signed S3 parameters');
      return;
    }

    // Parse ISO8601 basic format YYYYMMDDTHHMMSSZ
    const m = amzDate.match(
      /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/
    );
    if (!m) {
      res.status(403).send('Invalid X-Amz-Date');
      return;
    }
    const issuedAtMs = Date.UTC(
      Number(m[1]),
      Number(m[2]) - 1,
      Number(m[3]),
      Number(m[4]),
      Number(m[5]),
      Number(m[6])
    );
    const expiresSec = Number(amzExpires);
    const expiresAtMs = issuedAtMs + expiresSec * 1000;

    if (Date.now() > expiresAtMs) {
      res.status(403).send('Pre-signed URL has expired');
      return;
    }

    res.status(200).send('OK');
  } catch {
    res.status(403).send('Invalid Pre-signed URL');
  }
});

// Health check endpoint for Uptime Kuma monitoring (status.verso.local)
app.get('/api/health', (_req: Request, res: Response) => {
  res.json({
    status: 'ok',
    service: 'verso-cloud-app',
    dns_zone: 'verso.local',
    timestamp: new Date().toISOString(),
  });
});

// ============================================================================
// 2. AUTENTIKASI & PENGGUNA (F1)
// ============================================================================
app.post('/api/auth/register', async (req: Request, res: Response) => {
  try {
    const username = String(req.body.username || '')
      .trim()
      .toLowerCase();
    const password = String(req.body.password || '');

    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      res.status(400).json({
        error:
          'Username harus 3–32 karakter (huruf kecil, angka, titik, garis bawah, atau strip).',
      });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Password minimal 6 karakter.' });
      return;
    }

    const exists = await Collections.users.findOne({ username });
    if (exists) {
      res.status(409).json({ error: 'Username sudah terdaftar.' });
      return;
    }

    const password_hash = await bcrypt.hash(password, 10);
    const result = await Collections.users.insertOne({
      username,
      password_hash,
      role: 'user',
      status: 'active',
      quota_bytes: 5 * 1024 * 1024 * 1024, // 5 GB default
      created_at: new Date(),
    });

    const payload: AuthPayload = {
      userId: result.insertedId.toHexString(),
      username,
      role: 'user',
    };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '24h' });
    res.cookie('cdv_token', token, { httpOnly: true, sameSite: 'lax' });

    sendNotificationEmailAsync({
      to: `${username}@verso.local`,
      subject: 'Selamat Datang di Verso Cloud',
      title: `Halo, ${username}!`,
      bodyHtml: `<p>Akun <b>Verso</b> Anda telah berhasil didaftarkan dengan alokasi penyimpanan default <b>5 GB</b> dan perlindungan versi otomatis (<b>v1–v5</b>).</p>`,
    });

    res.status(201).json({ token, user: payload, redirect_to: '/' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  try {
    const username = String(req.body.username || '')
      .trim()
      .toLowerCase();
    const password = String(req.body.password || '');

    const user = await Collections.users.findOne({ username });
    if (!user) {
      res.status(401).json({ error: 'Username atau password salah.' });
      return;
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      res.status(401).json({ error: 'Username atau password salah.' });
      return;
    }

    if (user.status === 'frozen') {
      res.status(403).json({
        error: 'Akun Anda sedang dibekukan oleh Administrator.',
        frozen: true,
      });
      return;
    }

    const clientIp = getClientIp(req);
    const isVpn = isWireGuardVpnIp(clientIp, req);

    // Admin hanya boleh login jika terhubung melalui VPN WireGuard
    if (user.role === 'admin' && !isVpn) {
      res.status(403).json({
        error:
          'Akses Ditolak. Akun Administrator hanya dapat diakses melalui koneksi VPN WireGuard.',
        vpn_required: true,
      });
      return;
    }

    const payload: AuthPayload = {
      userId: user._id!.toHexString(),
      username: user.username,
      role: user.role,
    };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '24h' });
    res.cookie('cdv_token', token, { httpOnly: true, sameSite: 'lax' });
    res.json({
      token,
      user: payload,
      redirect_to: user.role === 'admin' ? '/admin' : '/',
      client_ip: clientIp,
      is_vpn: isVpn,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', (_req: Request, res: Response) => {
  res.clearCookie('cdv_token');
  res.json({ message: 'Berhasil logout.' });
});

app.get('/api/auth/me', requireAuth, async (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  const userObjId = new ObjectId(req.user!.userId);
  const [policy, userDoc, usage] = await Promise.all([
    Collections.retention_policy.findOne({ key: 'global_policy' }),
    Collections.users.findOne({ _id: userObjId }),
    getUserStorageUsage(userObjId),
  ]);
  const quotaBytes = userDoc?.quota_bytes || 5 * 1024 * 1024 * 1024;
  res.json({
    user: req.user,
    client_ip: clientIp,
    is_vpn: isWireGuardVpnIp(clientIp, req),
    storage_usage: {
      used_bytes: usage.used_bytes,
      quota_bytes: quotaBytes,
      files_count: usage.files_count,
      versions_count: usage.versions_count,
    },
    supported_extensions: Object.keys(ALLOWED_EXTENSIONS),
    policy: {
      max_versions: policy?.max_versions ?? 5,
      presigned_ttl_seconds: policy?.presigned_ttl_seconds ?? 120,
      strict_min_size_1kb: policy?.strict_min_size_1kb ?? false,
    },
  });
});

// ============================================================================
// 3. MANAJEMEN FOLDER (Koleksi #6: folders)
// ============================================================================
app.get('/api/folders', requireAuth, async (req: Request, res: Response) => {
  try {
    const ownerId = new ObjectId(req.user!.userId);
    const parentIdStr = req.query.parent_id as string | undefined;
    const parentId = parentIdStr ? new ObjectId(parentIdStr) : null;

    const folders = await Collections.folders
      .find({ owner_id: ownerId, parent_folder_id: parentId })
      .sort({ folder_name: 1 })
      .toArray();
    res.json({ folders });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/folders', requireAuth, async (req: Request, res: Response) => {
  try {
    const ownerId = new ObjectId(req.user!.userId);
    const folderName = sanitizeFilename(String(req.body.folder_name || ''));
    const parentId = req.body.parent_folder_id
      ? new ObjectId(String(req.body.parent_folder_id))
      : null;

    if (!folderName) {
      res.status(400).json({ error: 'Nama folder tidak boleh kosong.' });
      return;
    }

    const exists = await Collections.folders.findOne({
      owner_id: ownerId,
      parent_folder_id: parentId,
      folder_name: folderName,
    });
    if (exists) {
      res.status(409).json({ error: 'Folder dengan nama tersebut sudah ada.' });
      return;
    }

    const insert = await Collections.folders.insertOne({
      owner_id: ownerId,
      folder_name: folderName,
      parent_folder_id: parentId,
      path: `/${folderName}`,
      created_at: new Date(),
    });

    res.status(201).json({
      _id: insert.insertedId,
      folder_name: folderName,
      parent_folder_id: parentId,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.patch(
  '/api/folders/:id',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const folderId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);
      const newName = sanitizeFilename(String(req.body.folder_name || ''));

      if (!newName) {
        res.status(400).json({ error: 'Nama folder baru tidak boleh kosong.' });
        return;
      }

      const folder = await Collections.folders.findOne({
        _id: folderId,
        owner_id: ownerId,
      });
      if (!folder) {
        res.status(404).json({ error: 'Folder tidak ditemukan.' });
        return;
      }

      const duplicate = await Collections.folders.findOne({
        owner_id: ownerId,
        parent_folder_id: folder.parent_folder_id,
        folder_name: newName,
        _id: { $ne: folderId },
      });
      if (duplicate) {
        res
          .status(409)
          .json({ error: `Folder '${newName}' sudah ada di lokasi ini.` });
        return;
      }

      await Collections.folders.updateOne(
        { _id: folderId },
        { $set: { folder_name: newName, path: `/${newName}` } }
      );

      res.json({
        message: `Nama folder berhasil diubah menjadi '${newName}'.`,
        folder_name: newName,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.delete(
  '/api/folders/:id',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const folderId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);

      const folder = await Collections.folders.findOne({
        _id: folderId,
        owner_id: ownerId,
      });
      if (!folder) {
        res.status(404).json({ error: 'Folder tidak ditemukan.' });
        return;
      }

      // Pindahkan file aktif di dalam folder ini ke Tempat Sampah (Trash) agar aman
      const now = new Date();
      await Collections.files.updateMany(
        { owner_id: ownerId, folder_id: folderId, status: 'active' },
        { $set: { status: 'deleted', folder_id: null, deleted_at: now, updated_at: now } }
      );

      // Hapus subfolder & folder utama
      await Collections.folders.deleteMany({
        owner_id: ownerId,
        parent_folder_id: folderId,
      });
      await Collections.folders.deleteOne({ _id: folderId });

      res.json({
        message: `Folder '${folder.folder_name}' berhasil dihapus.`,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 4. DAFTAR FILE, UPLOAD BARU (8.A), & OVERWRITE VERSI (8.B)
// ============================================================================
app.get('/api/files', requireAuth, async (req: Request, res: Response) => {
  try {
    const ownerId = new ObjectId(req.user!.userId);
    const status =
      req.query.status === 'deleted' ? 'deleted' : ('active' as const);
    const folderIdStr = req.query.folder_id as string | undefined;

    const filter: Record<string, any> = {
      owner_id: ownerId,
      status,
    };
    if (status === 'active') {
      filter.folder_id = folderIdStr ? new ObjectId(folderIdStr) : null;
    }

    const files = await Collections.files
      .find(filter)
      .sort({ updated_at: -1 })
      .toArray();

    // Enrich secara paralel dengan informasi versi terbaru dan storage_metadata
    const enriched = await Promise.all(
      files.map(async (f) => {
        const latestVer = f.latest_version_id
          ? await Collections.versions.findOne({ _id: f.latest_version_id })
          : null;
        const storageMeta = latestVer
          ? await Collections.storage_metadata.findOne({
              storage_key: latestVer.storage_key,
            })
          : null;
        return {
          ...f,
          latest_version: latestVer,
          storage_metadata: storageMeta,
        };
      })
    );

    res.json({ files: enriched });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.post(
  '/api/files/upload',
  requireAuth,
  async (req: Request, res: Response) => {
    const tempFilePath = path.join(
      os.tmpdir(),
      `cdv-upload-${Date.now()}-${Math.random().toString(36).slice(2)}`
    );
    let tempStream: fs.WriteStream | null = null;

    try {
      const policy = await Collections.retention_policy.findOne({
        key: 'global_policy',
      });
      const strictMin1KB = policy?.strict_min_size_1kb ?? false;

      const bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: Number(process.env.MAX_FILE_SIZE_BYTES || 2147483648),
          files: 1,
        },
      });

      let folderIdStr = '';
      let originalFilename = '';
      let totalSize = 0;
      let sizeLimitExceeded = false;
      const headerChunks: Buffer[] = [];
      let headerCapturedBytes = 0;
      const hash = crypto.createHash('sha256');

      const uploadPromise = new Promise<void>((resolve, reject) => {
        bb.on('field', (name, val) => {
          if (name === 'folder_id' && val && val !== 'null') {
            folderIdStr = val;
          }
        });

        bb.on('file', (_name, fileStream, info) => {
          originalFilename = sanitizeFilename(info.filename || '');
          tempStream = fs.createWriteStream(tempFilePath);

          fileStream.on('data', (chunk: Buffer) => {
            totalSize += chunk.length;
            hash.update(chunk);
            if (headerCapturedBytes < 4096) {
              const slice = chunk.subarray(
                0,
                Math.min(chunk.length, 4096 - headerCapturedBytes)
              );
              headerChunks.push(Buffer.from(slice));
              headerCapturedBytes += slice.length;
            }
            tempStream!.write(chunk);
          });

          fileStream.on('limit', () => {
            sizeLimitExceeded = true;
          });

          fileStream.on('end', () => {
            tempStream!.end();
          });

          fileStream.on('error', (err) => reject(err));
          tempStream.on('error', (err) => reject(err));
        });

        bb.on('finish', () => {
          if (tempStream && !tempStream.writableFinished) {
            tempStream.on('finish', () => resolve());
          } else {
            resolve();
          }
        });

        bb.on('error', (err) => reject(err));
      });

      req.pipe(bb);
      await uploadPromise;

      if (sizeLimitExceeded) {
        if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
        res
          .status(413)
          .json({ error: 'Ukuran file melebihi batas maksimum 2 GB.' });
        return;
      }

      const headerBuf = Buffer.concat(headerChunks);
      const validation = validateFileHeaderAndSecurity(
        originalFilename,
        headerBuf,
        totalSize,
        strictMin1KB
      );

      if (!validation.valid) {
        if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
        res.status(400).json({ error: validation.error });
        return;
      }

      const sha256Hash = hash.digest('hex');
      const storageKey = `objects/${sha256Hash}`;
      const ownerId = new ObjectId(req.user!.userId);
      const folderId = folderIdStr ? new ObjectId(folderIdStr) : null;

      if (req.user!.role === 'admin') {
        if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
        res.status(403).json({
          error:
            'Akun Administrator dikhususkan untuk memonitor layanan cloud dan tidak digunakan untuk menyimpan file.',
        });
        return;
      }

      // Periksa kuota alokasi penyimpanan pengguna
      const [userDoc, currentUsage] = await Promise.all([
        Collections.users.findOne({ _id: ownerId }),
        getUserStorageUsage(ownerId),
      ]);
      const userQuota = userDoc?.quota_bytes || 5 * 1024 * 1024 * 1024;
      if (currentUsage.used_bytes + totalSize > userQuota) {
        if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
        res.status(413).json({
          error: `Alokasi kuota penyimpanan Anda tidak mencukupi (Terpakai ${(
            currentUsage.used_bytes /
            (1024 * 1024)
          ).toFixed(2)} MB dari kuota ${(
            userQuota /
            (1024 * 1024 * 1024)
          ).toFixed(2)} GB).`,
        });
        return;
      }

      // Cek apakah file dengan nama yang sama sudah ada di folder ini (status active)
      const existingFile = await Collections.files.findOne({
        owner_id: ownerId,
        folder_id: folderId,
        filename: originalFilename,
        status: 'active',
      });

      // KASUS B: OVERWRITE FILE (Bagian 8.B)
      if (existingFile && existingFile.latest_version_id) {
        const latestVersion = await Collections.versions.findOne({
          _id: existingFile.latest_version_id,
        });

        // 8.B.3: Jika hash SHA-256 sama persis -> tidak membuat versi baru!
        if (latestVersion && latestVersion.sha256_hash === sha256Hash) {
          if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);

          logActivityAsync(
            existingFile._id!,
            ownerId,
            req.user!.username,
            'overwrite_identical',
            {
              filename: originalFilename,
              version_number: latestVersion.version_number,
              sha256_hash: sha256Hash,
              message: 'File identik terdeteksi, versi baru tidak dibuat',
            }
          );

          res.status(200).json({
            identical: true,
            action: 'no_change',
            message: `Tidak ada perubahan: File '${originalFilename}' memiliki hash SHA-256 yang identik dengan v${latestVersion.version_number}. Versi baru tidak dibuat.`,
            file_id: existingFile._id,
            version_number: latestVersion.version_number,
            sha256_hash: sha256Hash,
          });
          return;
        }
      }

      // Cek apakah objek dengan storageKey (CAS SHA-256) sudah ada di SeaweedFS hot-storage
      let objectExistsInHot = false;
      try {
        await s3Client.send(
          new HeadObjectCommand({
            Bucket: S3_BUCKETS.HOT,
            Key: storageKey,
          })
        );
        objectExistsInHot = true;
      } catch {
        objectExistsInHot = false;
      }

      if (!objectExistsInHot) {
        const readStream = fs.createReadStream(tempFilePath);
        await s3Client.send(
          new PutObjectCommand({
            Bucket: S3_BUCKETS.HOT,
            Key: storageKey,
            Body: readStream,
            ContentLength: totalSize,
            ContentType: validation.detectedMime,
          })
        );
      }

      if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);

      const now = new Date();

      if (!existingFile) {
        // 8.A: UPLOAD FILE BARU (v1)
        const fileInsert = await Collections.files.insertOne({
          owner_id: ownerId,
          filename: originalFilename,
          folder_id: folderId,
          latest_version_id: null,
          latest_version_number: 1,
          mime_type: validation.detectedMime,
          extension: validation.extension,
          status: 'active',
          deleted_at: null,
          created_at: now,
          updated_at: now,
        });

        const verInsert = await Collections.versions.insertOne({
          file_id: fileInsert.insertedId,
          version_number: 1,
          sha256_hash: sha256Hash,
          storage_key: storageKey,
          file_size: totalSize,
          uploader_id: ownerId,
          uploader_username: req.user!.username,
          restored_from_version: null,
          created_at: now,
        });

        await Collections.files.updateOne(
          { _id: fileInsert.insertedId },
          { $set: { latest_version_id: verInsert.insertedId } }
        );

        const refCount = await Collections.versions.countDocuments({
          storage_key: storageKey,
        });

        await Collections.storage_metadata.updateOne(
          { storage_key: storageKey },
          {
            $set: {
              sha256_hash: sha256Hash,
              storage_type: 'hot-storage',
              file_size: totalSize,
              mime_type: validation.detectedMime,
              checksum: sha256Hash,
              reference_count: refCount,
              updated_at: now,
            },
            $setOnInsert: {
              extracted_attributes: { status: 'processing_async' },
              created_at: now,
            },
          },
          { upsert: true }
        );

        // Proses Paralel Asynchronous: Log Aktivitas + Job Ekstraksi Metadata Big Data
        logActivityAsync(
          fileInsert.insertedId,
          ownerId,
          req.user!.username,
          'upload',
          {
            filename: originalFilename,
            version_number: 1,
            sha256_hash: sha256Hash,
            file_size: totalSize,
            storage_key: storageKey,
          }
        );

        setImmediate(() => {
          triggerMetadataExtractionAsync(
            storageKey,
            validation.extension,
            totalSize,
            validation.detectedMime
          ).catch(() => {});
        });

        res.status(201).json({
          identical: false,
          action: 'upload',
          message: `File '${originalFilename}' berhasil diunggah sebagai v1.`,
          file_id: fileInsert.insertedId,
          version_number: 1,
          sha256_hash: sha256Hash,
          storage_key: storageKey,
          file_size: totalSize,
        });
      } else {
        // 8.B.4: OVERWRITE DENGAN ISI BERBEDA -> Buat Versi Berikutnya (v2, v3, dst.)
        const nextVersionNumber = (existingFile.latest_version_number || 1) + 1;

        const verInsert = await Collections.versions.insertOne({
          file_id: existingFile._id!,
          version_number: nextVersionNumber,
          sha256_hash: sha256Hash,
          storage_key: storageKey,
          file_size: totalSize,
          uploader_id: ownerId,
          uploader_username: req.user!.username,
          restored_from_version: null,
          created_at: now,
        });

        await Collections.files.updateOne(
          { _id: existingFile._id! },
          {
            $set: {
              latest_version_id: verInsert.insertedId,
              latest_version_number: nextVersionNumber,
              updated_at: now,
            },
          }
        );

        // Batasi jumlah versi maksimal (default 5 versi: v1..v5)
        const maxVerLimit = policy?.max_versions ?? 5;
        const finalVerNum = await enforceMaxVersionsForFile(
          existingFile._id!,
          maxVerLimit
        );

        const refCount = await Collections.versions.countDocuments({
          storage_key: storageKey,
        });

        await Collections.storage_metadata.updateOne(
          { storage_key: storageKey },
          {
            $set: {
              sha256_hash: sha256Hash,
              storage_type: 'hot-storage',
              file_size: totalSize,
              mime_type: validation.detectedMime,
              checksum: sha256Hash,
              reference_count: refCount,
              updated_at: now,
            },
            $setOnInsert: {
              extracted_attributes: { status: 'processing_async' },
              created_at: now,
            },
          },
          { upsert: true }
        );

        logActivityAsync(
          existingFile._id!,
          ownerId,
          req.user!.username,
          'overwrite',
          {
            filename: originalFilename,
            previous_version: existingFile.latest_version_number,
            version_number: finalVerNum,
            sha256_hash: sha256Hash,
            file_size: totalSize,
            storage_key: storageKey,
          }
        );

        setImmediate(() => {
          triggerMetadataExtractionAsync(
            storageKey,
            validation.extension,
            totalSize,
            validation.detectedMime
          ).catch(() => {});
        });

        res.status(200).json({
          identical: false,
          action: 'overwrite',
          message: `File '${originalFilename}' berhasil diperbarui menjadi v${finalVerNum} (maksimal ${maxVerLimit} versi terakhir disimpan).`,
          file_id: existingFile._id,
          version_number: finalVerNum,
          sha256_hash: sha256Hash,
          storage_key: storageKey,
          file_size: totalSize,
        });
      }
    } catch (err: any) {
      if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 5. RENAME FILE TANPA MENAMBAH VERSI (8.C)
// ============================================================================
app.patch(
  '/api/files/:id/rename',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const fileId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);
      const newFilename = sanitizeFilename(String(req.body.new_filename || ''));

      if (!newFilename) {
        res.status(400).json({ error: 'Nama file baru tidak boleh kosong.' });
        return;
      }

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
        status: 'active',
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan.' });
        return;
      }

      // Pastikan ekstensi baru tetap didukung atau pertahankan ekstensi asli jika pengguna lupa menuliskan ekstensi
      let finalName = newFilename;
      if (!path.extname(finalName)) {
        finalName = `${finalName}${file.extension}`;
      }
      const newExt = path.extname(finalName).toLowerCase();
      if (!ALLOWED_EXTENSIONS[newExt]) {
        res.status(400).json({
          error: `Ekstensi '${newExt}' tidak didukung.`,
        });
        return;
      }

      if (finalName === file.filename) {
        res.json({
          message: 'Nama file tidak berubah.',
          filename: file.filename,
        });
        return;
      }

      // 8.C.2: Periksa bentrokan nama dalam folder yang sama
      const collision = await Collections.files.findOne({
        owner_id: ownerId,
        folder_id: file.folder_id,
        filename: finalName,
        status: 'active',
        _id: { $ne: fileId },
      });

      if (collision) {
        res.status(409).json({
          error: `Nama file '${finalName}' sudah digunakan pada folder ini.`,
        });
        return;
      }

      const oldName = file.filename;

      // 8.C.3: Hanya kolom filename pada MongoDB yang diperbarui (Object Storage tidak disentuh, versi tidak bertambah)
      await Collections.files.updateOne(
        { _id: fileId },
        {
          $set: {
            filename: finalName,
            extension: newExt,
            updated_at: new Date(),
          },
        }
      );

      // 8.C.4: Pencatatan log aktivitas asynchronous
      logActivityAsync(fileId, ownerId, req.user!.username, 'rename', {
        old_filename: oldName,
        new_filename: finalName,
        version_number: file.latest_version_number,
        note: 'Metadata-only rename; nomor versi tetap dan objek SeaweedFS tidak disentuh',
      });

      res.json({
        message: `Nama file berhasil diubah dari '${oldName}' menjadi '${finalName}' tanpa menambah versi baru (tetap v${file.latest_version_number}).`,
        old_filename: oldName,
        new_filename: finalName,
        version_number: file.latest_version_number,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 6. MELIHAT RIWAYAT VERSI & AKTIVITAS SECARA PARALEL (8.D - Promise.all)
// ============================================================================
app.get(
  '/api/files/:id/history',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const startMs = performance.now();
      const fileId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan.' });
        return;
      }

      // 8.D Proses Paralel: Ambil daftar versi (beserta storage_metadata) dan log aktivitas secara bersamaan!
      const [versionsWithMeta, activityLogs] = await Promise.all([
        Collections.versions
          .aggregate([
            { $match: { file_id: fileId } },
            { $sort: { version_number: -1 } },
            {
              $lookup: {
                from: 'storage_metadata',
                localField: 'storage_key',
                foreignField: 'storage_key',
                as: 'storage_info',
              },
            },
            {
              $unwind: {
                path: '$storage_info',
                preserveNullAndEmptyArrays: true,
              },
            },
          ])
          .toArray(),
        Collections.activity_log
          .find({ file_id: fileId })
          .sort({ timestamp: -1 })
          .limit(100)
          .toArray(),
      ]);

      const parallelQueryMs = Number((performance.now() - startMs).toFixed(2));

      res.json({
        file,
        versions: versionsWithMeta,
        activity_logs: activityLogs,
        parallel_execution_ms: parallelQueryMs,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 7. RESTORE VERSI LAMA SEBAGAI VERSI BARU TANPA MENYALIN ULANG OBJEK (8.E)
// ============================================================================
app.post(
  '/api/files/:id/restore/:versionNumber',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const fileId = new ObjectId(req.params.id);
      const targetVerNum = Number(req.params.versionNumber);
      const ownerId = new ObjectId(req.user!.userId);

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
        status: 'active',
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan.' });
        return;
      }

      const sourceVersion = await Collections.versions.findOne({
        file_id: fileId,
        version_number: targetVerNum,
      });
      if (!sourceVersion) {
        res
          .status(404)
          .json({ error: `Versi v${targetVerNum} tidak ditemukan.` });
        return;
      }

      // Cek apakah objek berada di cold-archive; jika ya, kembalikan ke hot-storage
      const storageMeta = await Collections.storage_metadata.findOne({
        storage_key: sourceVersion.storage_key,
      });

      if (storageMeta && storageMeta.storage_type === 'cold-archive') {
        await s3Client.send(
          new CopyObjectCommand({
            Bucket: S3_BUCKETS.HOT,
            CopySource: `${S3_BUCKETS.COLD}/${sourceVersion.storage_key}`,
            Key: sourceVersion.storage_key,
          })
        );
        await Collections.storage_metadata.updateOne(
          { storage_key: sourceVersion.storage_key },
          { $set: { storage_type: 'hot-storage', updated_at: new Date() } }
        );
      }

      // 8.E.3: Buat versi baru yang menunjuk langsung ke storage_key versi lama tanpa menyalin ulang data fisik!
      const newVersionNumber = (file.latest_version_number || 1) + 1;
      const now = new Date();

      const newVerInsert = await Collections.versions.insertOne({
        file_id: fileId,
        version_number: newVersionNumber,
        sha256_hash: sourceVersion.sha256_hash,
        storage_key: sourceVersion.storage_key,
        file_size: sourceVersion.file_size,
        uploader_id: ownerId,
        uploader_username: req.user!.username,
        restored_from_version: targetVerNum,
        created_at: now,
      });

      await Collections.files.updateOne(
        { _id: fileId },
        {
          $set: {
            latest_version_id: newVerInsert.insertedId,
            latest_version_number: newVersionNumber,
            updated_at: now,
          },
        }
      );

      const policy = await Collections.retention_policy.findOne({
        key: 'global_policy',
      });
      const maxVerLimit = policy?.max_versions ?? 5;
      const finalVerNum = await enforceMaxVersionsForFile(fileId, maxVerLimit);

      const refCount = await Collections.versions.countDocuments({
        storage_key: sourceVersion.storage_key,
      });
      await Collections.storage_metadata.updateOne(
        { storage_key: sourceVersion.storage_key },
        { $set: { reference_count: refCount, updated_at: now } }
      );

      // 8.E.5: Pencatatan log aktivitas asynchronous
      logActivityAsync(fileId, ownerId, req.user!.username, 'restore', {
        filename: file.filename,
        source_version: targetVerNum,
        new_version: finalVerNum,
        sha256_hash: sourceVersion.sha256_hash,
        storage_key: sourceVersion.storage_key,
        zero_copy_cas: true,
      });

      res.json({
        message: `Versi v${targetVerNum} berhasil dipulihkan menjadi versi aktif terbaru (v${finalVerNum}).`,
        source_version: targetVerNum,
        new_version: finalVerNum,
        sha256_hash: sourceVersion.sha256_hash,
        storage_key: sourceVersion.storage_key,
        reference_count: refCount,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 8. DOWNLOAD VIA PRE-SIGNED URL & PILIHAN EDGE CACHE / DIRECT (8.F)
// ============================================================================
app.get(
  '/api/files/:id/download/:versionNumber',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const fileId = new ObjectId(req.params.id);
      const verNum = Number(req.params.versionNumber);
      const ownerId = new ObjectId(req.user!.userId);
      const useEdge = req.query.edge !== '0';

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan.' });
        return;
      }

      const version = await Collections.versions.findOne({
        file_id: fileId,
        version_number: verNum,
      });
      if (!version) {
        res.status(404).json({ error: `Versi v${verNum} tidak ditemukan.` });
        return;
      }

      const policy = await Collections.retention_policy.findOne({
        key: 'global_policy',
      });
      const ttlSeconds = Number(
        req.query.ttl || policy?.presigned_ttl_seconds || 120
      );

      const storageMeta = await Collections.storage_metadata.findOne({
        storage_key: version.storage_key,
      });
      const targetBucket =
        storageMeta?.storage_type === 'cold-archive'
          ? S3_BUCKETS.COLD
          : S3_BUCKETS.HOT;

      const downloadFilename = `${path.basename(
        file.filename,
        file.extension
      )}_v${verNum}${file.extension}`;

      const command = new GetObjectCommand({
        Bucket: targetBucket,
        Key: version.storage_key,
        ResponseContentDisposition: `attachment; filename="${downloadFilename}"`,
        ResponseContentType: file.mime_type,
      });

      const rawPresigned = await getSignedUrl(s3Client, command, {
        expiresIn: ttlSeconds,
      });

      const parsedUrl = new URL(rawPresigned);
      const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;

      const edgeUrl = `/s3-edge${pathAndQuery}`;
      const directUrl = `/s3-direct${pathAndQuery}`;
      const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();

      logActivityAsync(fileId, ownerId, req.user!.username, 'download', {
        filename: file.filename,
        version_number: verNum,
        sha256_hash: version.sha256_hash,
        ttl_seconds: ttlSeconds,
        delivery_mode: useEdge ? 'edge_cache' : 'direct_origin',
      });

      res.json({
        file_id: fileId,
        filename: file.filename,
        download_filename: downloadFilename,
        version_number: verNum,
        sha256_hash: version.sha256_hash,
        file_size: version.file_size,
        ttl_seconds: ttlSeconds,
        expires_at: expiresAt,
        presigned_url: useEdge ? edgeUrl : directUrl,
        edge_url: edgeUrl,
        direct_url: directUrl,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 9. SOFT DELETE (TRASH) & PEMULIHAN DARI TRASH (8.G)
// ============================================================================
app.delete(
  '/api/files/:id',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const fileId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
        status: 'active',
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan.' });
        return;
      }

      const deletedAt = new Date();
      await Collections.files.updateOne(
        { _id: fileId },
        { $set: { status: 'deleted', deleted_at: deletedAt, updated_at: deletedAt } }
      );

      logActivityAsync(fileId, ownerId, req.user!.username, 'soft_delete', {
        filename: file.filename,
        deleted_at: deletedAt.toISOString(),
      });

      res.json({
        message: `File '${file.filename}' dipindahkan ke Tempat Sampah (Trash).`,
        file_id: fileId,
        deleted_at: deletedAt,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.post(
  '/api/files/:id/restore-trash',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const fileId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
        status: 'deleted',
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan di Trash.' });
        return;
      }

      await Collections.files.updateOne(
        { _id: fileId },
        { $set: { status: 'active', deleted_at: null, updated_at: new Date() } }
      );

      logActivityAsync(fileId, ownerId, req.user!.username, 'restore_trash', {
        filename: file.filename,
      });

      res.json({
        message: `File '${file.filename}' berhasil dipulihkan dari Tempat Sampah.`,
        file_id: fileId,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.delete(
  '/api/files/:id/permanent',
  requireAuth,
  async (req: Request, res: Response) => {
    try {
      const fileId = new ObjectId(req.params.id);
      const ownerId = new ObjectId(req.user!.userId);

      const file = await Collections.files.findOne({
        _id: fileId,
        owner_id: ownerId,
      });
      if (!file) {
        res.status(404).json({ error: 'File tidak ditemukan.' });
        return;
      }

      const fileVersions = await Collections.versions
        .find({ file_id: fileId })
        .toArray();
      await Collections.versions.deleteMany({ file_id: fileId });
      await Collections.files.deleteOne({ _id: fileId });

      let removedBlobs = 0;
      for (const v of fileVersions) {
        const remaining = await Collections.versions.countDocuments({
          storage_key: v.storage_key,
        });
        if (remaining === 0) {
          await s3Client
            .send(
              new DeleteObjectCommand({
                Bucket: S3_BUCKETS.HOT,
                Key: v.storage_key,
              })
            )
            .catch(() => {});
          await s3Client
            .send(
              new DeleteObjectCommand({
                Bucket: S3_BUCKETS.COLD,
                Key: v.storage_key,
              })
            )
            .catch(() => {});
          await Collections.storage_metadata.deleteOne({
            storage_key: v.storage_key,
          });
          removedBlobs++;
        } else {
          await Collections.storage_metadata.updateOne(
            { storage_key: v.storage_key },
            { $set: { reference_count: remaining, updated_at: new Date() } }
          );
        }
      }

      logActivityAsync(
        fileId,
        ownerId,
        req.user!.username,
        'permanent_delete',
        {
          filename: file.filename,
          versions_deleted: fileVersions.length,
          objects_removed: removedBlobs,
        }
      );

      res.json({
        message: `File '${file.filename}' beserta ${fileVersions.length} versinya dihapus permanen.`,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 10. PANEL ADMIN, MONITORING PARALEL, RETENSI, & BACKUP VIA VPN WIREGUARD (8.I)
// ============================================================================
app.get(
  '/api/admin/dashboard',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const startMs = performance.now();

      // Jalankan pengambilan seluruh metrik & agregasi Big Data secara paralel (Promise.all)
      const [
        liveMetrics,
        policy,
        recentJobs,
        recentLogs,
        analyticsAgg,
        dedupStats,
        metricsHistory,
        rawUsers,
      ] = await Promise.all([
        collectSystemMetricsParallel(true),
        Collections.retention_policy.findOne({ key: 'global_policy' }),
        Collections.processing_jobs
          .find({})
          .sort({ created_at: -1 })
          .limit(15)
          .toArray(),
        Collections.activity_log
          .find({})
          .sort({ timestamp: -1 })
          .limit(25)
          .toArray(),
        Collections.analytics_events
          .aggregate([
            { $group: { _id: '$event_type', count: { $sum: 1 } } },
            { $sort: { count: -1 } },
          ])
          .toArray(),
        Collections.storage_metadata
          .aggregate([
            {
              $group: {
                _id: '$storage_type',
                unique_blobs: { $sum: 1 },
                total_physical_bytes: { $sum: '$file_size' },
                total_references: { $sum: '$reference_count' },
              },
            },
          ])
          .toArray(),
        Collections.system_metrics
          .find({})
          .sort({ timestamp: -1 })
          .limit(40)
          .toArray(),
        Collections.users
          .find({ role: 'user' })
          .sort({ created_at: -1 })
          .toArray(),
      ]);

      // Hitung penggunaan kapasitas per pengguna tanpa mengekspos nama file mereka
      const usersList = await Promise.all(
        rawUsers.map(async (u) => {
          const usage = await getUserStorageUsage(u._id!);
          return {
            _id: u._id,
            username: u.username,
            role: u.role,
            status: u.status || 'active',
            quota_bytes: u.quota_bytes || 5 * 1024 * 1024 * 1024,
            used_bytes: usage.used_bytes,
            files_count: usage.files_count,
            versions_count: usage.versions_count,
            created_at: u.created_at,
          };
        })
      );

      // Sanitasi recent_logs agar nama file pribadi pengguna tidak terlihat oleh Admin
      const sanitizedLogs = recentLogs.map((l) => ({
        ...l,
        details: sanitizeLogDetailsForAdmin(l.details),
      }));

      const backupRoot = process.env.BACKUP_DIR || '/backups';
      let backups: any[] = [];
      if (fs.existsSync(backupRoot)) {
        const dirs = fs
          .readdirSync(backupRoot)
          .filter((d) => d.startsWith('backup-'))
          .sort()
          .reverse();
        backups = dirs.slice(0, 10).map((d) => {
          const mf = path.join(backupRoot, d, 'manifest.json');
          if (fs.existsSync(mf)) {
            return JSON.parse(fs.readFileSync(mf, 'utf8'));
          }
          return { backup_id: d };
        });
      }

      res.json({
        client_ip: getClientIp(req),
        vpn_interface: 'wg0 (10.8.0.0/24)',
        parallel_fetch_ms: Number((performance.now() - startMs).toFixed(2)),
        metrics: liveMetrics,
        policy,
        users_list: usersList,
        deduplication_summary: dedupStats,
        analytics_breakdown: analyticsAgg,
        recent_jobs: recentJobs,
        recent_logs: sanitizedLogs,
        metrics_history: metricsHistory,
        backups,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.put(
  '/api/admin/policy',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const max_versions = Math.max(1, Number(req.body.max_versions || 5));
      const max_age_days = Math.max(1, Number(req.body.max_age_days || 30));
      const trash_retention_days = Math.max(
        1,
        Number(req.body.trash_retention_days || 7)
      );
      const archive_mode =
        req.body.archive_mode === 'delete' ? 'delete' : 'cold_tier';
      const presigned_ttl_seconds = Math.max(
        5,
        Number(req.body.presigned_ttl_seconds || 120)
      );
      const strict_min_size_1kb = Boolean(req.body.strict_min_size_1kb);

      await Collections.retention_policy.updateOne(
        { key: 'global_policy' },
        {
          $set: {
            max_versions,
            max_age_days,
            trash_retention_days,
            archive_mode,
            presigned_ttl_seconds,
            strict_min_size_1kb,
            updated_at: new Date(),
          },
        },
        { upsert: true }
      );

      const updated = await Collections.retention_policy.findOne({
        key: 'global_policy',
      });
      res.json({
        message: 'Kebijakan retensi dan validasi berhasil diperbarui.',
        policy: updated,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.post(
  '/api/admin/retention/run',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const result = await runRetentionWorker(req.user!.username);
      res.json({
        message: 'Background Worker Retensi selesai dijalankan.',
        result,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.post(
  '/api/admin/backup/create',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const info = await createSystemBackup(req.user!.username);
      sendNotificationEmailAsync({
        to: 'admin@verso.local',
        subject: `Backup Sistem Selesai (${info.backup_id})`,
        title: 'Backup MongoDB & SeaweedFS Berhasil',
        bodyHtml: `<p>Arsip backup <code>${info.backup_id}</code> selesai dibuat oleh <b>${req.user!.username}</b>.</p><ul><li>Jumlah Objek S3: <b>${info.objects_count}</b></li><li>Ukuran Arsip MongoDB: <b>${info.mongo_archive_size_bytes} bytes</b></li><li>Durasi: <b>${info.duration_ms} ms</b></li></ul>`,
      });
      res.json({
        message:
          'Backup MongoDB (mongodump --gzip) & Snapshot SeaweedFS berhasil dibuat.',
        backup: info,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.post(
  '/api/admin/backup/restore',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const backupId = req.body.backup_id
        ? String(req.body.backup_id)
        : undefined;
      const result = await restoreSystemBackup(backupId, req.user!.username);
      res.json({
        message: `Pemulihan sistem selesai dalam ${result.rto_seconds} detik (RTO: ${result.rto_ms} ms).`,
        result,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// ============================================================================
// 11. MANAJEMEN PENGGUNA OLEH ADMIN (CRUD, KUOTA STORAGE, & BEKUKAN AKUN)
// ============================================================================
app.post(
  '/api/admin/users',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const username = String(req.body.username || '')
        .trim()
        .toLowerCase();
      const password = String(req.body.password || '');
      const quotaGb = Math.max(0.1, Number(req.body.quota_gb || 5));

      if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
        res.status(400).json({
          error:
            'Username harus 3–32 karakter (huruf kecil, angka, titik, garis bawah, atau strip).',
        });
        return;
      }
      if (password.length < 6) {
        res.status(400).json({ error: 'Password minimal 6 karakter.' });
        return;
      }

      const exists = await Collections.users.findOne({ username });
      if (exists) {
        res.status(409).json({ error: 'Username sudah terdaftar.' });
        return;
      }

      const password_hash = await bcrypt.hash(password, 10);
      const quota_bytes = Math.round(quotaGb * 1024 * 1024 * 1024);

      const insert = await Collections.users.insertOne({
        username,
        password_hash,
        role: 'user',
        status: 'active',
        quota_bytes,
        created_at: new Date(),
      });

      sendNotificationEmailAsync({
        to: `${username}@verso.local`,
        subject: 'Akun Verso Anda Telah Dibuat oleh Administrator',
        title: `Selamat Datang, ${username}!`,
        bodyHtml: `<p>Administrator telah membuatkan akun <b>Verso</b> untuk Anda dengan alokasi penyimpanan sebesar <b>${quotaGb} GB</b> dan perlindungan versi otomatis (<b>v1–v5</b>).</p>`,
      });

      res.status(201).json({
        message: `Akun pengguna '${username}' berhasil dibuat dengan alokasi kuota ${quotaGb} GB.`,
        user_id: insert.insertedId,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.patch(
  '/api/admin/users/:id',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const targetId = new ObjectId(req.params.id);
      const user = await Collections.users.findOne({
        _id: targetId,
        role: 'user',
      });
      if (!user) {
        res.status(404).json({ error: 'Pengguna tidak ditemukan.' });
        return;
      }

      const updates: Record<string, any> = {};
      if (req.body.status === 'active' || req.body.status === 'frozen') {
        updates.status = req.body.status;
      }
      if (req.body.quota_gb !== undefined) {
        const qGb = Math.max(0.1, Number(req.body.quota_gb));
        updates.quota_bytes = Math.round(qGb * 1024 * 1024 * 1024);
      }
      if (req.body.new_password && String(req.body.new_password).length >= 6) {
        updates.password_hash = await bcrypt.hash(
          String(req.body.new_password),
          10
        );
      }

      await Collections.users.updateOne({ _id: targetId }, { $set: updates });

      if (updates.status === 'frozen') {
        sendNotificationEmailAsync({
          to: `${user.username}@verso.local`,
          subject: 'Pemberitahuan: Akun Anda Dibekukan',
          title: 'Status Akun: Dibekukan (Frozen)',
          bodyHtml: `<p>Halo <b>${user.username}</b>, akun Verso Anda saat ini telah <b>dibekukan</b> oleh Administrator. Seluruh file Anda tetap tersimpan aman hingga akun diaktifkan kembali.</p>`,
        });
      } else if (updates.status === 'active') {
        sendNotificationEmailAsync({
          to: `${user.username}@verso.local`,
          subject: 'Pemberitahuan: Akun Anda Aktif Kembali',
          title: 'Status Akun: Aktif',
          bodyHtml: `<p>Halo <b>${user.username}</b>, akun Verso Anda telah <b>diaktifkan kembali</b> oleh Administrator. Anda kini dapat login kembali seperti biasa.</p>`,
        });
      }
      if (updates.quota_bytes !== undefined) {
        const newGb = (updates.quota_bytes / (1024 * 1024 * 1024)).toFixed(2);
        sendNotificationEmailAsync({
          to: `${user.username}@verso.local`,
          subject: `Alokasi Kuota Storage Diubah Menjadi ${newGb} GB`,
          title: 'Pembaruan Alokasi Kuota Penyimpanan',
          bodyHtml: `<p>Halo <b>${user.username}</b>, Administrator telah memperbarui alokasi kapasitas penyimpanan akun Anda menjadi <b>${newGb} GB</b>.</p>`,
        });
      }

      res.json({
        message: `Data pengguna '${user.username}' berhasil diperbarui.`,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

app.delete(
  '/api/admin/users/:id',
  requireVpnAndAdmin,
  async (req: Request, res: Response) => {
    try {
      const targetId = new ObjectId(req.params.id);
      const user = await Collections.users.findOne({
        _id: targetId,
        role: 'user',
      });
      if (!user) {
        res.status(404).json({ error: 'Pengguna tidak ditemukan.' });
        return;
      }

      const userVersions = await Collections.versions
        .find({ uploader_id: targetId })
        .toArray();

      await Collections.versions.deleteMany({ uploader_id: targetId });
      await Collections.files.deleteMany({ owner_id: targetId });
      await Collections.folders.deleteMany({ owner_id: targetId });
      await Collections.users.deleteOne({ _id: targetId });

      // Bersihkan objek fisik di SeaweedFS yang sudah tidak direferensikan
      for (const v of userVersions) {
        const remaining = await Collections.versions.countDocuments({
          storage_key: v.storage_key,
        });
        if (remaining === 0) {
          await s3Client
            .send(
              new DeleteObjectCommand({
                Bucket: S3_BUCKETS.HOT,
                Key: v.storage_key,
              })
            )
            .catch(() => {});
          await s3Client
            .send(
              new DeleteObjectCommand({
                Bucket: S3_BUCKETS.COLD,
                Key: v.storage_key,
              })
            )
            .catch(() => {});
          await Collections.storage_metadata.deleteOne({
            storage_key: v.storage_key,
          });
        } else {
          await Collections.storage_metadata.updateOne(
            { storage_key: v.storage_key },
            { $set: { reference_count: remaining, updated_at: new Date() } }
          );
        }
      }

      sendNotificationEmailAsync({
        to: `${user.username}@verso.local`,
        subject: `Pemberitahuan: Akun '${user.username}' Telah Dihapus`,
        title: 'Penghapusan Akun Verso',
        bodyHtml: `<p>Akun Verso <b>${user.username}</b> beserta seluruh data dan objek penyimpanannya telah dihapus permanen oleh Administrator.</p>`,
      });

      res.json({
        message: `Akun pengguna '${user.username}' beserta seluruh penyimpanan objeknya telah dihapus.`,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  }
);

// Serve static frontend files
const publicDir = path.join(__dirname, '..', 'public');
app.use(express.static(publicDir));

app.get('/admin', (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  const isFromCloudflare = Boolean(req.headers['cf-connecting-ip']);
  const viaVpnHeader = !isFromCloudflare && req.headers['x-vpn-verified'] === '1';
  if (!isWireGuardVpnIp(clientIp, req) && !viaVpnHeader) {
    res.status(403).send(`<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>403 Forbidden — Verso</title>
  <link rel="icon" type="image/jpeg" href="/logo-verso.jpeg" />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
  <script src="https://cdn.tailwindcss.com"></script>
  <style>body { font-family: 'Inter', sans-serif; }</style>
</head>
<body class="bg-gray-50 text-gray-800 min-h-screen flex items-center justify-center p-6">
  <div class="max-w-md w-full bg-white border border-gray-200 rounded-2xl p-8 shadow-xl text-center">
    <div class="flex items-center justify-center gap-2.5 mb-5">
      <img src="/logo-verso.jpeg" alt="Verso" class="w-10 h-10 object-contain rounded-lg" />
      <span class="font-bold text-xl tracking-tight text-gray-800">Verso</span>
    </div>
    <div class="w-12 h-12 bg-red-50 text-red-500 border border-red-100 rounded-2xl flex items-center justify-center mx-auto mb-4 text-xl font-bold">!</div>
    <h1 class="text-lg font-bold text-gray-800 mb-2">403 Forbidden</h1>
    <p class="text-gray-500 text-xs leading-relaxed mb-7">
      Akses Ditolak. Anda tidak memiliki izin untuk mengakses halaman ini dari jaringan publik.
    </p>
    <a href="/" class="inline-block bg-[#4B3F97] hover:bg-[#3f3482] text-white font-semibold px-5 py-2.5 rounded-lg text-xs transition shadow-sm">
      &larr; Kembali ke Portal Pengguna
    </a>
  </div>
</body>
</html>`);
    return;
  }
  res.sendFile(path.join(publicDir, 'admin.html'));
});

app.get('*', (_req: Request, res: Response) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

async function bootstrap() {
  await initDatabaseAndStorage();

  // Pastikan seluruh file yang ada mematuhi batas max_versions (default 5 versi: v1..v5)
  const policy = await Collections.retention_policy.findOne({
    key: 'global_policy',
  });
  const maxVerLimit = policy?.max_versions ?? 5;
  const allFiles = await Collections.files.find({}).toArray();
  for (const f of allFiles) {
    await enforceMaxVersionsForFile(f._id!, maxVerLimit).catch(() => {});
  }

  // Jadwal Background Worker:
  // 1. Koleksi metrik sistem setiap 60 detik
  setInterval(() => {
    collectSystemMetricsParallel(true).catch(() => {});
  }, 60 * 1000);

  // 2. Worker retensi otomatis setiap 6 jam
  setInterval(() => {
    runRetentionWorker('scheduled_cron').catch(() => {});
  }, 6 * 3600 * 1000);

  app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `[CDV Server] Running on http://0.0.0.0:${PORT} (MongoDB + SeaweedFS S3)`
    );
  });
}

bootstrap().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

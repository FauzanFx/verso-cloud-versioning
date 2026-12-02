import { MongoClient, Db, Collection, ObjectId } from 'mongodb';
import {
  S3Client,
  CreateBucketCommand,
  HeadBucketCommand,
} from '@aws-sdk/client-s3';
import bcrypt from 'bcryptjs';

export interface UserDoc {
  _id?: ObjectId;
  username: string;
  password_hash: string;
  role: 'user' | 'admin';
  status?: 'active' | 'frozen';
  quota_bytes: number;
  created_at: Date;
}

export interface FolderDoc {
  _id?: ObjectId;
  owner_id: ObjectId;
  folder_name: string;
  parent_folder_id: ObjectId | null;
  path: string;
  created_at: Date;
}

export interface FileDoc {
  _id?: ObjectId;
  owner_id: ObjectId;
  filename: string;
  folder_id: ObjectId | null;
  latest_version_id: ObjectId | null;
  latest_version_number: number;
  mime_type: string;
  extension: string;
  status: 'active' | 'deleted';
  deleted_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

export interface VersionDoc {
  _id?: ObjectId;
  file_id: ObjectId;
  version_number: number;
  sha256_hash: string;
  storage_key: string;
  file_size: number;
  uploader_id: ObjectId;
  uploader_username: string;
  restored_from_version?: number | null;
  created_at: Date;
}

export interface ActivityLogDoc {
  _id?: ObjectId;
  file_id: ObjectId | null;
  user_id: ObjectId | null;
  username: string;
  action:
    | 'upload'
    | 'overwrite'
    | 'overwrite_identical'
    | 'rename'
    | 'restore'
    | 'download'
    | 'soft_delete'
    | 'restore_trash'
    | 'permanent_delete'
    | 'retention_cleanup'
    | 'backup'
    | 'restore_backup';
  details: Record<string, any>;
  timestamp: Date;
}

export interface RetentionPolicyDoc {
  _id?: ObjectId;
  key: string;
  max_versions: number;
  max_age_days: number;
  trash_retention_days: number;
  archive_mode: 'cold_tier' | 'delete';
  presigned_ttl_seconds: number;
  strict_min_size_1kb: boolean;
  updated_at: Date;
}

export interface StorageMetadataDoc {
  _id?: ObjectId;
  storage_key: string;
  sha256_hash: string;
  storage_type: 'hot-storage' | 'cold-archive';
  file_size: number;
  mime_type: string;
  checksum: string;
  reference_count: number;
  extracted_attributes: Record<string, any>;
  created_at: Date;
  updated_at: Date;
}

export interface ProcessingJobDoc {
  _id?: ObjectId;
  job_type:
    | 'metadata_extraction'
    | 'retention_cleanup'
    | 'storage_tiering'
    | 'backup_restore';
  status: 'queued' | 'running' | 'completed' | 'failed';
  input_reference: string;
  output_reference: string;
  metrics?: Record<string, any>;
  created_at: Date;
  completed_at: Date | null;
}

export interface AnalyticsEventDoc {
  _id?: ObjectId;
  event_type: string;
  user_id: string | null;
  file_id: string | null;
  event_timestamp: Date;
  metadata: Record<string, any>;
}

export interface SystemMetricDoc {
  _id?: ObjectId;
  metric_name: string;
  metric_value: number;
  resource_type: 'cpu' | 'ram' | 'disk' | 'mongodb' | 'seaweedfs';
  unit: string;
  timestamp: Date;
}

export let mongoClient: MongoClient;
export let db: Db;

export let Collections: {
  users: Collection<UserDoc>;
  files: Collection<FileDoc>;
  versions: Collection<VersionDoc>;
  activity_log: Collection<ActivityLogDoc>;
  retention_policy: Collection<RetentionPolicyDoc>;
  folders: Collection<FolderDoc>;
  storage_metadata: Collection<StorageMetadataDoc>;
  processing_jobs: Collection<ProcessingJobDoc>;
  analytics_events: Collection<AnalyticsEventDoc>;
  system_metrics: Collection<SystemMetricDoc>;
};

export const S3_BUCKETS = {
  HOT: process.env.S3_BUCKET_HOT || 'hot-storage',
  COLD: process.env.S3_BUCKET_COLD || 'cold-archive',
  BACKUP: process.env.S3_BUCKET_BACKUP || 'system-backups',
};

export const s3Client = new S3Client({
  endpoint: process.env.S3_ENDPOINT || 'http://seaweedfs:8333',
  region: process.env.S3_REGION || 'us-east-1',
  credentials: {
    accessKeyId: process.env.S3_ACCESS_KEY || 'cdv_access_key_2026',
    secretAccessKey: process.env.S3_SECRET_KEY || 'cdv_secret_key_2026_secure',
  },
  forcePathStyle: true,
});

export async function initDatabaseAndStorage(): Promise<void> {
  const mongoUri =
    process.env.MONGO_URI || 'mongodb://mongodb:27017/cloud_versioning';
  const dbName = process.env.MONGO_DB_NAME || 'cloud_versioning';

  mongoClient = new MongoClient(mongoUri);
  await mongoClient.connect();
  db = mongoClient.db(dbName);

  const existing = (await db.listCollections().toArray()).map((c) => c.name);

  const requiredStandard = [
    'users',
    'files',
    'versions',
    'activity_log',
    'retention_policy',
    'folders',
    'storage_metadata',
    'processing_jobs',
  ];
  for (const name of requiredStandard) {
    if (!existing.includes(name)) {
      await db.createCollection(name);
    }
  }

  if (!existing.includes('analytics_events')) {
    await db
      .createCollection('analytics_events', {
        timeseries: {
          timeField: 'event_timestamp',
          metaField: 'metadata',
          granularity: 'seconds',
        },
      })
      .catch(() => {});
  }

  if (!existing.includes('system_metrics')) {
    await db
      .createCollection('system_metrics', {
        timeseries: {
          timeField: 'timestamp',
          metaField: 'resource_type',
          granularity: 'seconds',
        },
      })
      .catch(() => {});
  }

  Collections = {
    users: db.collection<UserDoc>('users'),
    files: db.collection<FileDoc>('files'),
    versions: db.collection<VersionDoc>('versions'),
    activity_log: db.collection<ActivityLogDoc>('activity_log'),
    retention_policy: db.collection<RetentionPolicyDoc>('retention_policy'),
    folders: db.collection<FolderDoc>('folders'),
    storage_metadata: db.collection<StorageMetadataDoc>('storage_metadata'),
    processing_jobs: db.collection<ProcessingJobDoc>('processing_jobs'),
    analytics_events: db.collection<AnalyticsEventDoc>('analytics_events'),
    system_metrics: db.collection<SystemMetricDoc>('system_metrics'),
  };

  // Indexes
  await Collections.users.createIndex({ username: 1 }, { unique: true });
  await Collections.files.createIndex({
    owner_id: 1,
    folder_id: 1,
    filename: 1,
    status: 1,
  });
  await Collections.versions.createIndex(
    { file_id: 1, version_number: -1 },
    { unique: true }
  );
  await Collections.versions.createIndex({ sha256_hash: 1 });
  await Collections.storage_metadata.createIndex(
    { storage_key: 1 },
    { unique: true }
  );
  await Collections.activity_log.createIndex({ file_id: 1, timestamp: -1 });

  // Bootstrap default retention_policy singleton
  const policyCount = await Collections.retention_policy.countDocuments({});
  if (policyCount === 0) {
    await Collections.retention_policy.insertOne({
      key: 'global_policy',
      max_versions: Number(process.env.DEFAULT_MAX_VERSIONS || 5),
      max_age_days: Number(process.env.DEFAULT_MAX_AGE_DAYS || 30),
      trash_retention_days: Number(
        process.env.DEFAULT_TRASH_RETENTION_DAYS || 7
      ),
      archive_mode:
        (process.env.DEFAULT_ARCHIVE_MODE as 'cold_tier' | 'delete') ||
        'cold_tier',
      presigned_ttl_seconds: Number(
        process.env.DEFAULT_PRESIGNED_TTL_SECONDS || 120
      ),
      strict_min_size_1kb: process.env.DEFAULT_STRICT_MIN_SIZE_1KB === 'true',
      updated_at: new Date(),
    });
  }

  // Bootstrap Admin Account from .env (No dummy user files)
  const adminUsername = process.env.ADMIN_USERNAME || 'admin';
  const adminPassword = process.env.ADMIN_PASSWORD || 'AdminCloud2026!';
  const existingAdmin = await Collections.users.findOne({
    username: adminUsername,
  });
  if (!existingAdmin) {
    const hash = await bcrypt.hash(adminPassword, 10);
    await Collections.users.insertOne({
      username: adminUsername,
      password_hash: hash,
      role: 'admin',
      quota_bytes: 10 * 1024 * 1024 * 1024, // 10 GB
      created_at: new Date(),
    });
    console.log(`[Init] Admin user '${adminUsername}' created.`);
  }

  // Ensure SeaweedFS S3 Buckets exist (with retry)
  for (let attempt = 1; attempt <= 15; attempt++) {
    try {
      for (const bucket of [
        S3_BUCKETS.HOT,
        S3_BUCKETS.COLD,
        S3_BUCKETS.BACKUP,
      ]) {
        try {
          await s3Client.send(new HeadBucketCommand({ Bucket: bucket }));
        } catch {
          await s3Client.send(new CreateBucketCommand({ Bucket: bucket }));
          console.log(`[Init] Created SeaweedFS S3 bucket: ${bucket}`);
        }
      }
      break;
    } catch (err) {
      console.log(
        `[Init] Waiting for SeaweedFS S3 gateway (attempt ${attempt}/15)...`
      );
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

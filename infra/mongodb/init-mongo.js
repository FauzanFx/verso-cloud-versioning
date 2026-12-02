// Skrip Inisialisasi MongoDB: 10 Koleksi Big Data (Document & Time-Series)
const dbName = 'cloud_versioning';
const dbRef = db.getSiblingDB(dbName);

const existingCollections = dbRef.getCollectionNames();

// 1. users (Document Collection)
if (!existingCollections.includes('users')) {
  dbRef.createCollection('users');
}
dbRef.users.createIndex({ username: 1 }, { unique: true });

// 2. files (Document Collection)
if (!existingCollections.includes('files')) {
  dbRef.createCollection('files');
}
dbRef.files.createIndex({ owner_id: 1, folder_id: 1, filename: 1, status: 1 });
dbRef.files.createIndex({ status: 1, deleted_at: 1 });

// 3. versions (Immutable / Append-Only Document Collection)
if (!existingCollections.includes('versions')) {
  dbRef.createCollection('versions');
}
dbRef.versions.createIndex({ file_id: 1, version_number: -1 }, { unique: true });
dbRef.versions.createIndex({ sha256_hash: 1 });
dbRef.versions.createIndex({ storage_key: 1 });
dbRef.versions.createIndex({ created_at: 1 });

// 4. activity_log (Indexed Append-Only Audit Trail)
if (!existingCollections.includes('activity_log')) {
  dbRef.createCollection('activity_log');
}
dbRef.activity_log.createIndex({ file_id: 1, timestamp: -1 });
dbRef.activity_log.createIndex({ user_id: 1, timestamp: -1 });
dbRef.activity_log.createIndex({ timestamp: -1 });

// 5. retention_policy (Singleton Operational Policy Document)
if (!existingCollections.includes('retention_policy')) {
  dbRef.createCollection('retention_policy');
}

// 6. folders (Hierarchical Directory Document Collection)
if (!existingCollections.includes('folders')) {
  dbRef.createCollection('folders');
}
dbRef.folders.createIndex({ owner_id: 1, parent_folder_id: 1, folder_name: 1 }, { unique: true });

// 7. storage_metadata (Semi-Structured Variety & Reference Counting Collection)
if (!existingCollections.includes('storage_metadata')) {
  dbRef.createCollection('storage_metadata');
}
dbRef.storage_metadata.createIndex({ storage_key: 1 }, { unique: true });
dbRef.storage_metadata.createIndex({ sha256_hash: 1 });
dbRef.storage_metadata.createIndex({ storage_type: 1 });

// 8. processing_jobs (Async Data Processing Pipeline Queue/Log)
if (!existingCollections.includes('processing_jobs')) {
  dbRef.createCollection('processing_jobs');
}
dbRef.processing_jobs.createIndex({ status: 1, created_at: -1 });
dbRef.processing_jobs.createIndex({ job_type: 1, created_at: -1 });

// 9. analytics_events (Time-Series / Event Stream Collection)
if (!existingCollections.includes('analytics_events')) {
  dbRef.createCollection('analytics_events', {
    timeseries: {
      timeField: 'event_timestamp',
      metaField: 'metadata',
      granularity: 'seconds'
    }
  });
}

// 10. system_metrics (Time-Series Infrastructure Telemetry Collection)
if (!existingCollections.includes('system_metrics')) {
  dbRef.createCollection('system_metrics', {
    timeseries: {
      timeField: 'timestamp',
      metaField: 'resource_type',
      granularity: 'seconds'
    }
  });
}

// Inisialisasi dokumen retention_policy default jika belum ada
if (dbRef.retention_policy.countDocuments({}) === 0) {
  dbRef.retention_policy.insertOne({
    key: 'global_policy',
    max_versions: 5,
    max_age_days: 30,
    trash_retention_days: 7,
    archive_mode: 'cold_tier',
    presigned_ttl_seconds: 120,
    strict_min_size_1kb: false,
    updated_at: new Date()
  });
}

print('MongoDB initialization complete: 10 Big Data collections ready.');

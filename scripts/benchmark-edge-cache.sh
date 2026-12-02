#!/usr/bin/env bash
set -euo pipefail

echo "=================================================================="
echo " BENCHMARK PERFORMA: DIRECT ORIGIN (/s3-direct/) VS EDGE CACHE (/s3-edge/)"
echo "=================================================================="

# Buat objek uji 5 MB di SeaweedFS dan ambil Pre-signed URL lewat container cdv-app
PRESIGNED_JSON=$(docker exec cdv-app node -e "
const crypto = require('crypto');
const { PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const { s3Client, S3_BUCKETS } = require('./dist/db');
(async () => {
  const buf = crypto.randomBytes(5 * 1024 * 1024);
  const key = 'objects/benchmark-5mb-test.bin';
  await s3Client.send(new PutObjectCommand({ Bucket: S3_BUCKETS.HOT, Key: key, Body: buf }));
  const cmd = new GetObjectCommand({ Bucket: S3_BUCKETS.HOT, Key: key });
  const raw = await getSignedUrl(s3Client, cmd, { expiresIn: 120 });
  const u = new URL(raw);
  console.log(JSON.stringify({ pathQuery: u.pathname + u.search }));
})();
")

PATH_QUERY=$(echo "${PRESIGNED_JSON}" | jq -r '.pathQuery')
DIRECT_URL="https://127.0.0.1/s3-direct${PATH_QUERY}"
EDGE_URL="https://127.0.0.1/s3-edge${PATH_QUERY}"

echo ""
echo "1. Mengukur Jalur Tanpa Cache (Direct Origin SeaweedFS: /s3-direct/)..."
curl -k -s -o /dev/null -D /tmp/direct_headers.txt -w "   Status HTTP : %{http_code}\n   Waktu Total : %{time_total} detik\n   Kecepatan   : %{speed_download} bytes/sec\n" "${DIRECT_URL}"
grep -i "X-Cache-Status" /tmp/direct_headers.txt | sed 's/^/   Header      : /'

echo ""
echo "2. Mengukur Jalur Edge Cache Request #1 (Warm-up / Cache MISS: /s3-edge/)..."
curl -k -s -o /dev/null -D /tmp/edge1_headers.txt -w "   Status HTTP : %{http_code}\n   Waktu Total : %{time_total} detik\n   Kecepatan   : %{speed_download} bytes/sec\n" "${EDGE_URL}"
grep -i "X-Cache-Status" /tmp/edge1_headers.txt | sed 's/^/   Header      : /'

echo ""
echo "3. Mengukur Jalur Edge Cache Request #2 (Terlayani dari Edge Cache HIT: /s3-edge/)..."
curl -k -s -o /dev/null -D /tmp/edge2_headers.txt -w "   Status HTTP : %{http_code}\n   Waktu Total : %{time_total} detik\n   Kecepatan   : %{speed_download} bytes/sec\n" "${EDGE_URL}"
grep -i "X-Cache-Status" /tmp/edge2_headers.txt | sed 's/^/   Header      : /'

docker exec cdv-app node -e "const { DeleteObjectCommand } = require('@aws-sdk/client-s3'); const { s3Client, S3_BUCKETS } = require('./dist/db'); s3Client.send(new DeleteObjectCommand({ Bucket: S3_BUCKETS.HOT, Key: 'objects/benchmark-5mb-test.bin' })).then(() => process.exit(0));" >/dev/null 2>&1 || true

echo "=================================================================="

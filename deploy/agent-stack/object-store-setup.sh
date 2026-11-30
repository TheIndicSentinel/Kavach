#!/bin/sh
# DEVELOPMENT AND TEST ONLY. Prepares the dev object store (silo) for the
# off-host checkpoint test: a bucket with versioning and object lock, a
# default retention in compliance mode, and two scoped users.
#
#   kavach-checkpoint-writer  s3:PutObject on the bucket's objects, nothing else
#                             (checkpoint-upload)
#   kavach-checkpoint-reader  s3:ListBucketVersions and s3:GetObjectVersion
#                             (scripts/fetch-kept-checkpoints.sh)
#
# This is the only silo-specific step (the MinIO admin API, through `mc`);
# with another S3 store, do the same with that store's own tools. The
# uploader, the fetch script and the checks use standard S3 calls only.
set -eu

: "${OBJECT_STORE_ROOT_USER:?}" "${OBJECT_STORE_ROOT_PASSWORD:?}"
: "${CHECKPOINT_WRITER_SECRET:?}" "${CHECKPOINT_READER_SECRET:?}"
bucket=${KAVACH_CHECKPOINT_BUCKET:-kavach-checkpoints}
url=${OBJECT_STORE_URL:-http://object-store:9000}

i=0
until curl -sf "$url/minio/health/live" > /dev/null; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || { echo "the object store did not start"; exit 1; }
  sleep 1
done

# Every admin call gets a time limit: one that hangs must fail the job.
t() { timeout 60 "$@"; }

t mc alias set store "$url" "$OBJECT_STORE_ROOT_USER" "$OBJECT_STORE_ROOT_PASSWORD" > /dev/null
t mc mb --with-lock store/"$bucket"
# Compliance mode: nobody, the root user included, can delete a version or
# shorten its retention before it ends. One day is enough for a test; a
# deployment sets its own (docs/INSTALL.md).
t mc retention set --default compliance 1d store/"$bucket"

cat > /tmp/writer.json <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::$bucket/*"]}]}
EOF
cat > /tmp/reader.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:ListBucketVersions"],"Resource":["arn:aws:s3:::$bucket"]},
 {"Effect":"Allow","Action":["s3:GetObjectVersion"],"Resource":["arn:aws:s3:::$bucket/*"]}]}
EOF
t mc admin policy create store kavach-checkpoint-write /tmp/writer.json
t mc admin policy create store kavach-checkpoint-read /tmp/reader.json
t mc admin user add store kavach-checkpoint-writer "$CHECKPOINT_WRITER_SECRET"
t mc admin user add store kavach-checkpoint-reader "$CHECKPOINT_READER_SECRET"
t mc admin policy attach store kavach-checkpoint-write --user kavach-checkpoint-writer
t mc admin policy attach store kavach-checkpoint-read --user kavach-checkpoint-reader
echo "object store ready: bucket $bucket (versioning, object lock, compliance 1d)"

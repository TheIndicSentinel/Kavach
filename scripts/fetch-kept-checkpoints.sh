#!/bin/bash
# Fills a folder with every kept checkpoint of one chain from the off-host
# bucket, for `kavach-evidence verify-bundle --kept-checkpoints <dir>` and
# `conformance/kavach_verify.py --kept-checkpoints <dir>` (P1.11).
#
# Every object *version* is fetched, not only the newest: a checkpoint
# replaced under its name keeps its first version in a versioned bucket, and
# only with both in the folder can the verifier see two different
# checkpoints for one record. Delete markers hide nothing here: the versions
# under them are fetched too, and the markers are counted and reported.
#
# Usage:
#   scripts/fetch-kept-checkpoints.sh --bucket <b> --out <new dir> \
#     [--tenant default] [--partition 0] [--prefix <p>/] [--endpoint-url <url>]
#
# Credentials: the AWS CLI's usual sources. A read-only credential is enough
# (s3:ListBucketVersions on the bucket, s3:GetObjectVersion on the prefix);
# use one that cannot write.
#
# The bucket is untrusted input: a key that is not <seq, 20 digits>-<hash>.json
# under the chain's prefix, or a version id outside [A-Za-z0-9._-], stops the
# fetch rather than being skipped. The verifier checks the files' contents.
set -euo pipefail

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 64; }
die() { echo "fetch-kept-checkpoints: $*" >&2; exit 1; }

bucket= out= tenant=default partition=0 prefix= endpoint=
while (($#)); do
  case $1 in
    --bucket) bucket=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --tenant) tenant=${2:?}; shift 2 ;;
    --partition) partition=${2:?}; shift 2 ;;
    --prefix) prefix=${2:?}; shift 2 ;;
    --endpoint-url) endpoint=${2:?}; shift 2 ;;
    -h | --help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n $bucket && -n $out ]] || usage
[[ $bucket =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || die "--bucket is not a valid bucket name"
[[ $tenant =~ ^[A-Za-z0-9._-]{1,128}$ && $tenant != . && $tenant != .. ]] \
  || die "--tenant must be [A-Za-z0-9._-]+ and not . or .."
[[ $partition =~ ^[0-9]{1,9}$ ]] || die "--partition must be a non-negative integer"
if [[ -n $prefix ]]; then
  [[ $prefix =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/$ ]] && [[ ! $prefix =~ (^|/)\.\.?/ ]] \
    || die "--prefix must be [A-Za-z0-9._-] parts ending in /"
fi
command -v aws > /dev/null || die "the AWS CLI (aws) is not installed"

# A new or empty folder: never mix with files from somewhere else.
if [[ -e $out ]]; then
  [[ -d $out && ! -L $out ]] || die "--out exists and is not a folder"
  [[ -z $(ls -A "$out") ]] || die "--out must be new or empty"
else
  mkdir -p "$out"
fi

s3=(aws s3api)
[[ -z $endpoint ]] || s3+=(--endpoint-url "$endpoint")
chain="$prefix$tenant/$partition/"

# Every version and every delete marker under the chain's prefix (the CLI
# follows the pages). Text output: one "key<TAB>version" per line.
listing=$("${s3[@]}" list-object-versions --bucket "$bucket" --prefix "$chain" \
  --query 'Versions[].[Key,VersionId]' --output text) || die "listing the versions failed"
markers=$("${s3[@]}" list-object-versions --bucket "$bucket" --prefix "$chain" \
  --query 'length(DeleteMarkers || `[]`)' --output text) || die "listing the delete markers failed"

count=0
while IFS=$'\t' read -r key version; do
  [[ -n $key && $key != None ]] || continue
  name=${key#"$chain"}
  [[ $key == "$chain$name" && $name =~ ^[0-9]{20}-[0-9a-f]{64}\.json$ ]] \
    || die "unexpected object under $chain: ${key:0:200}"
  [[ $version =~ ^[A-Za-z0-9._-]{1,1024}$ && $version != null ]] \
    || die "$key: version id missing or not [A-Za-z0-9._-] (is versioning on?)"
  file="$out/${name%.json}.$version.json"
  [[ ! -e $file ]] || die "$key: version $version listed twice"
  "${s3[@]}" get-object --bucket "$bucket" --key "$key" --version-id "$version" "$file" \
    > /dev/null || die "fetching $key version $version failed"
  count=$((count + 1))
done <<< "$listing"

((count > 0)) || die "no checkpoint versions under s3://$bucket/$chain"
echo "fetched $count checkpoint version(s) from s3://$bucket/$chain into $out"
if [[ $markers =~ ^[0-9]+$ ]] && ((markers > 0)); then
  echo "WARNING: $markers delete marker(s) under s3://$bucket/$chain: someone tried to delete" \
    "kept checkpoints; the versions under them were fetched anyway" >&2
fi

#!/usr/bin/env bash
# Open or update the GitHub issue for a failed scheduled workflow run, so a
# red scheduled run cannot go unnoticed (the fuzz targets failed to build for
# a week before anyone saw it). One open issue per workflow, matched by exact
# title: a new failure comments on it, and closing it re-arms the next one.
#
# Uses only the `gh` CLI with the run's GITHUB_TOKEN; no outside service.
# Called by .github/workflows/scheduled-failure.yml. Inputs (environment):
#   GH_TOKEN, GH_REPO   read by gh
#   WORKFLOW            the failed workflow's name
#   RUN_URL             link to the failed run
#   SHA                 the commit it ran on
set -euo pipefail

: "${WORKFLOW:?}" "${RUN_URL:?}" "${SHA:?}"
# The name is spliced into a jq filter below: allow only plain names.
if [[ ! $WORKFLOW =~ ^[A-Za-z0-9\ _.-]+$ ]]; then
  echo "refusing an unexpected workflow name" >&2
  exit 1
fi

title="Scheduled run failed: $WORKFLOW"
body="The scheduled run of **$WORKFLOW** failed on \`${SHA:0:12}\` at $(date -u +%Y-%m-%dT%H:%MZ).

Run: $RUN_URL

Opened or updated by \`scripts/report-scheduled-failure.sh\`. Close this issue when the cause is fixed; the next failure opens a new one."

# Exact title match over open issues (not the search API, which lags).
number=$(gh issue list --state open --limit 500 --json number,title \
  --jq "[.[] | select(.title == \"$title\")][0].number // empty")

if [[ -n $number ]]; then
  gh issue comment "$number" --body "$body"
  echo "updated issue #$number"
else
  gh issue create --title "$title" --body "$body"
  echo "opened an issue: $title"
fi

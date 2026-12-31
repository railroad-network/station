#!/usr/bin/env bash
set -euo pipefail

# The jobs chose what to run by comparing against the base branch, and moving a
# pull request to another base starts no new run.
if [ "${GITHUB_EVENT_NAME:-}" = pull_request ] && [ "${GITHUB_BASE_REF:-}" != main ]; then
  echo "the base of this pull request was \`${GITHUB_BASE_REF:-}\`, not \`main\`." >&2
  echo "Once the base is \`main\`, push one commit; re-running this job keeps the old base." >&2
  exit 1
fi

jq -e 'type == "object" and length > 0' <<<"${RESULTS:-null}" >/dev/null 2>&1 ||
  { echo "no job results: the gate is wired wrong" >&2; exit 1; }

bad=$(jq -r --arg skip " ${MAY_SKIP:-} " '
  to_entries[]
  | .key as $job
  | .value.result as $result
  | select($result != "success")
  | select($result != "skipped" or ($skip | contains(" \($job) ") | not))
  | "\($job): \($result)"' <<<"$RESULTS")

if [ -n "$bad" ]; then
  printf 'not green:\n%s\n' "$bad" >&2
  exit 1
fi
echo "every required job is green"

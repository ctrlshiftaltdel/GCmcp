#!/usr/bin/env bash
# Bounded GitHub PR CI and workflow run poller with fail-fast, multi-PR/run support,
# optional initial delay, and exit-code-8 compatibility.
# Intended to be invoked via gcmcp run_host_command with read_only=True.
#
# Usage:
#   wait_pr_ci.sh [PR_NUMBER ...] [--pr N ...] [--delay SEC] [--interval SEC] [--max-polls N] [--required-only] [--repo OWNER/REPO]
#   wait_pr_ci.sh --run RUN_ID [--run ID ...] [--delay SEC] [--interval SEC] [--max-polls N] [--repo OWNER/REPO]
#   wait_pr_ci.sh --workflow WORKFLOW_NAME [--delay SEC] [--interval SEC] [--max-polls N] [--repo OWNER/REPO]
#
# Defaults:
#   --delay 0 --interval 15 --max-polls 36 (~540s of sleep alone; total wall time also includes gh request latency)
#
# Exit codes:
#   0   All checks / runs passed
#   1   One or more checks / runs failed/cancelled, or gh invocation failed
#   2   Invalid arguments
#   124 Timed out (max polls reached while checks / runs were still pending)

set -uo pipefail

PR_NUMS=()
RUN_IDS=()
WORKFLOW_NAME=""
REPO=""
DELAY=0
INTERVAL=15
MAX_POLLS=36
REQUIRED_ONLY=0
GRACE_EMPTY_POLLS=3

is_non_negative_int() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

# Split $1 on ASCII Unit Separator (0x1F) into named variables ($2, $3, ...); last variable receives remainder.
# Uses pure Bash parameter expansion so macOS /bin/bash 3.2 never writes /tmp heredoc files
# and workflow/job names containing '|' remain intact.
split_delim_vars() {
  local _sep=$'\x1f'
  local _str="$1"
  shift
  local _var _head
  while [[ $# -gt 1 ]]; do
    _var="$1"
    shift
    if [[ "$_str" == *"$_sep"* ]]; then
      _head="${_str%%"$_sep"*}"
      _str="${_str#*"$_sep"}"
    else
      _head="$_str"
      _str=""
    fi
    printf -v "$_var" '%s' "$_head"
  done
  if [[ $# -eq 1 ]]; then
    printf -v "$1" '%s' "$_str"
  fi
}

add_pr_arg() {
  local raw="$1"
  local added=0
  local IFS=','
  local part
  for part in $raw; do
    part="${part#\#}"
    if [[ -n "$part" ]]; then
      if [[ "$part" == -* ]] || ! is_non_negative_int "$part" || (( 10#$part <= 0 )); then
        echo "Invalid PR number: $part" >&2
        exit 2
      fi
      PR_NUMS+=("$((10#$part))")
      added=1
    fi
  done
  if [[ "$added" -eq 0 ]]; then
    echo "Invalid PR argument: $raw" >&2
    exit 2
  fi
}

add_run_arg() {
  local raw="$1"
  local added=0
  local IFS=','
  local part
  for part in $raw; do
    if [[ -n "$part" ]]; then
      if [[ "$part" == -* ]] || ! is_non_negative_int "$part" || (( 10#$part <= 0 )); then
        echo "Invalid run ID: $part" >&2
        exit 2
      fi
      RUN_IDS+=("$((10#$part))")
      added=1
    fi
  done
  if [[ "$added" -eq 0 ]]; then
    echo "Invalid --run argument: $raw" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pr)
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
        echo "Missing or invalid value for --pr" >&2
        exit 2
      fi
      add_pr_arg "$2"
      shift 2
      ;;
    --run)
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
        echo "Missing or invalid value for --run" >&2
        exit 2
      fi
      add_run_arg "$2"
      shift 2
      ;;
    --workflow)
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
        echo "Missing or invalid value for --workflow" >&2
        exit 2
      fi
      if [[ -n "$WORKFLOW_NAME" ]]; then
        echo "Duplicate --workflow option is not supported" >&2
        exit 2
      fi
      WORKFLOW_NAME="$2"
      shift 2
      ;;
    --repo|-R)
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
        echo "Missing or invalid value for $1" >&2
        exit 2
      fi
      REPO="$2"
      shift 2
      ;;
    --delay)
      if [[ $# -lt 2 || -z "${2:-}" ]] || ! is_non_negative_int "${2:-}"; then
        echo "Invalid value for --delay: '${2:-}' (expected non-negative integer)" >&2
        exit 2
      fi
      DELAY="$((10#$2))"
      shift 2
      ;;
    --interval)
      if [[ $# -lt 2 || -z "${2:-}" ]] || ! is_non_negative_int "${2:-}"; then
        echo "Invalid value for --interval: '${2:-}' (expected non-negative integer)" >&2
        exit 2
      fi
      INTERVAL="$((10#$2))"
      shift 2
      ;;
    --max-polls)
      if [[ $# -lt 2 || -z "${2:-}" ]] || ! is_non_negative_int "${2:-}" || (( 10#$2 <= 0 )); then
        echo "Invalid value for --max-polls: '${2:-}' (expected positive integer)" >&2
        exit 2
      fi
      MAX_POLLS="$((10#$2))"
      shift 2
      ;;
    --required-only)
      REQUIRED_ONLY=1
      shift
      ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
    *)
      add_pr_arg "$1"
      shift
      ;;
  esac
done

if [[ ${#PR_NUMS[@]} -gt 0 && ( ${#RUN_IDS[@]} -gt 0 || -n "$WORKFLOW_NAME" ) ]]; then
  echo "Cannot combine PR numbers with --run or --workflow" >&2
  exit 2
fi

if [[ ${#RUN_IDS[@]} -gt 0 && -n "$WORKFLOW_NAME" ]]; then
  echo "Cannot combine --run with --workflow" >&2
  exit 2
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "ERROR: gh CLI not found in PATH" >&2
  exit 1
fi

GH_REPO_ARGS=()
if [[ -n "$REPO" ]]; then
  GH_REPO_ARGS=(-R "$REPO")
fi

if [[ "$DELAY" -gt 0 ]]; then
  echo "Waiting ${DELAY}s before first poll..."
  sleep "$DELAY"
fi

# ---------------------------------------------------------------------------
# Mode A: GitHub Actions workflow / run polling (--run or --workflow)
# ---------------------------------------------------------------------------
if [[ ${#RUN_IDS[@]} -gt 0 || -n "$WORKFLOW_NAME" ]]; then
  # Deduplicate RUN_IDS if specified
  if [[ ${#RUN_IDS[@]} -gt 0 ]]; then
    UNIQUE_RUNS=()
    for rid in "${RUN_IDS[@]}"; do
      seen=0
      for existing in "${UNIQUE_RUNS[@]+"${UNIQUE_RUNS[@]}"}"; do
        if [[ "$existing" == "$rid" ]]; then
          seen=1
          break
        fi
      done
      if [[ "$seen" -eq 0 ]]; then
        UNIQUE_RUNS+=("$rid")
      fi
    done
    RUN_IDS=("${UNIQUE_RUNS[@]}")
  fi

  if [[ -n "$WORKFLOW_NAME" ]]; then
    echo "=== Waiting for workflow '${WORKFLOW_NAME}' latest run (delay=${DELAY}s, interval=${INTERVAL}s, max_polls=${MAX_POLLS}) ==="
  else
    RUN_DISPLAY=""
    for rid in "${RUN_IDS[@]}"; do
      RUN_DISPLAY+="${rid} "
    done
    RUN_DISPLAY="${RUN_DISPLAY% }"
    echo "=== Waiting for workflow run(s) ${RUN_DISPLAY} (delay=${DELAY}s, interval=${INTERVAL}s, max_polls=${MAX_POLLS}) ==="
  fi

  REMAINING_RUNS=("${RUN_IDS[@]+"${RUN_IDS[@]}"}")
  LAST_PENDING_SUMMARY=""

  for ((i = 1; i <= MAX_POLLS; i++)); do
    # Resolve latest run ID for --workflow if not yet pinned
    if [[ -n "$WORKFLOW_NAME" && ${#REMAINING_RUNS[@]} -eq 0 ]]; then
      LIST_OUT="$(gh run list "${GH_REPO_ARGS[@]+"${GH_REPO_ARGS[@]}"}" --workflow "$WORKFLOW_NAME" --limit 1 --json databaseId,status,conclusion,name,url 2>&1)"
      LIST_RC=$?
      RESOLVED_ID="$(RAW_JSON="$LIST_OUT" GH_RC="$LIST_RC" python3 -c '
import json, os, sys
SEP = "\x1f"
def clean(s):
    return str(s).replace(SEP, " ").replace("\r", " ").replace("\n", " ")
raw = os.environ.get("RAW_JSON", "").strip()
gh_rc = int(os.environ.get("GH_RC", "0"))
if gh_rc != 0 or not raw:
    msg = raw.splitlines()[0][:200] if raw else "empty output"
    print(SEP.join(["ERROR", str(gh_rc), clean(msg)]))
    sys.exit(0)
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    print(SEP.join(["ERROR", str(gh_rc), clean(raw.splitlines()[0][:200])]))
    sys.exit(0)
if not isinstance(data, list) or len(data) == 0:
    print(SEP.join(["EMPTY", "0", ""]))
    sys.exit(0)
rid = data[0].get("databaseId")
if not rid:
    print(SEP.join(["EMPTY", "0", ""]))
    sys.exit(0)
name = data[0].get("name") or ""
print(SEP.join(["OK", clean(rid), clean(name)]))
')"
      split_delim_vars "$RESOLVED_ID" R_STATUS R_VAL R_NAME
      if [[ "$R_STATUS" == "OK" ]]; then
        REMAINING_RUNS=("$R_VAL")
        RUN_IDS=("$R_VAL")
        echo "[poll ${i}/${MAX_POLLS}] Resolved workflow '${WORKFLOW_NAME}' -> run ${R_VAL}${R_NAME:+ (${R_NAME})}"
      elif [[ "$R_STATUS" == "EMPTY" ]]; then
        if [[ "$i" -le "$GRACE_EMPTY_POLLS" ]]; then
          echo "[poll ${i}/${MAX_POLLS}] No run found yet for workflow '${WORKFLOW_NAME}'; waiting..."
          LAST_PENDING_SUMMARY="workflow '${WORKFLOW_NAME}': awaiting run creation"
          if [[ "$i" -lt "$MAX_POLLS" ]]; then
            sleep "$INTERVAL"
          fi
          continue
        else
          echo "[poll ${i}/${MAX_POLLS}] No workflow runs found for '${WORKFLOW_NAME}' after ${GRACE_EMPTY_POLLS} polls." >&2
          exit 1
        fi
      else
        echo "[poll ${i}/${MAX_POLLS}] gh run list error (rc=${R_VAL}): ${R_NAME}" >&2
        if [[ "$i" -ge "$GRACE_EMPTY_POLLS" ]]; then
          exit 1
        fi
        LAST_PENDING_SUMMARY="workflow '${WORKFLOW_NAME}': gh error rc=${R_VAL}"
        if [[ "$i" -lt "$MAX_POLLS" ]]; then
          sleep "$INTERVAL"
        fi
        continue
      fi
    fi

    NEXT_REMAINING=()
    LAST_PENDING_SUMMARY=""

    for RUN_ID in "${REMAINING_RUNS[@]}"; do
      RAW_OUT="$(gh run view "$RUN_ID" "${GH_REPO_ARGS[@]+"${GH_REPO_ARGS[@]}"}" --json status,conclusion,name,url,jobs 2>&1)"
      GH_RC=$?

      PARSE_OUT="$(RAW_JSON="$RAW_OUT" GH_RC="$GH_RC" python3 -c '
import json, os, sys

SEP = "\x1f"
def clean(s):
    return str(s).replace(SEP, " ").replace("\r", " ").replace("\n", " ")

raw = os.environ.get("RAW_JSON", "").strip()
gh_rc = int(os.environ.get("GH_RC", "0"))

if gh_rc != 0 or not raw:
    first_line = raw.splitlines()[0][:200] if raw else "empty output"
    print(SEP.join(["ERROR", str(gh_rc), clean(first_line)]))
    sys.exit(0)

try:
    data = json.loads(raw)
except json.JSONDecodeError:
    first_line = raw.splitlines()[0][:200] if raw else ""
    print(SEP.join(["ERROR", str(gh_rc), clean(first_line)]))
    sys.exit(0)

if not isinstance(data, dict):
    print(SEP.join(["ERROR", str(gh_rc), "unexpected JSON payload"]))
    sys.exit(0)

status = str(data.get("status") or "").lower()
conclusion = str(data.get("conclusion") or "").lower()
name = clean(data.get("name") or "workflow")
url = clean(data.get("url") or "")
jobs = data.get("jobs") if isinstance(data.get("jobs"), list) else []

failed_jobs = []
pending_jobs = []
for job in jobs:
    if not isinstance(job, dict):
        continue
    jname = clean(job.get("name") or "job")
    jst = str(job.get("status") or "").lower()
    jconc = str(job.get("conclusion") or "").lower()
    jurl = clean(job.get("url") or "")
    if jst != "completed":
        pending_jobs.append(jname)
    elif jconc not in ("success", "neutral", "skipped", ""):
        suffix = ": " + jurl if jurl else ""
        failed_jobs.append(f"{jname} ({jconc}){suffix}")

if status == "completed":
    if conclusion in ("success", "neutral", "skipped"):
        print(SEP.join(["PASS", name, clean(conclusion), url]))
    else:
        conc = clean(conclusion or "failed")
        suffix = ": " + url if url else ""
        detail = "; ".join(failed_jobs) if failed_jobs else f"{name} ({conc}){suffix}"
        print(SEP.join(["FAIL", name, conc, clean(detail)]))
else:
    if failed_jobs:
        joined = "; ".join(failed_jobs)
        print(SEP.join(["FAIL", name, "job_failed", clean(joined)]))
    else:
        pdetail = ", ".join(pending_jobs[:6]) + (f" (+{len(pending_jobs)-6} more)" if len(pending_jobs) > 6 else "")
        st_val = clean(status or "pending")
        print(SEP.join(["PENDING", name, st_val, clean(pdetail)]))
')"

      split_delim_vars "$PARSE_OUT" R_STATE R_NAME R_SUB R_DETAIL
      RUN_TAG=" run ${RUN_ID}"

      case "$R_STATE" in
        PASS)
          echo "[poll ${i}/${MAX_POLLS}]${RUN_TAG} PASS: ${R_NAME} (${R_SUB})"
          ;;
        FAIL)
          echo "[poll ${i}/${MAX_POLLS}]${RUN_TAG} FAIL: ${R_NAME} (${R_SUB})"
          echo "FAILED run ${RUN_ID}: ${R_DETAIL}"
          exit 1
          ;;
        PENDING)
          echo "[poll ${i}/${MAX_POLLS}]${RUN_TAG} PENDING: ${R_NAME} (${R_SUB})${R_DETAIL:+ [${R_DETAIL}]}"
          NEXT_REMAINING+=("$RUN_ID")
          LAST_PENDING_SUMMARY+="run ${RUN_ID}: ${R_SUB}${R_DETAIL:+ (${R_DETAIL})}; "
          ;;
        *)
          echo "[poll ${i}/${MAX_POLLS}]${RUN_TAG} gh run view error (rc=${R_NAME}): ${R_SUB}" >&2
          if [[ "$i" -ge "$GRACE_EMPTY_POLLS" ]]; then
            exit 1
          fi
          NEXT_REMAINING+=("$RUN_ID")
          LAST_PENDING_SUMMARY+="run ${RUN_ID}: gh error rc=${R_NAME}; "
          ;;
      esac
    done

    if [[ ${#NEXT_REMAINING[@]} -eq 0 ]]; then
      if [[ ${#RUN_IDS[@]} -gt 1 ]]; then
        echo "ALL PASS: runs ${RUN_IDS[*]}"
      fi
      exit 0
    fi

    REMAINING_RUNS=("${NEXT_REMAINING[@]}")
    if [[ "$i" -lt "$MAX_POLLS" ]]; then
      sleep "$INTERVAL"
    fi
  done

  echo "Timed out after ${MAX_POLLS} polls waiting for workflow run(s). Remaining: ${LAST_PENDING_SUMMARY%; }" >&2
  exit 124
fi

# ---------------------------------------------------------------------------
# Mode B: Pull Request CI checks polling (default)
# ---------------------------------------------------------------------------
if [[ ${#PR_NUMS[@]} -eq 0 ]]; then
  AUTO_PR="$(gh pr view "${GH_REPO_ARGS[@]+"${GH_REPO_ARGS[@]}"}" --json number -q .number 2>/dev/null || true)"
  if [[ -z "$AUTO_PR" ]]; then
    echo "ERROR: PR number not provided and could not detect PR for current branch" >&2
    exit 2
  fi
  PR_NUMS=("$AUTO_PR")
fi

# Deduplicate PR numbers while preserving order
UNIQUE_PRS=()
for pr in "${PR_NUMS[@]}"; do
  seen=0
  for existing in "${UNIQUE_PRS[@]+"${UNIQUE_PRS[@]}"}"; do
    if [[ "$existing" == "$pr" ]]; then
      seen=1
      break
    fi
  done
  if [[ "$seen" -eq 0 ]]; then
    UNIQUE_PRS+=("$pr")
  fi
done
PR_NUMS=("${UNIQUE_PRS[@]}")

PR_LIST_DISPLAY=""
for pr in "${PR_NUMS[@]}"; do
  PR_LIST_DISPLAY+="#${pr} "
done
PR_LIST_DISPLAY="${PR_LIST_DISPLAY% }"

echo "=== Waiting for PR ${PR_LIST_DISPLAY} CI checks (delay=${DELAY}s, interval=${INTERVAL}s, max_polls=${MAX_POLLS}, required_only=${REQUIRED_ONLY}) ==="

# Track remaining (not-yet-passed) PRs across polls
REMAINING_PRS=("${PR_NUMS[@]}")
LAST_PENDING_SUMMARY=""

for ((i = 1; i <= MAX_POLLS; i++)); do
  NEXT_REMAINING=()
  LAST_PENDING_SUMMARY=""

  for PR_NUM in "${REMAINING_PRS[@]}"; do
    GH_ARGS=(pr checks "$PR_NUM" "${GH_REPO_ARGS[@]+"${GH_REPO_ARGS[@]}"}" --json name,state,bucket,link)
    if [[ "$REQUIRED_ONLY" -eq 1 ]]; then
      GH_ARGS+=(--required)
    fi

    # gh pr checks returns:
    #   0 = all checks passed
    #   1 = one or more checks failed (or CLI error)
    #   8 = checks are still pending
    RAW_OUT="$(gh "${GH_ARGS[@]}" 2>&1)"
    GH_RC=$?

    PARSE_OUT="$(RAW_JSON="$RAW_OUT" GH_RC="$GH_RC" python3 -c '
import json, os, sys

SEP = "\x1f"
def clean(s):
    return str(s).replace(SEP, " ").replace("\r", " ").replace("\n", " ")

raw = os.environ.get("RAW_JSON", "").strip()
gh_rc = int(os.environ.get("GH_RC", "0"))

if not raw:
    print(SEP.join(["EMPTY", str(gh_rc), ""]))
    sys.exit(0)

try:
    data = json.loads(raw)
except json.JSONDecodeError:
    first_line = raw.splitlines()[0][:200] if raw else ""
    print(SEP.join(["ERROR", str(gh_rc), clean(first_line)]))
    sys.exit(0)

if not isinstance(data, list):
    print(SEP.join(["ERROR", str(gh_rc), "unexpected JSON payload"]))
    sys.exit(0)

total = len(data)
if total == 0:
    print(SEP.join(["EMPTY", str(gh_rc), ""]))
    sys.exit(0)

passed = []
pending = []
failed = []
skipped = []

for item in data:
    name = clean(item.get("name") or "unknown")
    bucket = str(item.get("bucket") or "").lower()
    state = str(item.get("state") or "").upper()
    link = clean(item.get("link") or "")
    if bucket == "pass":
        passed.append(name)
    elif bucket == "skipping":
        skipped.append(name)
    elif bucket in ("fail", "cancel"):
        suffix = ": " + link if link else ""
        failed.append(f"{name} ({state}){suffix}")
    else:
        pending.append(name)

if failed:
    status = "FAIL"
    detail = "; ".join(failed)
elif pending:
    status = "PENDING"
    detail = ", ".join(pending[:6]) + (f" (+{len(pending)-6} more)" if len(pending) > 6 else "")
else:
    status = "PASS"
    detail = ""

print(SEP.join([status, str(total), str(len(passed)), str(len(skipped)), str(len(pending)), str(len(failed)), clean(detail)]))
')"

    split_delim_vars "$PARSE_OUT" STATUS F1 F2 F3 F4 F5 F6
    PR_TAG=""
    if [[ ${#PR_NUMS[@]} -gt 1 ]]; then
      PR_TAG=" PR #${PR_NUM}"
    fi

    case "$STATUS" in
      PASS)
        echo "[poll ${i}/${MAX_POLLS}]${PR_TAG} PASS: total=${F1} pass=${F2} skip=${F3} pending=0 fail=0"
        ;;
      FAIL)
        echo "[poll ${i}/${MAX_POLLS}]${PR_TAG} FAIL: total=${F1} pass=${F2} skip=${F3} pending=${F4} fail=${F5}"
        if [[ ${#PR_NUMS[@]} -gt 1 ]]; then
          echo "FAILED checks (PR #${PR_NUM}): ${F6}"
        else
          echo "FAILED checks: ${F6}"
        fi
        exit 1
        ;;
      PENDING)
        echo "[poll ${i}/${MAX_POLLS}]${PR_TAG} PENDING: total=${F1} pass=${F2} skip=${F3} pending=${F4} fail=0 (${F6})"
        NEXT_REMAINING+=("$PR_NUM")
        LAST_PENDING_SUMMARY+="PR #${PR_NUM}: ${F6}; "
        ;;
      EMPTY)
        if [[ "$i" -le "$GRACE_EMPTY_POLLS" ]]; then
          echo "[poll ${i}/${MAX_POLLS}]${PR_TAG} No checks reported yet (gh rc=${F1}); waiting for CI to register..."
          NEXT_REMAINING+=("$PR_NUM")
          LAST_PENDING_SUMMARY+="PR #${PR_NUM}: awaiting check registration; "
        else
          echo "[poll ${i}/${MAX_POLLS}]${PR_TAG} No CI checks found for PR #${PR_NUM} after ${GRACE_EMPTY_POLLS} polls (gh rc=${F1})." >&2
          exit 1
        fi
        ;;
      *)
        echo "[poll ${i}/${MAX_POLLS}]${PR_TAG} gh pr checks error (rc=${F1}): ${F2}" >&2
        if [[ "$i" -ge "$GRACE_EMPTY_POLLS" ]]; then
          exit 1
        fi
        NEXT_REMAINING+=("$PR_NUM")
        LAST_PENDING_SUMMARY+="PR #${PR_NUM}: gh error rc=${F1}; "
        ;;
    esac
  done

  if [[ ${#NEXT_REMAINING[@]} -eq 0 ]]; then
    if [[ ${#PR_NUMS[@]} -gt 1 ]]; then
      echo "ALL PASS: PR ${PR_LIST_DISPLAY}"
    fi
    exit 0
  fi

  REMAINING_PRS=("${NEXT_REMAINING[@]}")
  if [[ "$i" -lt "$MAX_POLLS" ]]; then
    sleep "$INTERVAL"
  fi
done

echo "Timed out after ${MAX_POLLS} polls waiting for PR ${PR_LIST_DISPLAY} CI checks. Remaining: ${LAST_PENDING_SUMMARY%; }" >&2
exit 124

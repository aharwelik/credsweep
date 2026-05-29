#!/usr/bin/env bash
# credsweep — zero-dependency secret & cloud-key scanner (Bash edition)
# Author: Anthony Harwelik  |  MIT License
# Scans a directory tree for leaked credentials, cloud keys, and private keys.
# No runtime dependencies beyond coreutils + grep. Offline by default.
set -euo pipefail

VERSION="1.0.0"

# ---------- defaults ----------
TARGET="."
FORMAT="table"        # table | json | sarif
WITH_ENTROPY=0        # opt-in generic high-entropy keyword scan
SHOW_SECRETS=0        # if 0, secrets are redacted in output
FAIL_ON_FIND=1        # exit non-zero when findings exist (CI/pre-commit friendly)
USE_COLOR=1
declare -a EXTRA_EXCLUDES=()

# ---------- help ----------
usage() {
  cat <<'EOF'
credsweep 1.0.0 — secret & cloud-key scanner

USAGE:
  credsweep.sh [PATH] [options]

OPTIONS:
  --format <table|json|sarif>   Output format (default: table)
  --entropy                     Also flag generic high-entropy secret assignments
  --show-secrets                Do not redact matched secrets (use with care)
  --no-fail                     Always exit 0 even when secrets are found
  --exclude-dir <name>          Extra directory name to skip (repeatable)
  --no-color                    Disable ANSI colors
  -h, --help                    Show this help
  -v, --version                 Print version

EXAMPLES:
  credsweep.sh .                          # scan current tree, human table
  credsweep.sh src --format sarif > r.sarif
  credsweep.sh . --entropy --format json
  credsweep.sh . --no-fail                # report but never break CI

EXIT CODES:
  0  no secrets found (or --no-fail)
  1  secrets found
  2  usage / runtime error
EOF
}

# ---------- arg parse ----------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --format)        FORMAT="${2:-}"; shift 2;;
    --entropy)       WITH_ENTROPY=1; shift;;
    --show-secrets)  SHOW_SECRETS=1; shift;;
    --no-fail)       FAIL_ON_FIND=0; shift;;
    --exclude-dir)   EXTRA_EXCLUDES+=("${2:-}"); shift 2;;
    --no-color)      USE_COLOR=0; shift;;
    -h|--help)       usage; exit 0;;
    -v|--version)    echo "credsweep $VERSION"; exit 0;;
    -* )             echo "credsweep: unknown option: $1" >&2; usage; exit 2;;
    * )              TARGET="$1"; shift;;
  esac
done

[[ -e "$TARGET" ]] || { echo "credsweep: path not found: $TARGET" >&2; exit 2; }
case "$FORMAT" in table|json|sarif) ;; *) echo "credsweep: bad --format: $FORMAT" >&2; exit 2;; esac
[[ -t 1 ]] || USE_COLOR=0

# ---------- colors ----------
if [[ $USE_COLOR -eq 1 ]]; then
  C_RST=$'\033[0m'; C_DIM=$'\033[2m'; C_RED=$'\033[31m'; C_YEL=$'\033[33m'
  C_CYA=$'\033[36m'; C_BLD=$'\033[1m'; C_MAG=$'\033[35m'
else
  C_RST=""; C_DIM=""; C_RED=""; C_YEL=""; C_CYA=""; C_BLD=""; C_MAG=""
fi

# ---------- rule table: rule|severity|flags|regex ----------
# flags: "i" = case-insensitive. -o capture is the matched token.
RULES=(
  "aws-access-key-id|HIGH||AKIA[0-9A-Z]{16}"
  "aws-secret-access-key|CRITICAL|i|aws_?(secret|sk)_?(access)?_?key[\"' ]*[:=][\"' ]*[A-Za-z0-9/+=]{40}"
  "gcp-api-key|HIGH||AIza[0-9A-Za-z_-]{35}"
  "github-token|HIGH||gh[pousr]_[0-9A-Za-z]{36,}"
  "github-fine-grained-pat|HIGH||github_pat_[0-9A-Za-z_]{60,}"
  "slack-token|HIGH||xox[baprs]-[0-9A-Za-z-]{10,}"
  "slack-webhook|MEDIUM||https://hooks\.slack\.com/services/[A-Za-z0-9/]+"
  "stripe-secret-key|CRITICAL||sk_(live|test)_[0-9A-Za-z]{16,}"
  "openai-key|HIGH||sk-(proj-)?[A-Za-z0-9_-]{20,}"
  "anthropic-key|HIGH||sk-ant-[A-Za-z0-9_-]{20,}"
  "npm-token|HIGH||npm_[0-9A-Za-z]{36}"
  "private-key-block|CRITICAL||-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----"
  "jwt|MEDIUM||eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"
  "azure-storage-conn|CRITICAL|i|AccountKey=[A-Za-z0-9/+=]{40,}"
  "azure-client-secret|HIGH|i|client_?secret[\"' ]*[:=][\"' ]*[A-Za-z0-9._~-]{20,}"
  "google-oauth-secret|HIGH||GOCSPX-[A-Za-z0-9_-]{20,}"
)
# opt-in generic rule (noisy without entropy gate)
GENERIC_RULE="generic-secret-assignment|LOW|i|(password|passwd|pwd|secret|token|api[_-]?key)[\"' ]*[:=][\"' ]*[A-Za-z0-9/+=_.-]{12,}"

# ---------- excludes ----------
GREP_EX=( --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor
          --exclude-dir=dist --exclude-dir=build --exclude-dir=.venv
          --exclude-dir=venv --exclude-dir=.terraform --exclude-dir=target
          --exclude-dir=.next --exclude-dir=.cache )
for d in "${EXTRA_EXCLUDES[@]:-}"; do [[ -n "$d" ]] && GREP_EX+=( --exclude-dir="$d" ); done
# never scan ourselves' redaction; allow scanning .env etc (that's the point)

# ---------- shannon entropy (bits/char) via awk ----------
entropy() {
  awk -v s="$1" 'BEGIN{
    n=length(s); if(n==0){print 0; exit}
    for(i=1;i<=n;i++){c=substr(s,i,1); f[c]++}
    H=0; for(c in f){p=f[c]/n; H-=p*log(p)/log(2)}
    printf("%.2f", H)
  }'
}

redact() {
  local s="$1" n=${#s}
  if [[ $SHOW_SECRETS -eq 1 ]]; then printf '%s' "$s"; return; fi
  if (( n <= 8 )); then printf '********'; else printf '%s' "${s:0:4}…****…${s: -2}"; fi
}

json_escape() {
  local s="$1"
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}
  s=${s//$'\r'/\\r}; s=${s//$'\n'/\\n}
  printf '%s' "$s"
}

sev_rank() { case "$1" in CRITICAL) echo 4;; HIGH) echo 3;; MEDIUM) echo 2;; LOW) echo 1;; *) echo 0;; esac; }

# ---------- scan ----------
TMP="$(mktemp -t credsweep.XXXXXX)"
trap 'rm -f "$TMP"' EXIT

scan_rule() {
  local rule="$1" sev="$2" flags="$3" regex="$4"
  local gi=(); [[ "$flags" == *i* ]] && gi=(-i)
  # grep exits 1 on no-match; tolerate it so set -e/pipefail don't abort the run.
  local hits
  hits="$(grep -rInoE ${gi[@]+"${gi[@]}"} "${GREP_EX[@]}" -e "$regex" "$TARGET" 2>/dev/null || true)"
  [[ -z "$hits" ]] && return 0
  # -r recursive, -I skip binary, -n line numbers, -o only-match, -E ERE
  printf '%s\n' "$hits" | \
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    # line == path:lineno:token  (split on first two colons)
    local f rest ln tok
    f=${line%%:*}; rest=${line#*:}; ln=${rest%%:*}; tok=${rest#*:}
    [[ -z "$tok" ]] && continue
    # entropy gate for generic rule
    if [[ "$rule" == generic-secret-assignment ]]; then
      local val="${tok##*[:=]}"; val="${val//[\"\' ]/}"
      local H; H=$(entropy "$val")
      awk -v h="$H" 'BEGIN{exit !(h+0 >= 3.5)}' || continue
    fi
    # sanitize token for TSV
    local clean=${tok//$'\t'/ }; clean=${clean//$'\n'/ }
    printf '%s\t%s\t%s\t%s\t%s\n' "$rule" "$sev" "$f" "$ln" "$clean" >>"$TMP"
  done
  return 0
}

for entry in "${RULES[@]}"; do
  IFS='|' read -r r s fl rx <<<"$entry"
  scan_rule "$r" "$s" "$fl" "$rx"
done
if [[ $WITH_ENTROPY -eq 1 ]]; then
  IFS='|' read -r r s fl rx <<<"$GENERIC_RULE"
  scan_rule "$r" "$s" "$fl" "$rx"
fi

COUNT=0; [[ -s "$TMP" ]] && COUNT=$(wc -l <"$TMP" | tr -d ' ')

# ---------- render ----------
render_table() {
  if [[ "$COUNT" -eq 0 ]]; then
    printf '%s✓ credsweep: no secrets found%s in %s\n' "$C_CYA" "$C_RST" "$TARGET"
    return
  fi
  printf '%s%scredsweep %s%s — %s%d finding(s)%s in %s\n\n' \
    "$C_BLD" "$C_MAG" "$VERSION" "$C_RST" "$C_RED" "$COUNT" "$C_RST" "$TARGET"
  # sort by severity desc then file
  while IFS=$'\t' read -r rule sev f ln tok; do
    printf '%d\t%s\t%s\t%s\t%s\t%s\n' "$(sev_rank "$sev")" "$sev" "$f" "$ln" "$rule" "$tok"
  done <"$TMP" | sort -t$'\t' -k1,1nr -k3,3 | \
  while IFS=$'\t' read -r _ sev f ln rule tok; do
    local color="$C_YEL"; case "$sev" in CRITICAL|HIGH) color="$C_RED";; esac
    printf '  %s%-8s%s %s%s:%s%s  %s%s%s\n    %s%s%s\n' \
      "$color" "$sev" "$C_RST" "$C_DIM" "$f" "$ln" "$C_RST" \
      "$C_CYA" "$rule" "$C_RST" "$C_DIM" "$(redact "$tok")" "$C_RST"
  done
  printf '\n%sTip:%s rotate any real key immediately; add the file to .gitignore; rerun with --entropy for deeper coverage.\n' "$C_BLD" "$C_RST"
}

render_json() {
  printf '{\n  "tool": "credsweep",\n  "version": "%s",\n  "target": "%s",\n  "count": %d,\n  "findings": [\n' \
    "$VERSION" "$(json_escape "$TARGET")" "$COUNT"
  local first=1
  while IFS=$'\t' read -r rule sev f ln tok; do
    [[ -z "$rule" ]] && continue
    [[ $first -eq 0 ]] && printf ',\n'; first=0
    printf '    {"rule": "%s", "severity": "%s", "file": "%s", "line": %s, "match": "%s"}' \
      "$(json_escape "$rule")" "$sev" "$(json_escape "$f")" "$ln" "$(json_escape "$(redact "$tok")")"
  done <"$TMP"
  printf '\n  ]\n}\n'
}

render_sarif() {
  printf '{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"credsweep","version":"%s","informationUri":"https://github.com/aharwelik/credsweep","rules":[]}},"results":[' "$VERSION"
  local first=1
  while IFS=$'\t' read -r rule sev f ln tok; do
    [[ -z "$rule" ]] && continue
    local level="warning"; case "$sev" in CRITICAL|HIGH) level="error";; esac
    [[ $first -eq 0 ]] && printf ','; first=0
    printf '{"ruleId":"%s","level":"%s","message":{"text":"%s secret detected (%s)"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"%s"},"region":{"startLine":%s}}}]}' \
      "$(json_escape "$rule")" "$level" "$sev" "$(json_escape "$rule")" "$(json_escape "$f")" "$ln"
  done <"$TMP"
  printf ']}]}\n'
}

case "$FORMAT" in
  table) render_table;;
  json)  render_json;;
  sarif) render_sarif;;
esac

if [[ "$COUNT" -gt 0 && $FAIL_ON_FIND -eq 1 ]]; then exit 1; fi
exit 0

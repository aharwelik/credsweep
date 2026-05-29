#!/usr/bin/env bash
# Generates a "leaky" example project for demoing/testing credsweep.
#
# Why a generator instead of a committed file?
#   Committing a file full of secret-shaped strings trips GitHub push protection
#   (and is just bad hygiene). Here, every value is assembled from fragments at
#   RUNTIME, so no complete secret literal ever lives in version control — yet the
#   produced file contains fully-formed (fake) secrets for the scanner to catch.
#
# Output (gitignored): examples/leaky-project/config.example.env
set -euo pipefail

OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/leaky-project"
OUT="$OUT_DIR/config.example.env"
mkdir -p "$OUT_DIR"

# --- assemble fake secrets from fragments (never contiguous in source) ---
AWS_ID="AKIA""IOSFODNN7EXAMPLE"
AWS_SECRET="wJalrXUtnFEMI/K7MDENG/""bPxRfiCYEXAMPLEKEY"
GH_TOKEN="ghp_""1234567890abcdefghijklmnopqrstuvwx12"
OPENAI="sk-proj-""abcdEFGHijklMNOPqrstUVWXyz0123456789"
ANTHROPIC="sk-ant-""api03-EXAMPLEexampleEXAMPLEexample01234"
STRIPE="sk_live_""51HxExampleExampleExampleExample"
GOOGLE="AIza""SyA-EXAMPLE-EXAMPLE-EXAMPLE-EXAMPLE123"
SLACK="https://hooks.slack.com/""services/""T00000000/B00000000/""XXXXXXXXXXXXXXXXXXXXXXXX"
AZURE="AccountKey=""abcdEFGH1234567890abcdEFGH1234567890abcdEFGH12=="

cat > "$OUT" <<EOF
# Intentionally-planted FAKE secrets for demoing credsweep. None are real.
AWS_ACCESS_KEY_ID=$AWS_ID
aws_secret_access_key = $AWS_SECRET
GITHUB_TOKEN=$GH_TOKEN
OPENAI_API_KEY=$OPENAI
ANTHROPIC_API_KEY=$ANTHROPIC
STRIPE_SECRET=$STRIPE
GOOGLE_API_KEY=$GOOGLE
SLACK_WEBHOOK=$SLACK
AZURE_STORAGE=DefaultEndpointsProtocol=https;AccountName=demo;$AZURE
db_password = "hunter2hunter2hunter2"
EOF

echo "wrote $OUT"

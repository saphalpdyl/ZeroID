#!/usr/bin/env bash
# Runs the ZeroID identity service with service/.env loaded.
set -euo pipefail
cd "$(dirname "$0")/../service"
set -a; source .env; set +a
exec go run ./cmd/zeroid

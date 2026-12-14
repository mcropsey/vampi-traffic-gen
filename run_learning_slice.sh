#!/usr/bin/env bash
# Ongoing sensor learning: a small batch of NEW consumers (fresh signup + login +
# normal use, each with its own public client IP and token) every scheduled run,
# so the API keeps learning. Called at the end of run_baseline_hourly.sh.
# Usage: ./run_learning_slice.sh [consumers]   (default ${LEARN_CONSUMERS:-25})
set -u
cd "$(dirname "$0")"
N="${1:-${LEARN_CONSUMERS:-25}}"
PY=python3; [ -x .venv/bin/python3 ] && PY=.venv/bin/python3
CFG=vampi_config_learning_slice.yaml; mkdir -p logs
sed -e 's/^  findings: true/  findings: false/' -e 's/^  warmup: false/  warmup: true/' \
    -e "s/^  consumers: [0-9]*/  consumers: $N/" -e 's/^  threads: [0-9]*/  threads: 2/' \
    vampi_config.yaml > "$CFG"
{ echo "$(date '+%F %T') learning slice: $N new consumers"
  "$PY" vampi_traffic.py --config "$CFG" 2>&1 | grep -E "^warmup\."; } >> logs/learning_slice.log

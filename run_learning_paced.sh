#!/usr/bin/env bash
# Paced learning warmup for VAmPI (API security sensor consumer learning).
# Kong rate-limits each service per IP (1000/min, 20000/hour); each consumer
# journey is ~8 requests, so 100 consumers every 3 min stays well under it.
# Warmup only (findings off), built from vampi_config.yaml -> vampi_config_learning.yaml.
# Usage: [LEARN_THREADS=3] ./run_learning_paced.sh [total_consumers]   (default 5000)
# VAmPI is a single small container: more than ~3 parallel consumers overloads it.
# Log:   logs/learning_paced.log
set -u
cd "$(dirname "$0")"
TOTAL="${1:-5000}"; CHUNK=100; PERIOD=180; ROUNDS=$(( (TOTAL + CHUNK - 1) / CHUNK ))
CFG=vampi_config_learning.yaml; LOG=logs/learning_paced.log; mkdir -p logs
sed -e 's/^  findings: true/  findings: false/' -e 's/^  warmup: false/  warmup: true/' \
    -e "s/^  consumers: [0-9]*/  consumers: $CHUNK/" -e "s/^  threads: [0-9]*/  threads: ${LEARN_THREADS:-3}/" \
    vampi_config.yaml > "$CFG"
echo "$(date '+%F %T') start: $ROUNDS rounds x $CHUNK consumers" >> "$LOG"
for r in $(seq 1 "$ROUNDS"); do
  t0=$(date +%s); echo "$(date '+%F %T') round $r/$ROUNDS" >> "$LOG"
  python3 vampi_traffic.py --config "$CFG" 2>&1 | grep -E "^warmup\." >> "$LOG"
  left=$(( PERIOD - ($(date +%s) - t0) ))
  [ "$r" -lt "$ROUNDS" ] && [ "$left" -gt 0 ] && sleep "$left"
done
echo "$(date '+%F %T') done: $((ROUNDS * CHUNK)) consumers" >> "$LOG"

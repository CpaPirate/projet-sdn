#!/usr/bin/env bash
# Script maître du projet SDN : déploiement, scénarios, démonstration.
set -euo pipefail
cd "$(dirname "$0")/.."

wait_healthy() {
  echo "Attente du controleur POX..."
  for _ in $(seq 1 30); do
    if [ "$(docker inspect -f '{{.State.Health.Status}}' pox 2>/dev/null || echo none)" = healthy ]; then
      echo "POX pret."; return 0
    fi
    sleep 2
  done
  echo "POX n'est pas devenu healthy."; return 1
}

attack_rate() {
  local labels feat start end
  labels=$(ls -t results/labels_*.csv | head -1)
  feat=$(ls -t results/features_*.csv | head -1)
  start=$(tail -1 "$labels" | cut -d, -f2)
  end=$(tail -1 "$labels" | cut -d, -f3)
  awk -F, -v s="$start" -v e="$end" \
    '$2==2 && $1>=s && $1<=e {sum+=$4; n++} END{if(n) printf "%.0f", sum/n; else print "NA"}' "$feat"
}

case "${1:-help}" in
  check)
    command -v docker >/dev/null && echo "Docker OK" || { echo "Docker manquant"; exit 1; }
    docker compose version >/dev/null && echo "Compose OK" || { echo "Compose manquant"; exit 1; }
    lsmod | grep -q openvswitch && echo "Module openvswitch OK" \
      || { echo "Charge le module : sudo modprobe openvswitch"; exit 1; }
    ;;
  up)
    "$0" check
    docker compose up -d --build
    wait_healthy
    ;;
  defense)
    DEFENSE="${2:-on}" docker compose up -d --force-recreate --no-deps pox >/dev/null
    wait_healthy >/dev/null
    echo "POX relance avec defense=${2:-on}"
    ;;
  scenario)
    docker compose exec mininet python3 /opt/sdn/mininet/scenario.py "${@:2}"
    ;;
  demo)
    echo "=== DEMONSTRATION : SYN flood, avant et apres la defense ==="
    rate_off=0; rate_on=0
    for mode in off on; do
      echo; echo "----- defense = $mode -----"
      "$0" defense "$mode" >/dev/null
      docker compose exec mininet python3 /opt/sdn/mininet/scenario.py \
        --scenario synflood --duration 50 --attack-start 15 --attack-end 40 >/dev/null 2>&1
      r=$(attack_rate)
      [ "$mode" = off ] && rate_off=$r || rate_on=$r
      echo "Debit moyen pendant l'attaque (s2) : $r PacketIn/s"
    done
    echo; echo "=== BILAN ==="
    echo "Sans defense : $rate_off PacketIn/s  (attaque subie)"
    echo "Avec defense : $rate_on PacketIn/s  (source coupee par le controleur)"
    awk -v o="$rate_off" -v n="$rate_on" \
      'BEGIN{ if(o>0) printf "Reduction du trafic d attaque : %.0f%%\n", (o-n)/o*100 }'
    ;;
  dataset) docker compose exec pox python3 /opt/sdn/ml/build_dataset.py ;;
  train)   docker compose exec pox python3 /opt/sdn/ml/train.py ;;
  down)    docker compose down ;;
  clean)   docker compose exec mininet mn -c 2>/dev/null || true ;;
  *)
    echo "Usage : $0 {check|up|defense on|off|scenario ...|demo|dataset|train|down|clean}"
    ;;
esac

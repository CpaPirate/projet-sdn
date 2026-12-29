#!/usr/bin/env bash
# Script maître du projet SDN : déploiement, scénarios, démonstration.
set -euo pipefail
cd "$(dirname "$0")/.."          # se placer à la racine du projet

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

# Débit moyen de PacketIn sur s2 pendant la dernière attaque jouée.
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
  defense)                        # relance POX avec defense on/off
    DEFENSE="${2:-on}" docker compose up -d --force-recreate --no-deps pox >/dev/null
    wait_healthy >/dev/null
    echo "POX relance avec defense=${2:-on}"
    ;;
  scenario)                       # scenario.py avec ses arguments
    docker compose exec mininet python3 /opt/sdn/mininet/scenario.py "${@:2}"
    ;;
  demo)                           # demonstration avant / apres la defense
    echo "=== DEMONSTRATION : SYN flood, avant et apres la defense ==="
    for mode in off on; do
      echo; echo "----- defense = $mode -----"
      "$0" defense "$mode" >/dev/null
      docker compose exec mininet python3 /opt/sdn/mininet/scenario.py \
        --scenario synflood --duration 50 --attack-start 15 --attack-end 40 >/dev/null 2>&1
      if docker compose logs pox | grep -q MITIGATION; then
        echo "Blocage par le controleur : OUI"
      else
        echo "Blocage par le controleur : NON"
      fi
      echo "Debit moyen pendant l'attaque (s2) : $(attack_rate) PacketIn/s"
    done
    ;;
  dataset) docker compose exec pox python3 /opt/sdn/ml/build_dataset.py ;;
  train)   docker compose exec pox python3 /opt/sdn/ml/train.py ;;
  down)    docker compose down ;;
  clean)   docker compose exec mininet mn -c 2>/dev/null || true ;;
  *)
    echo "Usage : $0 {check|up|defense on|off|scenario ...|demo|dataset|train|down|clean}"
    ;;
esac

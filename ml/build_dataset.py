#!/usr/bin/env python3
"""Fusionne les mesures et les étiquettes en un seul jeu de données étiqueté.

Chaque fenêtre de mesure reçoit le label 1 si elle tombe pendant un SYN flood, 0 sinon.
"""
import csv
import glob
import os

RESULTS = '/opt/sdn/results'
FEATURES = ['n_flows', 'packet_in_rate', 'new_flow_rate', 'avg_pkts_per_flow',
            'avg_bytes_per_flow', 'small_flow_ratio', 'n_src_ips', 'src_ip_entropy']

# 1. Récupérer les fenêtres d'attaque (uniquement les SYN flood)
windows = []
for path in glob.glob(RESULTS + '/labels_*.csv'):
    for row in csv.DictReader(open(path)):
        if row['scenario'] == 'synflood' and row['attack_start']:
            windows.append((float(row['attack_start']), float(row['attack_end'])))
print('%d fenetres d\'attaque trouvees' % len(windows))


def is_attack(ts):
    return any(start <= ts <= end for start, end in windows)


# 2. Étiqueter chaque ligne de mesure
rows = []
for path in glob.glob(RESULTS + '/features_*.csv'):
    for r in csv.DictReader(open(path)):
        rec = {k: float(r[k]) for k in FEATURES}
        rec['label'] = 1 if is_attack(float(r['timestamp'])) else 0
        rows.append(rec)

out = os.path.join(RESULTS, 'dataset.csv')
with open(out, 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=FEATURES + ['label'])
    w.writeheader()
    w.writerows(rows)

n_att = sum(r['label'] for r in rows)
print('Jeu de donnees : %d lignes (%d attaque, %d normal) -> %s'
      % (len(rows), n_att, len(rows) - n_att, out))

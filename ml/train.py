#!/usr/bin/env python3
"""Entraîne et compare trois modèles de détection de DoS, puis exporte le meilleur."""
import csv

import joblib
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

FEATURES = ['n_flows', 'packet_in_rate', 'new_flow_rate', 'avg_pkts_per_flow',
            'avg_bytes_per_flow', 'small_flow_ratio', 'n_src_ips', 'src_ip_entropy']

rows = list(csv.DictReader(open('/opt/sdn/results/dataset.csv')))
X = np.array([[float(r[k]) for k in FEATURES] for r in rows])
y = np.array([int(r['label']) for r in rows])
print('Donnees : %d exemples, %d attaque' % (len(y), int(y.sum())))

# Séparation entraînement / test (30 % pour le test)
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=0, stratify=y)
scaler = StandardScaler().fit(Xtr)
Xtr_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xte)

models = {
    'KNN': KNeighborsClassifier(n_neighbors=5),
    'SVM': SVC(kernel='rbf'),
    'Arbre': DecisionTreeClassifier(max_depth=4, random_state=0),
}

print('\n%-8s %10s %8s %8s' % ('Modele', 'Precision', 'Rappel', 'F1'))
best, best_f1, best_name = None, -1, ''
for name, m in models.items():
    m.fit(Xtr_s, ytr)
    pred = m.predict(Xte_s)
    pr = precision_score(yte, pred, zero_division=0)
    rc = recall_score(yte, pred, zero_division=0)
    f1 = f1_score(yte, pred, zero_division=0)
    print('%-8s %10.3f %8.3f %8.3f' % (name, pr, rc, f1))
    if f1 > best_f1:
        best, best_f1, best_name = m, f1, name

# Comparaison avec un simple seuil (référence)
idx = FEATURES.index('packet_in_rate')
pseuil = (Xte[:, idx] > 50).astype(int)
print('%-8s %10.3f %8.3f %8.3f' % ('Seuil>50', precision_score(yte, pseuil, zero_division=0),
                                   recall_score(yte, pseuil, zero_division=0),
                                   f1_score(yte, pseuil, zero_division=0)))

print('\nMeilleur modele : %s' % best_name)
print('Matrice de confusion (lignes = reel, colonnes = predit) :')
print(confusion_matrix(yte, best.predict(Xte_s)))

joblib.dump({'model': best, 'scaler': scaler, 'features': FEATURES},
            '/opt/sdn/models/dos_model.joblib')
print('\nModele exporte dans models/dos_model.joblib')

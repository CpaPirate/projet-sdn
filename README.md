# Projet SDN : détection et mitigation d'attaques réseau

Environnement SDN conteneurisé avec Docker Compose : un conteneur **Mininet** simule la
topologie, un conteneur **POX** la contrôle en OpenFlow 1.0. Attaques étudiées :
ARP spoofing et déni de service (DoS), détectées et bloquées par le contrôleur.

## Architecture

| Élément | Rôle | Adresse |
| --- | --- | --- |
| Conteneur `pox` | Contrôleur SDN | 172.28.0.10:6633 |
| Conteneur `mininet` | Émulation du réseau | 172.28.0.20 |
| Sous-réseau 1 (s1) | Serveur web, 2 générateurs de trafic | 10.0.1.0/24 |
| Sous-réseau 2 (s2) | 2 clients HTTP, attaquant | 10.0.2.0/24 |
| r1 | Routeur entre les deux sous-réseaux | 10.0.1.254 / 10.0.2.254 |

## Utilisation

Prérequis : hôte Linux avec Docker, Docker Compose et le module noyau `openvswitch`.

    docker compose up -d --build                                          # construire et démarrer
    docker compose exec mininet python3 /opt/sdn/mininet/topo.py --test   # tester la topologie
    docker compose down                                                   # tout arrêter

## Avancement

| Phase | Contenu | Statut | Tag |
| --- | --- | --- | --- |
| 1 | Environnement Docker Compose (Mininet + POX) | Fait | `phase-1` |
| 2 | Topologie : 2 sous-réseaux, routeur r1, switchs OpenFlow | Fait | `phase-2` |
| 3 | Contrôleur POX personnalisé et collecte des statistiques | Fait | `phase-3` |
| 4 | Trafic légitime et mesures de référence | Fait | `phase-4` |
| 5 | Attaques ARP spoofing et DoS | Fait | `phase-5` |
| 6 | Détection (règles ARP, Machine Learning DoS) | Fait | `phase-6` |
| 7 | Mitigation via le contrôleur (blocage OpenFlow) | Fait | `phase-7` |
| 8 | Automatisation complète (script maître et démo) | Fait | `phase-8` |

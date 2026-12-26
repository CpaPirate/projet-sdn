#!/usr/bin/env python3
"""Trafic légitime en continu, puis attaque optionnelle horodatée (vérité terrain).

Exemples :
  scenario.py --scenario baseline --duration 60
  scenario.py --scenario arp      --duration 60 --attack-start 20 --attack-end 40
  scenario.py --scenario synflood --duration 60 --attack-start 20 --attack-end 40
"""
import argparse
import os
import time
from functools import partial

from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

from topo import ProjetTopo, POX_IP, POX_PORT

RESULTS = '/opt/sdn/results'


def start_legit(net):
    """Démarre le serveur web, les générateurs de trafic et les clients HTTP."""
    web = net.get('web')
    web.cmd('mkdir -p /tmp/www && echo "Projet SDN" > /tmp/www/index.html')
    web.cmd('python3 -m http.server 80 --directory /tmp/www >/tmp/web.log 2>&1 &')
    web.cmd('iperf3 -s -D')  # serveur iperf3 en arrière-plan
    time.sleep(1)

    # Générateurs : flux TCP répétés vers le serveur (trafic de fond chargé)
    for g in ('tg1', 'tg2'):
        net.get(g).cmd('bash -c "while true; do iperf3 -c 10.0.1.10 -t 5 '
                       '>/dev/null 2>&1; sleep 1; done" &')
    # Clients : requêtes HTTP périodiques vers le serveur
    for c in ('c1', 'c2'):
        net.get(c).cmd('bash -c "while true; do curl -s -o /dev/null '
                       '--max-time 3 http://10.0.1.10/; sleep 0.5; done" &')


def stop_legit(net):
    for h in ('tg1', 'tg2', 'c1', 'c2'):
        net.get(h).cmd('pkill -f "while true"; pkill iperf3; pkill curl')
    net.get('web').cmd('pkill -f http.server; pkill iperf3')


def launch_attack(net, scenario):
    att = net.get('att')
    if scenario == 'arp':
        att.cmd('sysctl -w net.ipv4.ip_forward=1')  # MITM : on relaie le trafic
        att.cmd('python3 /opt/sdn/mininet/arp_spoof.py '
                '10.0.2.10 10.0.2.11 10.0.2.254 >/tmp/attack.log 2>&1 &')
    elif scenario == 'synflood':
        att.cmd('hping3 -S -i u1000 -p 80 10.0.1.10 >/tmp/attack.log 2>&1 &')


def stop_attack(net):
    att = net.get('att')
    att.cmd('pkill -f arp_spoof; pkill hping3')
    att.cmd('sysctl -w net.ipv4.ip_forward=0')


def write_labels(scenario, start_ts, end_ts):
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, 'labels_%s.csv' % time.strftime('%Y%m%d_%H%M%S'))
    with open(path, 'w') as f:
        f.write('scenario,attack_start,attack_end\n')
        f.write('%s,%s,%s\n' % (scenario, start_ts, end_ts))
    return path


def main():
    p = argparse.ArgumentParser(description='Scénario trafic + attaque')
    p.add_argument('--scenario', choices=['baseline', 'arp', 'synflood'], default='baseline')
    p.add_argument('--duration', type=int, default=60)
    p.add_argument('--attack-start', type=int, default=20)
    p.add_argument('--attack-end', type=int, default=40)
    args = p.parse_args()

    setLogLevel('info')
    switch = partial(OVSSwitch, protocols='OpenFlow10')
    net = Mininet(topo=ProjetTopo(), switch=switch, controller=None)
    net.addController('c0', controller=RemoteController, ip=POX_IP, port=POX_PORT)

    start_ts = end_ts = ''
    try:
        net.start()
        net.waitConnected(timeout=10)
        start_legit(net)
        info('*** Trafic legitime demarre (scenario : %s)\n' % args.scenario)

        if args.scenario == 'baseline':
            time.sleep(args.duration)
        else:
            time.sleep(args.attack_start)
            start_ts = round(time.time(), 3)
            info('*** Attaque %s demarree a %s\n' % (args.scenario, start_ts))
            launch_attack(net, args.scenario)
            time.sleep(args.attack_end - args.attack_start)
            stop_attack(net)
            end_ts = round(time.time(), 3)
            info('*** Attaque arretee a %s\n' % end_ts)
            time.sleep(args.duration - args.attack_end)

        path = write_labels(args.scenario, start_ts, end_ts)
        info('*** Verite terrain ecrite dans %s\n' % path)
    finally:
        stop_attack(net)
        stop_legit(net)
        net.stop()


if __name__ == '__main__':
    main()

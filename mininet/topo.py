#!/usr/bin/env python3
"""Topologie du projet SDN : deux sous-réseaux reliés par le routeur r1,
switchs OpenFlow s1 et s2 pilotés par le contrôleur POX distant."""

import argparse
import sys
import time
from functools import partial

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSSwitch, RemoteController
from mininet.topo import Topo

POX_IP = '172.28.0.10'
POX_PORT = 6633

# nom, IP, MAC, switch, port du switch (plan d'adressage)
HOSTS = [
    ('web', '10.0.1.10/24', '00:00:00:00:01:10', 's1', 1),
    ('tg1', '10.0.1.11/24', '00:00:00:00:01:11', 's1', 2),
    ('tg2', '10.0.1.12/24', '00:00:00:00:01:12', 's1', 3),
    ('c1',  '10.0.2.10/24', '00:00:00:00:02:10', 's2', 1),
    ('c2',  '10.0.2.11/24', '00:00:00:00:02:11', 's2', 2),
    ('att', '10.0.2.20/24', '00:00:00:00:02:20', 's2', 3),
]
GATEWAY = {'s1': '10.0.1.254', 's2': '10.0.2.254'}


class LinuxRouter(Node):
    """Machine Linux qui fait suivre les paquets entre ses interfaces."""

    def config(self, **params):
        super().config(**params)
        self.cmd('sysctl -w net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl -w net.ipv4.ip_forward=0')
        super().terminate()


class ProjetTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1', dpid='0000000000000001')
        s2 = self.addSwitch('s2', dpid='0000000000000002')
        switches = {'s1': s1, 's2': s2}

        r1 = self.addNode('r1', cls=LinuxRouter, ip='10.0.1.254/24')
        self.addLink(r1, s1, port2=4, intfName1='r1-eth0',
                     addr1='00:00:00:00:01:fe', params1={'ip': '10.0.1.254/24'})
        self.addLink(r1, s2, port2=4, intfName1='r1-eth1',
                     addr1='00:00:00:00:02:fe', params1={'ip': '10.0.2.254/24'})

        for name, ip, mac, sw, port in HOSTS:
            host = self.addHost(name, ip=ip, mac=mac,
                                defaultRoute='via ' + GATEWAY[sw])
            self.addLink(host, switches[sw], port2=port)


def run_tests(net):
    c1 = net.get('c1')
    ok = True

    info('*** Test 1 : ping entre toutes les machines\n')
    ok &= net.pingAll() == 0

    info('*** Test 2 : c1 -> web passe par r1 (route via 10.0.2.254, TTL 63)\n')
    route = c1.cmd('ip route get 10.0.1.10')
    ping = c1.cmd('ping -c 1 10.0.1.10')
    info(route + ping)
    ok &= 'via 10.0.2.254' in route and 'ttl=63' in ping

    info('*** Test 3 : requete HTTP c1 -> web\n')
    code = c1.cmd('curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://10.0.1.10/')
    info('Code HTTP : %s\n' % code.strip())
    ok &= code.strip() == '200'

    return ok


def main():
    parser = argparse.ArgumentParser(description='Topologie du projet SDN')
    parser.add_argument('--test', action='store_true', help='lancer les tests de connectivite')
    parser.add_argument('--cli', action='store_true', help='ouvrir la CLI Mininet (debogage)')
    args = parser.parse_args()

    setLogLevel('info')
    switch = partial(OVSSwitch, protocols='OpenFlow10')
    net = Mininet(topo=ProjetTopo(), switch=switch, controller=None)
    net.addController('c0', controller=RemoteController, ip=POX_IP, port=POX_PORT)

    rc = 0
    try:
        net.start()
        net.waitConnected(timeout=10)

        web = net.get('web')
        web.cmd('mkdir -p /tmp/www && echo "Serveur web du projet SDN" > /tmp/www/index.html')
        web.cmd('python3 -m http.server 80 --directory /tmp/www > /tmp/web.log 2>&1 &')
        time.sleep(1)

        if args.test:
            rc = 0 if run_tests(net) else 1
            info('*** RESULTAT : %s\n' % ('OK' if rc == 0 else 'ECHEC'))
        if args.cli:
            CLI(net)
    finally:
        net.get('web').cmd('pkill -f http.server')
        net.stop()
    sys.exit(rc)


if __name__ == '__main__':
    main()

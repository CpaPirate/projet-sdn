"""Contrôleur SDN du projet : acheminement, inspection ARP et collecte de statistiques.

Lancement : pox.py openflow.of_01 --port=6633 sdn_controller --interval=2
"""
import csv
import math
import os
import time
from collections import Counter, defaultdict

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.packet.ethernet import ethernet
from pox.lib.recoco import Timer
from pox.lib.util import dpid_to_str

log = core.getLogger()

PRIO_FORWARD = 100    # règles d'acheminement
PRIO_ARP = 1000       # tout l'ARP vers le contrôleur
PRIO_BLOCK = 2000     # règles de blocage (phase 7)
IDLE_TIMEOUT = 10     # une règle inutilisée pendant 10 s disparaît
HARD_TIMEOUT = 30     # une règle disparaît au bout de 30 s quoi qu'il arrive

FEATURES = ['timestamp', 'dpid', 'n_flows', 'packet_in_rate', 'new_flow_rate',
            'avg_pkts_per_flow', 'avg_bytes_per_flow', 'small_flow_ratio',
            'n_src_ips', 'src_ip_entropy']


def entropy(values):
    """Entropie de Shannon (en bits) d'une liste de valeurs."""
    counts = Counter(values)
    total = sum(counts.values())
    if total == 0:
        return 0.0
    return -sum(c / total * math.log2(c / total) for c in counts.values())


class SdnController(object):

    def __init__(self, interval, results_dir):
        self.interval = interval
        self.mac_to_port = defaultdict(dict)   # dpid -> {adresse MAC: port}
        self.packet_in = defaultdict(int)      # dpid -> PacketIn reçus dans la fenêtre
        self.new_flows = defaultdict(int)      # dpid -> règles installées dans la fenêtre

        os.makedirs(results_dir, exist_ok=True)
        name = 'features_%s.csv' % time.strftime('%Y%m%d_%H%M%S')
        self.csv_path = os.path.join(results_dir, name)
        self.csv_file = open(self.csv_path, 'w', newline='')
        self.csv = csv.DictWriter(self.csv_file, fieldnames=FEATURES)
        self.csv.writeheader()

        core.openflow.addListeners(self)
        Timer(interval, self._request_stats, recurring=True)
        log.info('Controleur pret : statistiques toutes les %s s dans %s',
                 interval, self.csv_path)

    # ---------- Connexion d'un switch ----------
    def _handle_ConnectionUp(self, event):
        msg = of.ofp_flow_mod()
        msg.priority = PRIO_ARP
        msg.match.dl_type = ethernet.ARP_TYPE
        msg.actions.append(of.ofp_action_output(port=of.OFPP_CONTROLLER))
        event.connection.send(msg)
        log.info('Switch %s connecte : regle ARP -> controleur installee',
                 dpid_to_str(event.dpid))

    # ---------- Paquet remonté au contrôleur ----------
    def _handle_PacketIn(self, event):
        packet = event.parsed
        if not packet.parsed:
            return
        dpid = event.dpid
        self.packet_in[dpid] += 1
        self.mac_to_port[dpid][packet.src] = event.port

        if packet.type == ethernet.ARP_TYPE:
            if not self.check_arp(event, packet.payload):
                return                           # ARP refusé (phase 6)
            self._forward(event, packet, install=False)
        else:
            self._forward(event, packet, install=True)

    def _forward(self, event, packet, install):
        out_port = None
        if not packet.dst.is_multicast:
            out_port = self.mac_to_port[event.dpid].get(packet.dst)
        if out_port is None:
            self._packet_out(event, of.OFPP_FLOOD)
            return
        if out_port == event.port:
            return                               # jamais renvoyé par son port d'arrivée
        if install:
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet, event.port)
            msg.priority = PRIO_FORWARD
            msg.idle_timeout = IDLE_TIMEOUT
            msg.hard_timeout = HARD_TIMEOUT
            msg.actions.append(of.ofp_action_output(port=out_port))
            msg.data = event.ofp                 # transmet aussi le paquet en attente
            event.connection.send(msg)
            self.new_flows[event.dpid] += 1
        else:
            self._packet_out(event, out_port)

    def _packet_out(self, event, port):
        msg = of.ofp_packet_out()
        msg.data = event.ofp
        msg.in_port = event.port
        msg.actions.append(of.ofp_action_output(port=port))
        event.connection.send(msg)

    # ---------- Points d'accroche pour la détection (phase 6) ----------
    def check_arp(self, event, arp_pkt):
        """Renvoie True si le paquet ARP est accepté. Pour l'instant : tout est accepté."""
        log.debug('ARP %s : %s est a %s (switch %s, port %s)',
                  'reponse' if arp_pkt.opcode == arp_pkt.REPLY else 'requete',
                  arp_pkt.protosrc, arp_pkt.hwsrc, dpid_to_str(event.dpid), event.port)
        return True

    def analyze_window(self, features):
        """Appelée à chaque fenêtre de statistiques. Accueillera le modèle de ML."""
        pass

    # ---------- Statistiques ----------
    def _request_stats(self):
        for connection in core.openflow._connections.values():
            connection.send(of.ofp_stats_request(body=of.ofp_flow_stats_request()))

    def _handle_FlowStatsReceived(self, event):
        dpid = event.connection.dpid
        flows = [f for f in event.stats if f.priority == PRIO_FORWARD]
        n = len(flows)
        src_ips = [str(f.match.nw_src) for f in flows if f.match.nw_src]
        features = {
            'timestamp': round(time.time(), 3),
            'dpid': dpid,
            'n_flows': n,
            'packet_in_rate': self.packet_in[dpid] / self.interval,
            'new_flow_rate': self.new_flows[dpid] / self.interval,
            'avg_pkts_per_flow': sum(f.packet_count for f in flows) / n if n else 0,
            'avg_bytes_per_flow': sum(f.byte_count for f in flows) / n if n else 0,
            'small_flow_ratio': sum(1 for f in flows if f.packet_count <= 2) / n if n else 0,
            'n_src_ips': len(set(src_ips)),
            'src_ip_entropy': round(entropy(src_ips), 4),
        }
        self.packet_in[dpid] = 0
        self.new_flows[dpid] = 0
        self.csv.writerow(features)
        self.csv_file.flush()
        self.analyze_window(features)


def launch(interval=2, results_dir='/opt/sdn/results'):
    core.registerNew(SdnController, float(interval), results_dir)

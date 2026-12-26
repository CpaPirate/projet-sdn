"""Contrôleur SDN : acheminement, détection ARP, détection DoS (ML) et mitigation."""
import csv
import math
import os
import time
from collections import Counter, defaultdict

import numpy as np

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.packet.ethernet import ethernet
from pox.lib.recoco import Timer
from pox.lib.util import dpid_to_str

log = core.getLogger()

PRIO_FORWARD = 100
PRIO_ARP = 1000
PRIO_BLOCK = 2000
IDLE_TIMEOUT = 10
HARD_TIMEOUT = 30
BLOCK_SECONDS = 30
GATEWAY_PORT = 4
DOS_PORT_MIN_RATE = 100     # SYN/s au-delà desquels un port est jugé attaquant
TCP_SYN = 0x02
TCP_ACK = 0x10
MODEL_PATH = '/opt/sdn/models/dos_model.joblib'

TRUST = {
    (1, '10.0.1.10'):  ('00:00:00:00:01:10', 1),
    (1, '10.0.1.11'):  ('00:00:00:00:01:11', 2),
    (1, '10.0.1.12'):  ('00:00:00:00:01:12', 3),
    (1, '10.0.1.254'): ('00:00:00:00:01:fe', 4),
    (2, '10.0.2.10'):  ('00:00:00:00:02:10', 1),
    (2, '10.0.2.11'):  ('00:00:00:00:02:11', 2),
    (2, '10.0.2.20'):  ('00:00:00:00:02:20', 3),
    (2, '10.0.2.254'): ('00:00:00:00:02:fe', 4),
}

FEATURES = ['timestamp', 'dpid', 'n_flows', 'packet_in_rate', 'new_flow_rate',
            'avg_pkts_per_flow', 'avg_bytes_per_flow', 'small_flow_ratio',
            'n_src_ips', 'src_ip_entropy']


def entropy(values):
    counts = Counter(values)
    total = sum(counts.values())
    if total == 0:
        return 0.0
    return -sum(c / total * math.log2(c / total) for c in counts.values())


class SdnController(object):

    def __init__(self, interval, defense, results_dir):
        self.interval = interval
        self.defense = defense
        self.mac_to_port = defaultdict(dict)
        self.packet_in = defaultdict(int)
        self.new_flows = defaultdict(int)
        self.port_syn = defaultdict(lambda: defaultdict(int))  # dpid -> {port: nb de SYN}
        self.arp_alerts = 0
        self.dos_streak = defaultdict(int)
        self.blocked = set()

        self.model = self.scaler = self.model_feats = None
        try:
            import joblib
            data = joblib.load(MODEL_PATH)
            self.model, self.scaler, self.model_feats = data['model'], data['scaler'], data['features']
            log.info('Modele DoS charge depuis %s', MODEL_PATH)
        except Exception as e:
            log.warning('Modele DoS absent (%s) : detection DoS desactivee', e)

        os.makedirs(results_dir, exist_ok=True)
        name = 'features_%s.csv' % time.strftime('%Y%m%d_%H%M%S')
        self.csv_path = os.path.join(results_dir, name)
        self.csv_file = open(self.csv_path, 'w', newline='')
        self.csv = csv.DictWriter(self.csv_file, fieldnames=FEATURES)
        self.csv.writeheader()

        core.openflow.addListeners(self)
        Timer(interval, self._request_stats, recurring=True)
        log.info('Controleur pret (defense=%s) : stats toutes les %s s dans %s',
                 defense, interval, self.csv_path)

    def _handle_ConnectionUp(self, event):
        msg = of.ofp_flow_mod()
        msg.priority = PRIO_ARP
        msg.match.dl_type = ethernet.ARP_TYPE
        msg.actions.append(of.ofp_action_output(port=of.OFPP_CONTROLLER))
        event.connection.send(msg)
        log.info('Switch %s connecte : regle ARP -> controleur installee',
                 dpid_to_str(event.dpid))

    def _handle_PacketIn(self, event):
        packet = event.parsed
        if not packet.parsed:
            return
        dpid = event.dpid
        self.packet_in[dpid] += 1
        self.mac_to_port[dpid][packet.src] = event.port

        tcp = packet.find('tcp')
        if tcp is not None and (tcp.flags & TCP_SYN) and not (tcp.flags & TCP_ACK):
            self.port_syn[dpid][event.port] += 1

        if packet.type == ethernet.ARP_TYPE:
            if not self.check_arp(event, packet.payload):
                return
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
            return
        if install:
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet, event.port)
            msg.priority = PRIO_FORWARD
            msg.idle_timeout = IDLE_TIMEOUT
            msg.hard_timeout = HARD_TIMEOUT
            msg.actions.append(of.ofp_action_output(port=out_port))
            msg.data = event.ofp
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

    def check_arp(self, event, arp_pkt):
        ip = str(arp_pkt.protosrc)
        mac = str(arp_pkt.hwsrc)
        trusted = TRUST.get((event.dpid, ip))
        if trusted is None:
            return True
        exp_mac, exp_port = trusted
        if mac == exp_mac and event.port == exp_port:
            return True
        self.arp_alerts += 1
        log.warning('ALERTE ARP SPOOFING sur %s : %s pretend etre %s '
                    '(attendu MAC %s port %s, vu MAC %s port %s)',
                    dpid_to_str(event.dpid), mac, ip, exp_mac, exp_port, mac, event.port)
        return False

    def analyze_window(self, features):
        if self.model is None:
            return
        x = np.array([[features[k] for k in self.model_feats]])
        pred = int(self.model.predict(self.scaler.transform(x))[0])
        dpid = features['dpid']
        if pred == 1:
            self.dos_streak[dpid] += 1
            if self.dos_streak[dpid] == 2:
                log.warning('ALERTE DoS sur %s : %.0f PacketIn/s, %.0f nouveaux flux/s',
                            dpid_to_str(dpid), features['packet_in_rate'],
                            features['new_flow_rate'])
                self.mitigate_dos(dpid)
        else:
            self.dos_streak[dpid] = 0

    def mitigate_dos(self, dpid):
        if self.defense != 'on':
            return
        syns = self.port_syn[dpid]
        candidates = {p: c for p, c in syns.items() if p != GATEWAY_PORT}
        if not candidates:
            return
        port = max(candidates, key=candidates.get)
        if candidates[port] / self.interval < DOS_PORT_MIN_RATE:
            return                               # pas de source de flood directement ici
        if (dpid, port) in self.blocked:
            return
        msg = of.ofp_flow_mod()
        msg.priority = PRIO_BLOCK
        msg.match.in_port = port
        msg.hard_timeout = BLOCK_SECONDS
        core.openflow.sendToDPID(dpid, msg)      # aucune action = paquet jeté
        self.blocked.add((dpid, port))
        Timer(BLOCK_SECONDS, lambda: self.blocked.discard((dpid, port)))
        log.warning('MITIGATION : port %s de %s bloque %s s (%.0f SYN/s)',
                    port, dpid_to_str(dpid), BLOCK_SECONDS, candidates[port] / self.interval)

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
        self.csv.writerow(features)
        self.csv_file.flush()
        self.analyze_window(features)
        self.packet_in[dpid] = 0
        self.new_flows[dpid] = 0
        self.port_syn[dpid] = defaultdict(int)


def launch(interval=2, defense='on', results_dir='/opt/sdn/results'):
    core.registerNew(SdnController, float(interval), defense, results_dir)

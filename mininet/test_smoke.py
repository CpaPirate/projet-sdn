from functools import partial
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import SingleSwitchTopo
from mininet.log import setLogLevel

setLogLevel('info')
switch = partial(OVSSwitch, protocols='OpenFlow10')
net = Mininet(topo=SingleSwitchTopo(2), switch=switch, controller=None)
net.addController('c0', controller=RemoteController, ip='172.28.0.10', port=6633)
net.start()
loss = net.pingAll()
net.stop()
exit(0 if loss == 0 else 1)

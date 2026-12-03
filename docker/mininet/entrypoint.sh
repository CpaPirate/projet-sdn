#!/bin/bash
set -e
/usr/share/openvswitch/scripts/ovs-ctl start --system-id=random
ovs-vsctl show
exec "$@"

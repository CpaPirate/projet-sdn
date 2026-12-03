FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      mininet openvswitch-switch \
      iproute2 iputils-ping traceroute net-tools \
      tcpdump iperf3 curl hping3 python3 python3-scapy \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
WORKDIR /opt/sdn
ENTRYPOINT ["/entrypoint.sh"]
CMD ["sleep", "infinity"]

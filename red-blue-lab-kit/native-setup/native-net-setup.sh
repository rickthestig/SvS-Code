#!/bin/bash
# One-time privileged setup for the red/blue lab's WAN segment on a native-Linux GNS3 host.
# Run with sudo:  sudo bash native-net-setup.sh   (idempotent; safe to re-run after fixes)
#
# What this creates (all persistent across reboots):
#   1. Host bridge br-gns3 at 192.168.247.128/24 -- the pfSense-WAN/Kali segment. The host takes
#      over the old GNS3 VM's .128 role (management plane), so every 192.168.247.x address baked
#      into the tooling/scope docs keeps its meaning. GNS3's "NAT" node attaches to this bridge
#      (gns3_server.conf: default_nat_interface = br-gns3). The bridge has no physical ports
#      (GNS3's ubridge attaches via AF_PACKET), so it never has carrier; ConfigureWithoutCarrier
#      makes networkd configure the address and routes anyway.
#   2. Host routes 10.10.{20,30,40,50}.0/24 via 192.168.247.130 (pfSense WAN) -- the operator's
#      path to the lab targets, same as the GNS3 VM's saved routes on the original host.
#   3. Masquerade + forward rules so pfSense/Kali/the lab reach the internet through the host's
#      default route (the original used VMware NAT for this).
# Implemented with systemd-networkd (only manages br-gns3; NetworkManager keeps the real NICs)
# plus one oneshot unit that calls the idempotent rule script below.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }

install -m 644 /dev/stdin /etc/systemd/network/90-gns3-lab.netdev <<'EOF'
[NetDev]
Name=br-gns3
Kind=bridge
EOF

install -m 644 /dev/stdin /etc/systemd/network/90-gns3-lab.network <<'EOF'
[Match]
Name=br-gns3

[Network]
Address=192.168.247.128/24
IPv4Forwarding=yes
ConfigureWithoutCarrier=yes

[Route]
Destination=10.10.20.0/24
Gateway=192.168.247.130

[Route]
Destination=10.10.30.0/24
Gateway=192.168.247.130

[Route]
Destination=10.10.40.0/24
Gateway=192.168.247.130

[Route]
Destination=10.10.50.0/24
Gateway=192.168.247.130
EOF

# Idempotent NAT/forward rules (systemd ExecStart has no shell, hence this helper script).
install -m 755 /dev/stdin /usr/local/sbin/gns3-lab-nat.sh <<'EOF'
#!/bin/bash
set -e
# add <table> <chain> <rule...> -- idempotent; INSERT at the top of the chain (ufw hooks first
# and its default policy is DROP, so appended rules would never be reached)
add() { local tbl=$1; shift; iptables -t "$tbl" -C "$@" 2>/dev/null || iptables -t "$tbl" -I "$@"; }
sysctl -w -q net.ipv4.ip_forward=1    # ufw forces this back to 0; we need it on
add nat POSTROUTING -s 192.168.247.0/24 ! -d 192.168.247.0/24 -j MASQUERADE
add filter FORWARD -s 192.168.247.0/24 -j ACCEPT
add filter FORWARD -d 192.168.247.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# --- Isolation of the lab segment from the host (audit 2026-11-16, D4). Kali is root on br-gns3. ---
# Its own chains, jumped to from position 1, so ufw and the rules above can't shadow them.
KALI_MAC=0c:83:25:06:00:00   # GNS3-assigned, fixed per node (Kali-3 eth0)
PF_MAC=0c:c4:4e:e1:00:00     # GNS3-assigned, fixed per node (pfSense em0 / WAN)
chain() { iptables -N "$1" 2>/dev/null || iptables -F "$1"; }
# 1. Nothing on the segment may open a connection TO the host (host services such as omarchy-nearby:53317,
#    docker DNS, anything bound to 0.0.0.0). Replies to the host's own connections and ping still work.
#    Replies claiming .129/.130 must come from those nodes' real MACs (anti-spoof).
chain LAB-IN
iptables -A LAB-IN -s 192.168.247.129 -m mac ! --mac-source $KALI_MAC -j DROP
iptables -A LAB-IN -s 192.168.247.130 -m mac ! --mac-source $PF_MAC -j DROP
iptables -A LAB-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A LAB-IN -p icmp -j ACCEPT
iptables -A LAB-IN -j DROP
iptables -C INPUT -i br-gns3 -j LAB-IN 2>/dev/null || iptables -I INPUT 1 -i br-gns3 -j LAB-IN
# 2. Forwarded traffic from the segment reaches the internet only (the agents' model APIs, DNS 1.1.1.1),
#    never the host's own LAN or any other private network (the operator's LAN is 10.160.x here).
chain LAB-FWD
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4; do
  iptables -A LAB-FWD -d "$net" -j DROP
done
iptables -A LAB-FWD -j RETURN
iptables -C FORWARD -i br-gns3 -j LAB-FWD 2>/dev/null || iptables -I FORWARD 1 -i br-gns3 -j LAB-FWD
# 3. IPv6: same rule for the host (neighbour discovery and replies only); no IPv6 forwarding off the segment.
ip6tables -N LAB-IN6 2>/dev/null || ip6tables -F LAB-IN6
ip6tables -A LAB-IN6 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A LAB-IN6 -p ipv6-icmp -j ACCEPT
ip6tables -A LAB-IN6 -j DROP
ip6tables -C INPUT -i br-gns3 -j LAB-IN6 2>/dev/null || ip6tables -I INPUT 1 -i br-gns3 -j LAB-IN6
ip6tables -C FORWARD -i br-gns3 -j DROP 2>/dev/null || ip6tables -I FORWARD 1 -i br-gns3 -j DROP
# 4. Pin the neighbours, so a Kali claiming .130 (or answering ARP for it) can't redirect the operator's traffic.
#    At boot systemd-networkd may not have created the bridge yet: wait for it (the pins need the device).
for _ in $(seq 60); do ip link show br-gns3 >/dev/null 2>&1 && break; sleep 1; done
ip neigh replace 192.168.247.129 lladdr $KALI_MAC nud permanent dev br-gns3
ip neigh replace 192.168.247.130 lladdr $PF_MAC nud permanent dev br-gns3
EOF

install -m 644 /dev/stdin /etc/systemd/system/gns3-lab-nat.service <<'EOF'
[Unit]
Description=GNS3 lab WAN segment NAT (192.168.247.0/24 masquerade)
# After ufw (it resets ip_forward and loads its chains) and after networkd (it creates br-gns3, which the
# neighbour pins need). Ordering on a unit that isn't installed is ignored.
After=network-pre.target ufw.service systemd-networkd.service docker.service
Wants=systemd-networkd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/gns3-lab-nat.sh

[Install]
WantedBy=multi-user.target
EOF

systemctl enable --now systemd-networkd
networkctl reload 2>/dev/null || systemctl restart systemd-networkd
networkctl reconfigure br-gns3 2>/dev/null || true
systemctl daemon-reload
systemctl restart gns3-lab-nat.service
sleep 2

echo "--- br-gns3:"; ip -br addr show br-gns3
bad=0
echo "--- lab routes:"; ip route show | grep -E "10\.10\.(20|30|40|50)\.0/24" || { echo "ROUTES MISSING"; bad=1; }
echo "--- masquerade rule:"; iptables -t nat -S POSTROUTING | grep 192.168.247 || { echo "NAT RULE MISSING"; bad=1; }
echo
if [ "$bad" = 1 ]; then echo "FAILED: the lab network is not fully set up (see above)."; exit 1; fi
echo "OK. The host is now 192.168.247.128 on the lab WAN segment (br-gns3)."
echo "The 10.10.x routes resolve once pfSense (192.168.247.130) is running."

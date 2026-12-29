#!/bin/bash
# Re-exec before touching any rules. The isolated network disappears on exit.
set -euo pipefail
if [[ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net)" ]]; then
    exec unshare --net /bin/bash "$0"
fi
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
apply() { /usr/bin/python3 -I aegis-tool/assets/mesh-firewall.py "$1"; }
mesh='[{"interface":"wg-aegis","listen":51820,"overlays":["agx0123456789"]}]'
for tool in iptables ip6tables; do
    name=ufw-user-input
    if [[ "$tool" = ip6tables ]]; then name=ufw6-user-input; fi
    "$tool" -N "$name"
    "$tool" -A INPUT -j "$name"
    "$tool" -A "$name" -p tcp --dport 22 -m comment --comment operator -j ACCEPT
    "$tool" -P INPUT DROP
done
nft add table inet example
nft 'add chain inet example inbound { type filter hook input priority 5; policy drop; }'
nft 'add rule inet example inbound tcp dport 22 accept comment "operator"'
nft 'add rule inet example inbound counter reject'
apply "$mesh"
apply "$mesh"
iptables -S ufw-user-input
ip6tables -S ufw6-user-input
nft list chain inet example inbound
[[ "$(iptables -S ufw-user-input | grep -c aegis-mesh-v1:)" = 2 ]]
[[ "$(ip6tables -S ufw6-user-input | grep -c aegis-mesh-v1:)" = 2 ]]
[[ "$(nft list chain inet example inbound | grep -c aegis-mesh-v1:)" = 3 ]]
iptables -C ufw-user-input -i wg-aegis -p udp --dport 4789 -m comment --comment aegis-mesh-v1:vxlan:wg-aegis -j ACCEPT
ip6tables -C ufw6-user-input -i agx0123456789 -s fe80::/10 -p udp --dport 6696 \
    -m comment --comment aegis-mesh-v1:babel:agx0123456789 -j ACCEPT
apply '[{"interface":"wg-aegis","overlays":[]}]'
[[ "$(iptables -S ufw-user-input | grep -c aegis-mesh-v1:)" = 1 ]]
apply '[]'
for tool in iptables ip6tables; do
    "$tool" -S | grep operator
    if "$tool" -S | grep aegis-mesh-v1; then exit 1; fi
done
nft list chain inet example inbound | grep operator
if nft list ruleset | grep aegis-mesh-v1; then exit 1; fi

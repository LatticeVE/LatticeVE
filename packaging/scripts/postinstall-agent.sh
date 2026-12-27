#!/bin/sh
set -e

install -d -o root -g root -m 755 /etc/latticeve
install -d -o root -g root -m 700 /etc/latticeve/pki
install -d -o root -g root -m 711 /var/lib/latticeve
install -d -o root -g root -m 711 /var/lib/latticeve/pools
install -d -o root -g root -m 755 /var/lib/latticeve/firecracker

if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/latticeve-agent.conf || true
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable latticeve-agent.service || true
    if { [ "$1" = "configure" ] && [ -n "$2" ]; } || [ "${1:-0}" -ge 2 ] 2>/dev/null; then
        systemctl try-restart latticeve-agent.service || true
    fi
fi

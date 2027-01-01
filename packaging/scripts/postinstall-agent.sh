#!/bin/sh
set -e

if getent group latticeve >/dev/null 2>&1; then
    install -d -o root -g latticeve -m 750 /etc/latticeve
    if [ ! -d /etc/latticeve/pki ]; then
        install -d -o root -g root -m 700 /etc/latticeve/pki
    fi
    if [ ! -d /var/lib/latticeve ]; then
        install -d -o root -g latticeve -m 751 /var/lib/latticeve
    fi
else
    install -d -o root -g root -m 750 /etc/latticeve
    install -d -o root -g root -m 700 /etc/latticeve/pki
    install -d -o root -g root -m 711 /var/lib/latticeve
fi
if [ ! -f /etc/latticeve/agent.env ] && [ -f /etc/latticeve/agent.env.rpmsave ]; then
    mv /etc/latticeve/agent.env.rpmsave /etc/latticeve/agent.env
    chmod 600 /etc/latticeve/agent.env
fi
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

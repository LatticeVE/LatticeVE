#!/bin/sh
set -e

getent group latticeve >/dev/null || groupadd -r latticeve
getent passwd latticeve >/dev/null || useradd -r -g latticeve -s /usr/sbin/nologin -d /var/lib/latticeve latticeve

install -d -o root -g latticeve -m 750 /etc/latticeve
install -d -o latticeve -g latticeve -m 700 /etc/latticeve/pki
install -d -o latticeve -g latticeve -m 751 /var/lib/latticeve
install -d -o latticeve -g latticeve -m 750 /var/lib/latticeve/templates

if [ ! -f /etc/latticeve/controller.env ] && [ -f /etc/latticeve/controller.env.rpmsave ]; then
    mv /etc/latticeve/controller.env.rpmsave /etc/latticeve/controller.env
fi

if [ -f /etc/latticeve/controller.env.example ]; then
    chown root:latticeve /etc/latticeve/controller.env.example
    chmod 640 /etc/latticeve/controller.env.example
fi
if [ -f /etc/latticeve/controller.env ]; then
    chown root:latticeve /etc/latticeve/controller.env
    chmod 640 /etc/latticeve/controller.env
fi

if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/latticeve.conf || true
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable latticeve.service || true
    if { [ "$1" = "configure" ] && [ -n "$2" ]; } || [ "${1:-0}" -ge 2 ] 2>/dev/null; then
        systemctl try-restart latticeve.service || true
    fi
fi

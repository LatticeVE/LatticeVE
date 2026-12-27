#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "0" ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop latticeve-agent.service || true
        systemctl disable latticeve-agent.service || true
    fi
fi

#!/usr/bin/env bash
# Juice Shop VM (Ubuntu): TCP 3000 only from Analyst.
set -euo pipefail
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow from 192.168.56.0/24 to any port 22 proto tcp comment 'ssh host-only'
ufw allow from 192.168.56.10 to any port 3000 proto tcp comment 'juice-shop analyst only'
ufw --force enable
ufw status verbose

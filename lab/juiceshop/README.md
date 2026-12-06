# Juice Shop VM firewall

Juice Shop listens on `192.168.56.20:3000`. Only the Analyst proxy (`192.168.56.10`) may connect.

| File | Use |
| --- | --- |
| `nftables.conf` | Preferred: load with `nft -f nftables.conf` |
| `ufw-rules.sh` | Alternative on Ubuntu: run once as root |

After applying, from Kali: `curl -m 3 http://192.168.56.20:3000` must fail.
Through the proxy: `curl -m 3 http://192.168.56.10/` must reach Juice Shop.

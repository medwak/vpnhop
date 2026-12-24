# vpnhop

WireGuard VPN that exits through a VPS in the country you pick.

## Setup
1. Rent a small Linux VPS in each country you want (Debian/Ubuntu recommended) and make sure you can SSH in with a key.
   Open UDP 51820 in the provider's firewall panel if it has one.
2. On your machine: install `wireguard-tools` and `ssh` (Windows: use `vpnhop export` and import into the WireGuard app).

## Use
```
python3 vpnhop.py add DE --host 203.0.113.10 --user root --key ~/.ssh/id_ed25519
python3 vpnhop.py provision DE     # installs WireGuard, NAT, firewall, registers this device
python3 vpnhop.py connect DE
python3 vpnhop.py ip               # confirm exit country
python3 vpnhop.py connect US       # switch country (disconnects DE first)
python3 vpnhop.py disconnect
python3 vpnhop.py list | status | export DE | remove DE
```
Several servers in one country: `add US-NY`, `add US-LA`.

Config and keys live in `~/.config/vpnhop` (mode 600). Tests: `pytest test_vpnhop.py`.

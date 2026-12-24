#!/usr/bin/env python3
"""vpnhop - WireGuard VPN that tunnels through a VPS in the country you choose.

Register one VPS per country, provision it over SSH, then connect/switch:

    vpnhop add DE --host 203.0.113.10 --user root --key ~/.ssh/id_ed25519
    vpnhop provision DE
    vpnhop connect DE
    vpnhop status
    vpnhop connect US        # switches country
    vpnhop disconnect

Needs: python3, ssh, and (for connect) wireguard-tools (wg, wg-quick) on this
machine. The VPS must be a Linux box (Debian/Ubuntu/Fedora/Alma/Rocky) you can
SSH into as root or as a sudo user.
"""
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

CONF_DIR = Path(os.environ.get("VPNHOP_HOME", Path.home() / ".config" / "vpnhop"))
DB_FILE = CONF_DIR / "servers.json"
PREFIX = "vpnhop-"
DEFAULT_PORT = 51820
DEFAULT_DNS = "1.1.1.1, 9.9.9.9"

# ---------------------------------------------------------------- remote scripts

PROVISION_SCRIPT = r"""
set -eu
PORT="$1"
export DEBIAN_FRONTEND=noninteractive
if ! command -v wg >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y wireguard iptables
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y epel-release || true
    dnf install -y wireguard-tools iptables
  elif command -v yum >/dev/null 2>&1; then
    yum install -y epel-release || true
    yum install -y wireguard-tools iptables
  else
    echo "unsupported distro: install wireguard-tools manually" >&2; exit 2
  fi
fi
umask 077
mkdir -p /etc/wireguard
if [ ! -f /etc/wireguard/wg0.conf ]; then
  wg genkey | tee /etc/wireguard/wg0.key | wg pubkey > /etc/wireguard/wg0.pub
  WAN=$(ip -4 route show default | awk '{print $5; exit}')
  cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.66.66.1/24
ListenPort = $PORT
PrivateKey = $(cat /etc/wireguard/wg0.key)
PostUp = iptables -I FORWARD 1 -i wg0 -j ACCEPT; iptables -I FORWARD 1 -o wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o $WAN -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o $WAN -j MASQUERADE
EOF
fi
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-vpnhop.conf
sysctl -p /etc/sysctl.d/99-vpnhop.conf >/dev/null
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT"/udp >/dev/null
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$PORT"/udp >/dev/null && firewall-cmd --reload >/dev/null
fi
systemctl enable wg-quick@wg0 >/dev/null 2>&1 || true
if systemctl is-active --quiet wg-quick@wg0; then
  :
else
  systemctl start wg-quick@wg0
fi
echo "SERVER_PUBKEY=$(cat /etc/wireguard/wg0.pub)"
echo "LISTEN_PORT=$(grep -m1 '^ListenPort' /etc/wireguard/wg0.conf | awk '{print $3}')"
"""

ADD_PEER_SCRIPT = r"""
set -eu
PEER="$1"
IFACE=wg0
# Already registered? reuse its address.
EXISTING=$(wg show $IFACE allowed-ips | awk -v k="$PEER" '$1==k {print $2}' | cut -d/ -f1)
if [ -n "$EXISTING" ]; then echo "CLIENT_IP=$EXISTING"; exit 0; fi
USED=$(wg show $IFACE allowed-ips | awk '{print $2}' | cut -d/ -f1)
N=2
while echo "$USED" | grep -qx "10.66.66.$N"; do N=$((N+1)); done
[ "$N" -le 254 ] || { echo "address pool exhausted" >&2; exit 3; }
IP="10.66.66.$N"
wg set $IFACE peer "$PEER" allowed-ips "$IP/32"
printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$PEER" "$IP" >> /etc/wireguard/$IFACE.conf
echo "CLIENT_IP=$IP"
"""

REMOVE_PEER_SCRIPT = r"""
set -eu
PEER="$1"
wg set wg0 peer "$PEER" remove || true
python3 - "$PEER" <<'PY' || true
import re, sys
p = sys.argv[1]
path = "/etc/wireguard/wg0.conf"
txt = open(path).read()
blocks = re.split(r"(?=^\[Peer\])", txt, flags=re.M)
out = [b for b in blocks if not (b.startswith("[Peer]") and p in b)]
open(path, "w").write("".join(out))
PY
echo done
"""

# ---------------------------------------------------------------- helpers


class VpnError(Exception):
    pass


def load_db():
    if DB_FILE.exists():
        return json.loads(DB_FILE.read_text())
    return {}


def save_db(db):
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONF_DIR, 0o700)
    tmp = DB_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(db, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(DB_FILE)


def norm_cc(cc):
    cc = cc.strip().upper()
    if not re.fullmatch(r"[A-Z]{2}(-[A-Z0-9]{1,6})?", cc):
        raise VpnError(f"'{cc}' is not a valid label; use a country code like DE, US, KE "
                       "(add a suffix for several in one country, e.g. US-NY)")
    return cc


def get_server(db, cc):
    cc = norm_cc(cc)
    if cc not in db:
        have = ", ".join(sorted(db)) or "none"
        raise VpnError(f"no VPS registered for {cc} (registered: {have}). Use: vpnhop add {cc} --host ...")
    return cc, db[cc]


def gen_keypair():
    """Return (private_b64, public_b64) for WireGuard (X25519)."""
    if shutil.which("wg"):
        priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout.strip()
        pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True, text=True, check=True).stdout.strip()
        return priv, pub
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        raise VpnError("need either wireguard-tools (wg) or `pip install cryptography` to generate keys")
    k = X25519PrivateKey.generate()
    raw_priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                               serialization.NoEncryption())
    raw_pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw_priv).decode(), base64.b64encode(raw_pub).decode()


def ssh_run(server, script, args=()):
    """Run a bash script on the VPS (via sudo if not root). Returns stdout."""
    if not shutil.which("ssh"):
        raise VpnError("ssh client not found on this machine")
    cmd = ["ssh", "-p", str(server.get("ssh_port", 22)),
           "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes",
           "-o", "ConnectTimeout=15"]
    if server.get("ssh_key"):
        cmd += ["-i", os.path.expanduser(server["ssh_key"])]
    cmd.append(f"{server['ssh_user']}@{server['host']}")
    sudo = "" if server["ssh_user"] == "root" else "sudo -n "
    quoted = " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)
    cmd.append(f"{sudo}bash -s -- {quoted}")
    p = subprocess.run(cmd, input=script, capture_output=True, text=True)
    if p.returncode != 0:
        raise VpnError(f"remote command failed ({p.returncode}):\n{p.stderr.strip() or p.stdout.strip()}")
    return p.stdout


def parse_kv(out):
    return dict(line.split("=", 1) for line in out.splitlines() if re.match(r"^[A-Z_]+=", line))


def render_client_conf(server, dns=DEFAULT_DNS):
    return (
        "[Interface]\n"
        f"PrivateKey = {server['client_private']}\n"
        f"Address = {server['client_ip']}/32\n"
        f"DNS = {dns}\n"
        "\n[Peer]\n"
        f"PublicKey = {server['server_public']}\n"
        f"Endpoint = {server['host']}:{server['port']}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "PersistentKeepalive = 25\n"
    )


def conf_path(cc):
    return CONF_DIR / f"{PREFIX}{cc.lower()}.conf"


def privileged(cmd):
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        if not shutil.which("sudo"):
            raise VpnError("need root: run as root or install sudo")
        return ["sudo"] + cmd
    return cmd


def active_interfaces():
    if not shutil.which("wg"):
        return []
    p = subprocess.run(privileged(["wg", "show", "interfaces"]), capture_output=True, text=True)
    return [i for i in p.stdout.split() if i.startswith(PREFIX)]


# ---------------------------------------------------------------- commands


def cmd_add(a):
    db = load_db()
    cc = norm_cc(a.country)
    old = db.get(cc, {})
    db[cc] = {**old, "host": a.host, "ssh_user": a.user, "ssh_port": a.ssh_port,
              "ssh_key": a.key, "port": a.port, "name": a.name or old.get("name", "")}
    save_db(db)
    print(f"Registered {cc} -> {a.user}@{a.host}. Next: vpnhop provision {cc}")


def cmd_provision(a):
    db = load_db()
    cc, s = get_server(db, a.country)
    print(f"[{cc}] installing/configuring WireGuard on {s['host']} ...")
    kv = parse_kv(ssh_run(s, PROVISION_SCRIPT, [str(s["port"])]))
    s["server_public"] = kv["SERVER_PUBKEY"]
    s["port"] = int(kv.get("LISTEN_PORT", s["port"]))
    if not s.get("client_private"):
        s["client_private"], s["client_public"] = gen_keypair()
    print(f"[{cc}] registering this device as a peer ...")
    kv = parse_kv(ssh_run(s, ADD_PEER_SCRIPT, [s["client_public"]]))
    s["client_ip"] = kv["CLIENT_IP"]
    db[cc] = s
    save_db(db)
    path = conf_path(cc)
    path.write_text(render_client_conf(s, a.dns))
    os.chmod(path, 0o600)
    print(f"[{cc}] ready. Config: {path}\nConnect with: vpnhop connect {cc}")


def cmd_connect(a):
    for tool in ("wg-quick", "wg"):
        if not shutil.which(tool):
            raise VpnError("wireguard-tools not installed (Debian/Ubuntu: sudo apt install wireguard; "
                           "macOS: brew install wireguard-tools). On Windows use `vpnhop export` "
                           "and import the file into the WireGuard app.")
    db = load_db()
    cc, s = get_server(db, a.country)
    if not s.get("client_ip"):
        raise VpnError(f"{cc} is not provisioned yet: vpnhop provision {cc}")
    path = conf_path(cc)
    path.write_text(render_client_conf(s, a.dns))
    os.chmod(path, 0o600)
    for iface in active_interfaces():
        subprocess.run(privileged(["wg-quick", "down", str(CONF_DIR / f"{iface}.conf")]), check=False)
    subprocess.run(privileged(["wg-quick", "up", str(path)]), check=True)
    print(f"Connected via {cc} ({s['host']}). Run `vpnhop ip` to verify your exit address.")


def cmd_disconnect(a):
    ifs = active_interfaces()
    if not ifs:
        print("Not connected.")
        return
    for iface in ifs:
        subprocess.run(privileged(["wg-quick", "down", str(CONF_DIR / f"{iface}.conf")]), check=False)
    print("Disconnected.")


def cmd_status(a):
    ifs = active_interfaces()
    if ifs:
        print("Connected:", ", ".join(i[len(PREFIX):].upper() for i in ifs))
        subprocess.run(privileged(["wg", "show"] + ifs[:1]))
    else:
        print("Not connected.")


def cmd_list(a):
    db = load_db()
    if not db:
        print("No servers. Add one: vpnhop add DE --host <ip>")
        return
    active = {i[len(PREFIX):].upper() for i in active_interfaces()}
    for cc, s in sorted(db.items()):
        state = "provisioned" if s.get("client_ip") else "not provisioned"
        mark = " *connected*" if cc in active else ""
        print(f"{cc:6} {s['host']:<20} {state}{mark}  {s.get('name','')}")


def cmd_remove(a):
    db = load_db()
    cc, s = get_server(db, a.country)
    if s.get("client_public") and not a.local_only:
        try:
            ssh_run(s, REMOVE_PEER_SCRIPT, [s["client_public"]])
        except VpnError as e:
            print(f"warning: could not remove peer on the server: {e}", file=sys.stderr)
    conf_path(cc).unlink(missing_ok=True)
    del db[cc]
    save_db(db)
    print(f"Removed {cc}.")


def cmd_export(a):
    db = load_db()
    cc, s = get_server(db, a.country)
    if not s.get("client_ip"):
        raise VpnError(f"{cc} is not provisioned yet")
    sys.stdout.write(render_client_conf(s, a.dns))


def cmd_ip(a):
    import urllib.request
    with urllib.request.urlopen("https://ipinfo.io/json", timeout=10) as r:
        d = json.load(r)
    print(f"Exit IP: {d.get('ip')}  country: {d.get('country')}  org: {d.get('org')}")


def build_parser():
    p = argparse.ArgumentParser(prog="vpnhop", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("add", help="register a VPS for a country")
    s.add_argument("country", help="country code, e.g. DE, US, KE (suffix for extras: US-NY)")
    s.add_argument("--host", required=True, help="VPS IP or hostname")
    s.add_argument("--user", default="root")
    s.add_argument("--ssh-port", type=int, default=22)
    s.add_argument("--key", help="SSH private key path")
    s.add_argument("--port", type=int, default=DEFAULT_PORT, help="WireGuard UDP port")
    s.add_argument("--name", help="label, e.g. 'Hetzner Falkenstein'")
    s.set_defaults(fn=cmd_add)

    for name, fn, h in (("provision", cmd_provision, "set up WireGuard on the VPS and create the client config"),
                        ("connect", cmd_connect, "connect (switches if already connected)"),
                        ("export", cmd_export, "print client config (for phones / Windows app)")):
        s = sub.add_parser(name, help=h)
        s.add_argument("country")
        s.add_argument("--dns", default=DEFAULT_DNS)
        s.set_defaults(fn=fn)

    s = sub.add_parser("remove", help="forget a server and remove this device from it")
    s.add_argument("country")
    s.add_argument("--local-only", action="store_true")
    s.set_defaults(fn=cmd_remove)

    for name, fn, h in (("disconnect", cmd_disconnect, "disconnect"),
                        ("status", cmd_status, "show connection status"),
                        ("list", cmd_list, "list registered servers"),
                        ("ip", cmd_ip, "show current public IP/country")):
        sub.add_parser(name, help=h).set_defaults(fn=fn)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except VpnError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as e:
        print(f"error: command failed: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

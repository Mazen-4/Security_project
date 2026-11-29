# diag_scan.py
# Troubleshooting helper for Laptop C when "Scan network" finds nothing.
#
# Run it in an ADMINISTRATOR terminal, inside the .venv, on Laptop C:
#     python diag_scan.py
#
# It tells you:
#   - whether scapy / Npcap are working at all,
#   - this laptop's IP and the /24 it will scan,
#   - which network adapter scapy picks by default (the usual culprit),
#   - the result of an ARP scan on EVERY adapter, so you can see which one
#     actually sees the other laptops.

import socket


def my_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


print("=" * 60)
print("Secure Voice - Laptop C scan diagnostic")
print("=" * 60)

ip = my_ip()
subnet = ip.rsplit(".", 1)[0] + ".0/24"
print("This laptop's hotspot IP :", ip)
print("Subnet that will be scanned:", subnet)
print()

try:
    from scapy.all import ARP, Ether, srp, conf, get_if_addr
    try:
        from scapy.all import get_windows_if_list
    except Exception:
        get_windows_if_list = None
    conf.verb = 0
except Exception as e:
    print("scapy FAILED to import -> Npcap is probably missing.")
    print("  ", e)
    print("Fix: install Npcap from https://npcap.com  (tick 'WinPcap API-compatible mode'),")
    print("     then  pip install scapy==2.8.0  inside the .venv.")
    raise SystemExit(1)

print("scapy default interface (conf.iface):")
try:
    print("   ", conf.iface, "  ip=", get_if_addr(conf.iface))
except Exception as e:
    print("    (could not read default interface:", e, ")")
print()


def scan_on(iface=None):
    try:
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                     timeout=3, verbose=0, iface=iface)
        return [(r.psrc, r.hwsrc) for _, r in ans if r.psrc != ip]
    except Exception as e:
        return "ERROR: " + str(e)


print("--- ARP scan on scapy's default adapter ---")
print("   ", scan_on(None))
print()

if get_windows_if_list:
    print("--- ARP scan on EACH adapter (find the one that sees A and B) ---")
    for nic in get_windows_if_list():
        name = nic.get("name") or nic.get("description")
        ips = nic.get("ips", [])
        # only bother with adapters that have our hotspot subnet
        if not any(str(a).startswith(ip.rsplit(".", 1)[0] + ".") for a in ips):
            continue
        print("Adapter:", name, " ips=", ips)
        print("   result:", scan_on(name))
        print()

print("=" * 60)
print("Reading the result:")
print(" - If an adapter lists the OTHER laptops' IPs/MACs, scapy is just")
print("   defaulting to the wrong NIC. Tell me that adapter name and I'll")
print("   pin scapy to it, OR simply TYPE A's and B's IPs into the hacker")
print("   app by hand and skip Scan (then Pre-flight check).")
print(" - If EVERY adapter is empty/ERROR but A<->B messaging works, Npcap")
print("   is missing or not in WinPcap-compatible mode. Reinstall Npcap.")
print("=" * 60)

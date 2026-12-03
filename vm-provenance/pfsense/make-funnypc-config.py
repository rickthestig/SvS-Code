#!/usr/bin/env python3
"""Derive the funnypc (native-Linux) pfSense config from the recorded pre-stock1804 backup.

Edits relative to vm-provenance/pfsense/pfsense-before-stock1804-20261113T092701.xml -- each one is a
porting necessity recorded in DESIGN_DECISIONS.md:
  1. WAN: DHCP -> static 192.168.247.130/24 (no DHCP server exists on the new WAN segment).
  2. Gateways: add WANGW_HOST (192.168.247.128, the host bridge) and make it the IPv4 default
     gateway (the original learned its gateway from VMware's DHCP).
  3. admin user: fresh bcrypt hash of 'pfsense' (the recorded hash was redacted) + this host's
     labadmin operator key in authorizedkeys (the original key was redacted; pfSense SSH is
     key-only, and the restored WAN rules already allow 192.168.247.128 -> pfSense:22).
  4. Drop the redacted webGUI certificate (pfSense generates a fresh self-signed on first boot).
Everything else -- filter rules, DHCP, interfaces, sshd key-only -- is preserved unchanged.

Usage: python3 make-funnypc-config.py <original.xml> <labadmin-pubkey-file> <out.xml>
"""
import sys, bcrypt
import xml.etree.ElementTree as ET

src, pubfile, out = sys.argv[1], sys.argv[2], sys.argv[3]
pub = open(pubfile).read().strip()

tree = ET.parse(src)
root = tree.getroot()

# --- 1. WAN static
wan = root.find("interfaces/wan")
for child in list(wan):
    if child.tag not in ("enable", "if", "descr", "spoofmac", "alias-address", "alias-subnet"):
        wan.remove(child)
ip = ET.SubElement(wan, "ipaddr"); ip.text = "192.168.247.130"
subnet = ET.SubElement(wan, "subnet"); subnet.text = "24"

# --- 2. default gateway via the host bridge
gws = root.find("gateways")
gw = ET.SubElement(gws, "gateway_item")
for tag, text in (("interface", "wan"), ("gateway", "192.168.247.128"), ("name", "WANGW_HOST"),
                  ("weight", "1"), ("ipprotocol", "inet"), ("descr", "funnypc host bridge")):
    e = ET.SubElement(gw, tag); e.text = text
dg = gws.find("defaultgw4")
if dg is None:
    dg = ET.SubElement(gws, "defaultgw4")
dg.text = "WANGW_HOST"

# --- 3. admin password + operator key
# NB: pfSense stores <authorizedkeys> BASE64-ENCODED (local_user_set() base64-decodes it and
# rewrites ~/.ssh/authorized_keys on every boot; users with no key get the file deleted).
import base64
for user in root.findall("system/user"):
    if user.findtext("name") == "admin":
        h = user.find("bcrypt-hash")
        h.text = bcrypt.hashpw(b"pfsense", bcrypt.gensalt(rounds=10)).decode()
        ak = user.find("authorizedkeys")
        if ak is None:
            ak = ET.SubElement(user, "authorizedkeys")
        ak.text = base64.b64encode(pub.encode()).decode()

# --- 4. drop the redacted GUI certificate
for cert in root.findall("cert"):
    root.remove(cert)
webgui = root.find("system/webgui")
ref = webgui.find("ssl-certref")
if ref is not None:
    webgui.remove(ref)

ET.indent(tree, space="\t")
tree.write(out, encoding="utf-8", xml_declaration=True)
print(f"wrote {out}")

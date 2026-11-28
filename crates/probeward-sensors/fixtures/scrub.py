#!/usr/bin/env python3
"""Scrub an SNMP walk recorded by record-snmp.sh so it can be committed.

    scrub.py <raw walk> <scrubbed walk> <real host name> <real user name>

Replaces the host name, the user name inside mount paths, contact and location, MAC addresses (ifPhysAddress), IP addresses and
the SNMP engine ID, then fails if the real host name or anything MAC-shaped is still present.
"""
import re
import sys

raw_path, out_path, real_host, real_user = sys.argv[1:5]
text = open(raw_path, encoding="utf-8", errors="replace").read()

text = text.replace(real_host, "lab-linux-01").replace("/" + real_user + "/", "/user/")

out = []
mac_counter = 0
for line in text.splitlines():
    # sysContact.0 and sysLocation.0
    if line.startswith(".1.3.6.1.2.1.1.4.0 ="):
        line = ".1.3.6.1.2.1.1.4.0 = STRING: ops@example.invalid"
    elif line.startswith(".1.3.6.1.2.1.1.6.0 ="):
        line = ".1.3.6.1.2.1.1.6.0 = STRING: Test lab"
    # ifPhysAddress: documentation-range MACs, one per row, never the real ones.
    elif line.startswith(".1.3.6.1.2.1.2.2.1.6."):
        oid = line.split(" = ")[0]
        if "Hex-STRING" in line or re.search(r"STRING: (?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}$", line):
            mac_counter += 1
            line = f"{oid} = STRING: 0:0:5e:0:53:{mac_counter:x}"
    # snmpEngineID is derived from the host's address or MAC.
    elif line.startswith(".1.3.6.1.6.3.10.2.1.1.0 ="):
        line = ".1.3.6.1.6.3.10.2.1.1.0 = Hex-STRING: 80 00 1F 88 04 70 77 66 69 78 74 "
    # Any address-valued object.
    elif "IpAddress:" in line:
        oid = line.split(" = ")[0]
        line = f"{oid} = IpAddress: 192.0.2.1"
    out.append(line)
text = "\n".join(out) + "\n"

for secret in (real_host, "/" + real_user + "/"):
    if secret in text:
        sys.exit(f"{secret!r} still present")
if re.search(r"STRING: (?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}$", text, re.M) and not all(
    l.split("STRING: ")[1].startswith("0:0:5e:0:53:")
    for l in text.splitlines()
    if re.search(r"STRING: (?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}$", l)
):
    sys.exit("a real MAC address is still present")
for line in text.splitlines():
    m = re.search(r"Hex-STRING: ((?:[0-9A-Fa-f]{2} ){5}[0-9A-Fa-f]{2}) *$", line)
    if m and not m.group(1).upper().startswith("00 00 5E 00 53"):
        sys.exit(f"MAC-like value left: {line}")
open(out_path, "w", encoding="utf-8").write(text)

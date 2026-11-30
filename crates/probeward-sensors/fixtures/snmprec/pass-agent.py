#!/usr/bin/env python3
"""Serve a hand-written snmpsim recording through net-snmp's `pass` extension.

net-snmp's `snmpd` runs this program for each request below the OIDs it is registered for:

    pass .1.3.6.1.4.1.9.9.166 /path/to/pass-agent.py /path/to/recording.snmprec .1.3.6.1.4.1.9.9.166

and calls it as `pass-agent.py <recording> <root> -g <oid>` for a GET and `-n <oid>` for a GETNEXT.
Only objects below `<root>` are served, as snmpd expects. The answer is three lines (the OID, the
type, the value), or nothing when there is no such object.

Only what the sensor tests need is understood: the snmprec tags 2 (integer), 4 (string), 6 (object
identifier), 65 (counter32), 66 (gauge32), 67 (timeticks) and 70 (counter64), and a counter whose
value is written `OFFSET:<per second>`, which grows by that much every second so that a sensor
sees a rate. The files are written for the tests and hold no real device's data.
"""

import sys
import time

TYPES = {
    "2": "integer",
    "4": "string",
    "6": "objectid",
    "65": "counter",
    "66": "gauge",
    "67": "timeticks",
    "70": "counter64",
}


def key(oid: str) -> tuple:
    return tuple(int(p) for p in oid.strip(".").split(".") if p)


def load(path: str) -> list:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            oid, tag, value = line.split("|", 2)
            if tag not in TYPES:
                continue
            rows.append((key(oid), oid, TYPES[tag], value))
    rows.sort()
    return rows


def render(kind: str, value: str) -> str:
    if value.startswith("OFFSET:"):
        return str(int(time.time()) * int(value.split(":", 1)[1]))
    return value


def main() -> None:
    if len(sys.argv) != 5 or sys.argv[3] not in ("-g", "-n"):
        sys.exit(2)
    root = key(sys.argv[2])
    rows = [r for r in load(sys.argv[1]) if r[0][: len(root)] == root]
    want = key(sys.argv[4])
    hit = None
    for k, oid, kind, value in rows:
        if (sys.argv[3] == "-g" and k == want) or (sys.argv[3] == "-n" and k > want):
            hit = (oid, kind, value)
            break
    if hit:
        print("." + hit[0].lstrip("."))
        print(hit[1])
        print(render(hit[1], hit[2]))


main()

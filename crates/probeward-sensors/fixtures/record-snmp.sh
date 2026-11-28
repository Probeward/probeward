#!/bin/sh
# Record the subtrees the SNMP sensors and discovery read from a live agent.
#
#   record-snmp.sh <host:port> <output file> -v2c -c <community>
#   record-snmp.sh <host:port> <output file> -v3 -l authPriv -u <user> -a SHA -A <pass> -x AES -X <pass>
#
# The output is raw. Run scrub.py over it before committing.
set -eu
target=$1
out=$2
shift 2
: >"$out"
for subtree in \
    1.3.6.1.2.1.1 \
    1.3.6.1.2.1.2 \
    1.3.6.1.2.1.31.1.1 \
    1.3.6.1.2.1.25.1 \
    1.3.6.1.2.1.25.2 \
    1.3.6.1.2.1.25.3.3 \
    1.3.6.1.4.1.2021.4 \
    1.3.6.1.4.1.2021.11 \
    1.3.6.1.6.3.10.2.1; do
    snmpwalk "$@" -On -Oe -OU -t 5 "$target" "$subtree" >>"$out" || true
done

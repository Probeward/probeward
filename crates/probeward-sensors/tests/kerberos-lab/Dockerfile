# A throwaway MIT Kerberos realm and a WS-Management endpoint that authenticates and seals
# messages with MIT's GSSAPI, laid out the way WinRM clients do against Windows. It proves the
# Kerberos client against an independent implementation; it is not Windows.
#
#   docker build -t probeward-kerberos-lab crates/probeward-sensors/tests/kerberos-lab
#   docker run -d --rm --name probeward-kerberos-lab -e LAB_PASSWORD=<any> \
#     -p 127.0.0.1:58188:88 -p 127.0.0.1:58985:5985 probeward-kerberos-lab
#   PROBEWARD_TEST_KRB_KDC=127.0.0.1:58188 PROBEWARD_TEST_KRB_WSMAN=127.0.0.1:58985 \
#     PROBEWARD_TEST_KRB_PASSWORD=<any> cargo test -p probeward-sensors lab_
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends krb5-kdc krb5-admin-server python3 python3-gssapi \
 && rm -rf /var/lib/apt/lists/*
COPY krb5.conf /etc/krb5.conf
COPY kdc.conf /etc/krb5kdc/kdc.conf
COPY entrypoint.sh wsman.py /lab/
RUN chmod +x /lab/entrypoint.sh
EXPOSE 88 5985
ENTRYPOINT ["/lab/entrypoint.sh"]

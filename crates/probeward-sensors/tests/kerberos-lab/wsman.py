"""A WS-Management endpoint for the Kerberos lab.

It accepts SPNEGO Kerberos on POST /wsman, then only takes messages sealed with the
established context, framed as WinRM frames them over plain HTTP. Sealing uses MIT's
gss_wrap_iov with a header and a padding buffer, the call WinRM clients make against
Windows. Every Enumerate is answered with one fixed Win32_OperatingSystem instance.
"""

import base64
import http.server
import struct

import gssapi
from gssapi.raw import IOV, IOVBufferType, wrap_iov

BOUNDARY = b"--Encrypted Boundary"
PROTOCOL = "application/HTTP-SPNEGO-session-encrypted"
CONTENT_TYPE = 'multipart/encrypted;protocol="%s";boundary="Encrypted Boundary"' % PROTOCOL

ENVELOPE = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" '
    'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header>'
    "<a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/{action}</a:Action>"
    "<a:MessageID>uuid:00000000-0000-0000-0000-000000000001</a:MessageID>"
    "</s:Header><s:Body>{body}</s:Body></s:Envelope>"
)
ENUMERATE = ENVELOPE.format(
    action="EnumerateResponse",
    body=(
        "<n:EnumerateResponse><n:EnumerationContext></n:EnumerationContext><w:Items>"
        "<w:XmlFragment><Caption>Kerberos lab</Caption><CSName>WSMAN</CSName>"
        "<Version>0.0.0</Version></w:XmlFragment></w:Items><w:EndOfSequence/>"
        "</n:EnumerateResponse>"
    ),
)
RELEASE = ENVELOPE.format(action="ReleaseResponse", body="")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        # One context per connection, as WinRM binds the login to the TCP connection.
        self.ctx = None

    def reply(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Negotiate "):
            ctx = gssapi.SecurityContext(usage="accept")
            out = None
            try:
                out = ctx.step(base64.b64decode(auth[len("Negotiate "):]))
                complete = ctx.complete
            except gssapi.raw.misc.GSSError as e:
                # SPNEGO hands back a reject token and raises the mechanism's error late.
                self.log_message("ticket refused: %s", e)
                complete = False
            if not complete:
                refuse = "Negotiate" + (" " + base64.b64encode(out).decode() if out else "")
                return self.reply(401, headers={"WWW-Authenticate": refuse})
            self.ctx = ctx
            self.log_message("logged in: %s", ctx.initiator_name)
            headers = {}
            if out:
                headers["WWW-Authenticate"] = "Negotiate " + base64.b64encode(out).decode()
            return self.reply(200, headers=headers)
        if self.ctx is None or not self.headers.get("Content-Type", "").startswith(
            "multipart/encrypted"
        ):
            # As Windows does: nothing in clear text, and nothing before the login.
            return self.reply(401, headers={"WWW-Authenticate": "Negotiate"})
        marker = b"application/octet-stream\r\n"
        start = body.index(marker) + len(marker)
        (sig_len,) = struct.unpack("<I", body[start : start + 4])
        sig = body[start + 4 : start + 4 + sig_len]
        data = body[start + 4 + sig_len : body.rindex(BOUNDARY)]
        try:
            plain = self.ctx.unwrap(sig + data).message
        except gssapi.raw.misc.GSSError as e:
            self.log_message("cannot unseal: %s", e)
            return self.reply(500)
        if b"enumeration/Enumerate<" in plain or b"enumeration/Enumerate</" in plain:
            answer = ENUMERATE.encode()
        elif b"enumeration/Release" in plain:
            answer = RELEASE.encode()
        else:
            self.log_message("unexpected message: %r", plain[:200])
            return self.reply(500)
        iov = IOV(IOVBufferType.header, answer, IOVBufferType.padding, std_layout=False)
        wrap_iov(self.ctx, iov, confidential=True)
        header, sealed, padding = iov[0].value, iov[1].value, iov[2].value or b""
        out = b"".join(
            [
                BOUNDARY,
                b"\r\n\tContent-Type: " + PROTOCOL.encode() + b"\r\n",
                b"\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=%d\r\n"
                % len(answer),
                BOUNDARY,
                b"\r\n\tContent-Type: application/octet-stream\r\n",
                struct.pack("<I", len(header)),
                header,
                sealed + padding,
                BOUNDARY,
                b"--\r\n",
            ]
        )
        self.log_message("sealed answer: header %d bytes, data %d bytes", len(header), len(sealed))
        return self.reply(200, out, {"Content-Type": CONTENT_TYPE})


http.server.ThreadingHTTPServer(("0.0.0.0", 5985), Handler).serve_forever()

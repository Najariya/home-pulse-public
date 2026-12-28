"""#25, the probe's half: UPnP descriptions, the names on certificates, and Apple's model names
over mDNS. Most of this is about what a hostile or broken device on the LAN cannot do.

Everything is synthetic: made-up certificates, private example addresses, RFC 7042 MACs."""

from __future__ import annotations

import http.server
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest

from home_pulse import probe

from .test_probe import FakeHub, dns_name, packet, quiet_lan, record, txt  # noqa: F401

IP, SUBNET = "192.168.50.20", "192.168.50.0/24"
MAC, PHONE_MAC = "00:00:5e:00:53:20", "02:00:00:00:00:21"


@pytest.fixture(autouse=True)
def fresh_memory(monkeypatch):
    monkeypatch.setattr(probe, "_memory", probe._Memory())
    monkeypatch.setattr(probe, "discover_mdns", lambda subnet: {})


# ------------------------------------------------------------------- certificates


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


CN, SAN, ORG = b"\x55\x04\x03", b"\x55\x1d\x11", b"\x55\x04\x0a"


def rdn(oid: bytes, value: bytes, tag: int = 0x0C) -> bytes:
    return tlv(0x31, tlv(0x30, tlv(0x06, oid), tlv(tag, value)))


def certificate(cn: bytes | None = b"nas.example", names: tuple[bytes, ...] = (), *,
                cn_tag: int = 0x0C, san: bytes | None = None, critical: bool = False,
                version: bool = True) -> bytes:  # fmt: skip
    """A synthetic X.509 certificate: the right shape, with nothing real in it."""
    subject = tlv(0x30, rdn(ORG, b"Synthetic Org"), *([rdn(CN, cn, cn_tag)] if cn else []))
    fields = [tlv(0xA0, tlv(0x02, b"\x02"))] if version else []
    fields += [tlv(0x02, b"\x01"), tlv(0x30, tlv(0x06, b"\x2a\x03")),
               tlv(0x30, rdn(CN, b"Issuer Not Wanted")), tlv(0x30, tlv(0x17, b"260101000000Z")),
               subject, tlv(0x30, tlv(0x03, b"\x00" * 20))]  # fmt: skip
    if names or san is not None:
        listed = san if san is not None else tlv(
            0x30, tlv(0x87, b"\xc0\xa8\x32\x14"), *(tlv(0x82, name) for name in names))
        fields.append(tlv(0xA3, tlv(
            0x30, tlv(0x30, tlv(0x06, b"\x55\x1d\x0e"), tlv(0x04, b"\x04\x02ab")),
            tlv(0x30, tlv(0x06, SAN), *([tlv(0x01, b"\xff")] if critical else []),
                tlv(0x04, listed)))))  # fmt: skip
    return tlv(0x30, tlv(0x30, *fields), tlv(0x30, tlv(0x06, b"\x2a\x03")), tlv(0x03, b"\x00" * 9))


@pytest.mark.parametrize(
    ("der", "names"),
    [
        (certificate(), ["nas.example"]),
        (certificate(names=(b"a.example", b"b.example")), ["nas.example", "a.example", "b.example"]),
        (certificate(names=(b"a.example",), critical=True), ["nas.example", "a.example"]),
        (certificate(None, (b"only-alt.example",)), ["only-alt.example"]),
        (certificate(version=False), ["nas.example"]),  # an X.509 v1 certificate
        (certificate("BRAVIA".encode("utf-16-be"), cn_tag=0x1E), ["BRAVIA"]),
        (certificate(b"PRINTER", cn_tag=0x13), ["PRINTER"]),
        (certificate(b"\xff\xfe\x00", cn_tag=0x0C), ["\ufffd\ufffd\x00"]),
        (certificate(b"\x01\x02", cn_tag=0x03), []),  # a common name that is not text
        (certificate(san=b"\x30\x84\xff\xff\xff\xff"), ["nas.example"]),  # a broken SAN: CN stays
        (certificate(san=b""), ["nas.example"]),
        (certificate(None), []),
    ],
)  # fmt: skip
def test_certificate_names_are_the_cn_then_the_dns_names(der, names):
    assert probe.certificate_names(der) == names


def test_a_certificate_cut_off_anywhere_never_raises():
    der = certificate(names=(b"a.example", b"b.example"))
    for end in range(len(der)):
        assert set(probe.certificate_names(der[:end])) <= {"nas.example", "a.example", "b.example"}


@pytest.mark.parametrize(
    "der",
    [
        b"", b"\x30", b"\x30\x80", b"\x30\x80\x00\x00", b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x88" + b"\xff" * 8, b"\x30\xff" + b"\xff" * 200, b"\x3f\xff\xff\xff\xff\x7f",
        b"\x1f" * 500, b"\x30\x82\xff\xff" + b"\x30\x82\xff\xff" * 200, b"\x00" * 32768,
        b"\x30\x02\x30\x00", b"\x30\x04\x30\x02\xa0\x00", b"\x02\x01\x01", b"\xff" * 1000,
        tlv(0x30, tlv(0x30, *[tlv(0x02, b"\x01")] * 9000)),
        tlv(0x30, tlv(0x30, *[tlv(0x30)] * 6)),
    ],
)  # fmt: skip
def test_malformed_certificates_say_nothing(der):
    assert probe.certificate_names(der) == []


def test_a_deeply_nested_certificate_neither_recurses_nor_hangs():
    nested = b""
    while len(nested) < 32000:
        nested = tlv(0x30, nested)
    started = time.monotonic()
    assert probe.certificate_names(nested) == []
    assert probe.certificate_names(certificate(san=nested[:30000])) == ["nas.example"]
    assert time.monotonic() - started < 1


def test_certificates_survive_random_damage():
    rng = random.Random(25)  # noqa: S311 - repeatable noise, not a secret
    whole = certificate(names=(b"a.example", b"b.example"), critical=True)
    for _ in range(6000):
        der = bytearray(whole)
        for _ in range(rng.randint(1, 6)):
            der[rng.randrange(len(der))] = rng.choice((0, 0x30, 0x7F, 0x80, 0x84, 0xFF,
                                                       rng.randrange(256)))  # fmt: skip
        assert all(isinstance(name, str) for name in probe.certificate_names(bytes(der)))
    for _ in range(3000):
        probe.certificate_names(rng.randbytes(rng.randint(0, 120)))


def test_a_huge_certificate_is_not_even_looked_at():
    names = tuple(b"n%d.example" % n for n in range(3000))
    assert len(certificate(names=names)) > probe.TLS_CERT_MAX_BYTES
    assert probe.certificate_names(certificate(names=names)) == []
    assert probe.certificate_names("nas.example") == []


def hints(monkeypatch, *ders: bytes | None) -> str | None:
    asked = dict(zip(probe.TLS_PORTS, ders, strict=False))
    monkeypatch.setattr(probe, "peer_certificate", lambda ip, port: asked.get(port))
    return probe.tls_cert_hints(IP)


@pytest.mark.parametrize(
    ("ders", "expected"),
    [
        ((certificate(names=(b"NAS.example", b"b.example")),), "nas.example, b.example"),
        ((certificate(b"localhost", (b"localhost", b"192.168.50.20", b"\x01 ", b"--")),), None),
        ((certificate(b"192.168.50.20", (b"cam.example",)),), "cam.example"),
        ((None, certificate(b"unifi.example")), "unifi.example"),  # the second port
        ((certificate(b"localhost"), certificate(b"unifi.example")), "unifi.example"),
        ((certificate(b"a.example"), certificate(b"unifi.example")), "a.example"),  # not needed
        ((certificate(b"<b>Bad, name; here</b>"),), "Bad name here"),  # stays one entry
        ((None, None), None),
    ],
)  # fmt: skip
def test_tls_hints_are_the_useful_names_once_each(monkeypatch, ders, expected):
    assert hints(monkeypatch, *ders) == expected


def test_tls_hints_keep_whole_names_up_to_the_limit(monkeypatch):
    names = tuple(b"service-number-%02d.example" % n for n in range(30))
    text = hints(monkeypatch, certificate(b"box.example", names))
    assert len(text) <= 160 and all(name.endswith(".example") for name in text.split(", "))


@pytest.mark.parametrize("ip", ["127.0.0.1", "8.8.8.8", "169.254.1.1", "100.64.0.1", "::1",
                                "nas.example", "192.168.50.20.example", ""])  # fmt: skip
def test_no_certificate_is_asked_for_outside_private_addresses(monkeypatch, ip):
    def refuse(*args, **kwargs):
        raise AssertionError("a connection was opened")

    monkeypatch.setattr(socket, "create_connection", refuse)
    assert probe.peer_certificate(ip, 443) is None


def loopback_counts_as_home(monkeypatch, *ports: int) -> None:
    """Lets a test server on this machine stand in for a device on the LAN."""
    monkeypatch.setattr(probe, "is_rfc1918", lambda value: value == "127.0.0.1")
    if ports:
        monkeypatch.setattr(probe, "TLS_PORTS", ports)


@pytest.fixture
def tls_device(tmp_path):
    """A real TLS server on this machine with a certificate made for this one test."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is not installed")
    config = tmp_path / "req.cnf"
    config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                      "[dn]\nCN=synthetic-nas.example\n"
                      "[ext]\nsubjectAltName=DNS:files.example,IP:192.168.50.20\n")  # fmt: skip
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",  # noqa: S603
                    "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=30)  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    received: list[bytes] = []
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(5)

        def serve() -> None:
            try:
                sock, _ = server.accept()
                sock.settimeout(5)
                with context.wrap_socket(sock, server_side=True) as secure:
                    received.append(secure.recv(1000))
            except OSError:
                pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield server.getsockname()[1], received, thread


def test_a_real_certificate_is_read_unverified_and_nothing_is_requested(monkeypatch, tls_device):
    port, received, thread = tls_device
    loopback_counts_as_home(monkeypatch, port)
    assert probe.tls_cert_hints("127.0.0.1") == "synthetic-nas.example, files.example"
    thread.join(5)
    assert not b"".join(received)  # no request, no login: the connection was simply closed


def test_a_device_that_never_finishes_the_handshake_costs_at_most_a_second(monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as server:
        loopback_counts_as_home(monkeypatch)
        stop = threading.Event()

        def trickle() -> None:
            sock, _ = server.accept()
            with sock:
                sock.sendall(b"\x16\x03\x03\x40\x00")  # "a long record follows", then drips
                while not stop.wait(0.1):
                    try:
                        sock.sendall(b"\x02")
                    except OSError:
                        return

        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        started = time.monotonic()
        assert probe.peer_certificate("127.0.0.1", server.getsockname()[1]) is None
        assert time.monotonic() - started < 1.6
        stop.set()
        thread.join(5)


def test_a_failing_certificate_check_costs_only_the_certificate(monkeypatch, capsys):
    monkeypatch.setattr(probe, "http_banner", lambda ip: "Archer C6")
    monkeypatch.setattr(probe, "probe_service_hints", lambda ip: "SSH")
    monkeypatch.setattr(probe, "telnet_is_off", lambda ip, services: False)
    monkeypatch.setattr(probe, "reverse_name", lambda ip: "router.lan")

    def broken(ip):
        raise RuntimeError("no TLS here")

    monkeypatch.setattr(probe, "tls_cert_hints", broken)
    neighbours = [{"ip_address": IP, "mac_address": MAC},
                  {"ip_address": "192.168.50.21", "mac_address": "00:00:5e:00:53:21"}]  # fmt: skip
    for found in probe.enrich_neighbours(neighbours, SUBNET):
        assert (found["hostname"], found["service_hints"]) == ("router.lan", "SSH")
        assert "tls_hints" not in found
    assert capsys.readouterr().err.count("certificate check") == 1


def test_a_phone_with_a_private_address_is_not_asked_for_a_certificate(monkeypatch):
    asked = []
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    monkeypatch.setattr(probe, "probe_service_hints", lambda ip: None)
    monkeypatch.setattr(probe, "telnet_is_off", lambda ip, services: False)
    monkeypatch.setattr(probe, "reverse_name", lambda ip: None)
    monkeypatch.setattr(probe, "tls_cert_hints", lambda ip: asked.append(ip) or "nas.example")
    found = probe.enrich_neighbours([{"ip_address": IP, "mac_address": MAC},
                                     {"ip_address": "192.168.50.21",
                                      "mac_address": PHONE_MAC}], SUBNET)  # fmt: skip
    assert asked == [IP] and [n.get("tls_hints") for n in found] == ["nas.example", None]


# ------------------------------------------------------------------------- UPnP


def description(maker="Sony Corporation", model="BRAVIA VU2", name="Living Room TV",
                more="") -> str:  # fmt: skip
    return f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
<friendlyName>{name}</friendlyName><manufacturer>{maker}</manufacturer>
<modelName>{model}</modelName><serialNumber>SN-SYNTHETIC-1</serialNumber>
<UDN>uuid:00000000-0000-0000-0000-synthetic</UDN>{more}</device></root>"""


@pytest.mark.parametrize(
    ("page", "entries"),
    [
        (description(), {"Maker": "Sony Corporation", "Model": "BRAVIA VU2",
                         "Name": "Living Room TV"}),
        (description(model="Living  Room\tTV"), {"Maker": "Sony Corporation",
                                                 "Model": "Living Room TV"}),  # said once
        (description(maker="A; B · C", model="", name=" \n "), {"Maker": "A B C"}),
        (description(name="&lt;script&gt;alert(1)&lt;/script&gt;"),
         {"Maker": "Sony Corporation", "Model": "BRAVIA VU2", "Name": "alert(1)"}),
        (description(more="<deviceList><device><manufacturer>Other</manufacturer>"
                          "</device></deviceList>"),
         {"Maker": "Sony Corporation", "Model": "BRAVIA VU2", "Name": "Living Room TV"}),
        ("\ufeff" + description(), {"Maker": "Sony Corporation", "Model": "BRAVIA VU2",
                                    "Name": "Living Room TV"}),
        ("", {}), ("not xml", {}), ("<root>", {}), ("<root/>", {}),
        ('<?xml version="1.0" encoding="no-such-code"?><root/>', {}),
    ],
)  # fmt: skip
def test_a_description_page_gives_maker_model_and_name_only(page, entries):
    assert probe.description_entries(page.encode()) == entries


def test_long_names_are_cut_so_the_hint_always_fits():
    page = description(*(f"{letter} " * 150 for letter in "abc")).encode()
    text = probe.merge_ssdp_hints(None, "; ".join(
        f"{k} · {v}" for k, v in probe.description_entries(page).items()))  # fmt: skip
    assert len(text) <= 160 and text.count(" · ") == 3


# A cut that lands inside a MAC address leaves a piece no scrubber knows for one, next to the
# masked address (PR #27 review r1): whatever does not fit goes as a whole word.
CUT_SHORT = [
    ("192.168.1.5 - Sonos Arc - RINCON_347E5C12345601400", "192.168.1.5 - Sonos Arc"),
    ("Living room printer upstairs HP BRN347E5C123456", "Living room printer upstairs HP"),
    ("Living room printer hallway 34-7e-5c-12-34-56", "Living room printer hallway"),
]


@pytest.mark.parametrize(("name", "kept"), CUT_SHORT)
def test_a_name_is_never_cut_inside_a_word(name, kept):
    page = description(maker="Synthetic", model="One", name=name).encode()
    assert probe.description_entries(page) == {"Maker": "Synthetic", "Model": "One", "Name": kept}


@pytest.mark.parametrize("word", ["RINCON_347E5C12345601400", "BRN347E5C123456", "34-7e-5c-12-34-56",
                                  "34:7e:5c:12:34:56", "347e.5c12.3456"])  # fmt: skip
def test_no_limit_leaves_part_of_an_address(lan, word):
    """Wherever the limit falls, a title, a name and a Server header hold all of the word or
    none of it."""
    texts = [f"{('ab ' * 30)[:lead].strip()} {word}".strip() for lead in range(90)]
    lan.answers = [(answer(server=text), f"192.168.50.{n + 100}") for n, text in enumerate(texts)]
    shown = list(probe.discover_ssdp(SUBNET).values())
    assert len(shown) == len(texts)
    for text in texts:
        page = description(maker=text, model=f"{text} x", name=f"y {text}").encode()
        shown += [probe.clean_banner(text), *probe.description_entries(page).values()]
    for hint in shown:
        assert not re.search("[0-9]", (hint or "").replace(word, "")), hint
    assert any(word in (hint or "") for hint in shown)


BOMB = "".join(f'<!ENTITY l{n} "{f"&l{n - 1};" * 10}">' for n in range(1, 9))
DOCTYPES = [
    f'<!DOCTYPE root [<!ENTITY l0 "ha">{BOMB}]><root><modelName>&l8;</modelName></root>',
    '<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/hosts">]><root><modelName>&x;</modelName></root>',
    '<!DOCTYPE root SYSTEM "http://192.0.2.1/evil.dtd"><root><modelName>TV</modelName></root>',
    "<!doctype root><root><modelName>TV</modelName></root>",
    "<!DocType root><root><modelName>TV</modelName></root>",
    "<root><!entity x 'y'><modelName>TV</modelName></root>",
]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be",
                                      "utf-32", "utf-7"])  # fmt: skip
@pytest.mark.parametrize("page", DOCTYPES)
def test_a_doctype_or_entity_is_refused_before_parsing(monkeypatch, page, encoding):
    def never(text):
        assert "!doctype" not in text.lower() and "!entity" not in text.lower()
        raise probe.ElementTree.ParseError("not parsed")

    monkeypatch.setattr(probe.ElementTree, "fromstring", never)
    declared = f'<?xml version="1.0" encoding="{encoding}"?>{page}'
    for text in (page, declared):
        assert probe.description_entries(text.encode(encoding)) == {}


def test_a_page_that_names_another_encoding_is_read_as_utf8():
    """Whatever it declares, the check and the parser read the very same text."""
    sneaky = ('<?xml version="1.0" encoding="utf-7"?><root>+ADwAIQ-DOCTYPE x+AD4-'
              "<modelName>TV</modelName></root>")  # fmt: skip
    assert probe.description_entries(sneaky.encode()) == {"Model": "TV"}


def test_oversized_and_deeply_nested_pages_are_harmless():
    assert probe.description_entries(description(more=" " * 70000).encode()) == {}
    deep = "<a>" * 9000 + "</a>" * 9000
    assert probe.description_entries(f"<root>{deep}</root>".encode()) == {}


@pytest.mark.parametrize(
    ("location", "url"),
    [
        (f"http://{IP}:8060/dial/dd.xml", f"http://{IP}:8060/dial/dd.xml"),
        (f"HTTP://{IP}/", f"http://{IP}:80/"),
        (f"  http://{IP}:1400/xml?x=1  ", f"http://{IP}:1400/xml?x=1"),
        (f"https://{IP}/dd.xml", None),
        ("http://192.168.50.21/dd.xml", None),  # another device
        ("http://8.8.8.8/dd.xml", None),
        ("http://127.0.0.1:8080/", None),
        ("http://localhost/", None),
        ("http://tv.local/dd.xml", None),
        (f"http://{IP}.example.com/", None),
        (f"http://{IP}@192.168.50.1/", None),
        (f"http://user:pass@{IP}/", None),
        (f"http://{IP}\\@192.168.50.1/", None),
        ("http://0300.0250.062.024/", None),
        ("http://3232248340/", None),
        ("http://[::1]/", None),
        (f"http://{IP}:99999/", None),
        (f"http://{IP}:x/", None),
        (f"http://{IP}/\r\nX-Injected: 1", None),
        (f"http://{IP}/" + "a" * 2000, None),
        ("file:///etc/hosts", None), ("ftp://192.168.50.20/", None),
        ("/dd.xml", None), ("//192.168.50.20/dd.xml", None), ("", None),
    ],
)  # fmt: skip
def test_a_description_is_only_read_from_the_device_that_answered(location, url):
    assert probe.description_url(IP, location) == url


@pytest.mark.parametrize("ip", ["127.0.0.1", "8.8.8.8", "169.254.9.9", "100.64.0.1"])
def test_a_description_is_never_read_from_an_address_that_is_not_private(ip):
    assert probe.description_url(ip, f"http://{ip}/dd.xml") is None
    assert probe.read_description(ip, f"http://{ip}:80/dd.xml") is None


class Device(http.server.BaseHTTPRequestHandler):
    """A UPnP device's web server. ``routes`` maps a path to (status, headers, body)."""

    routes: dict = {}
    asked: list = []

    def do_GET(self):  # noqa: N802 - the name http.server looks for
        self.asked.append((self.path, dict(self.headers)))
        status, headers, body = self.routes[self.path]
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def web_device(monkeypatch):
    loopback_counts_as_home(monkeypatch)
    Device.routes, Device.asked = {}, []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Device) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


def test_a_description_page_is_fetched_with_nothing_personal(web_device, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://192.0.2.9:3128")  # must not be used
    Device.routes["/dd.xml"] = (200, {"Set-Cookie": "a=b"}, description().encode())
    page = probe.read_description("127.0.0.1", f"{web_device}/dd.xml")
    assert probe.description_entries(page)["Model"] == "BRAVIA VU2"
    [(path, headers)] = Device.asked
    assert path == "/dd.xml" and "Authorization" not in headers and "Cookie" not in headers
    assert headers["User-Agent"] == f"home-pulse-probe/{probe.PROBE_VERSION}"


def test_redirects_errors_and_oversized_pages_give_nothing(web_device):
    Device.routes |= {
        "/moved": (302, {"Location": "/dd.xml"}, b""),
        "/dd.xml": (200, {}, description().encode()),
        "/error": (500, {}, description().encode()),
        "/big": (200, {}, b"<root>" + b" " * (64 * 1024)),
        "/liar": (200, {"Content-Length": "99999999"}, b"<root/>"),
        "/fits": (200, {}, b" " * (64 * 1024)),
    }
    got = {path: probe.read_description("127.0.0.1", f"{web_device}{path}")
           for path in Device.routes}  # fmt: skip
    assert got["/moved"] is got["/error"] is got["/big"] is None
    assert got["/liar"] == b"<root/>"  # a length nobody sent: only what arrived counts
    assert len(got["/fits"]) == 64 * 1024 and got["/dd.xml"]
    assert [path for path, _ in Device.asked].count("/dd.xml") == 1  # never by way of /moved


@pytest.mark.parametrize("opening", [b"", b"HTTP/1.1 200 OK\r\nX-", b"HTTP/1.1 200 OK\r\n\r\n<root>"])
def test_a_device_that_drips_a_page_costs_at_most_its_time_limit(monkeypatch, opening):
    loopback_counts_as_home(monkeypatch)
    monkeypatch.setattr(probe, "SSDP_PAGE_TIMEOUT", 0.4)
    stop = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as server:

        def drip() -> None:
            sock, _ = server.accept()
            with sock:
                sock.sendall(opening)
                while not stop.wait(0.05):
                    try:
                        sock.sendall(b"a")
                    except OSError:
                        return

        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        started = time.monotonic()
        url = f"http://127.0.0.1:{server.getsockname()[1]}/"
        assert probe.read_description("127.0.0.1", url) is None
        assert time.monotonic() - started < 1.5
        stop.set()
        thread.join(5)


def answer(location: str | None = None, server: str | None = "Linux UPnP/1.0 Sony-BDP/2.0",
           first: str = "HTTP/1.1 200 OK") -> bytes:  # fmt: skip
    lines = [first, "CACHE-CONTROL: max-age=1800", "ST: upnp:rootdevice"]
    lines += [f"LOCATION: {location}"] if location else []
    lines += [f"SERVER: {server}"] if server else []
    return "\r\n".join([*lines, "USN: uuid:synthetic", "", ""]).encode()


def test_answers_to_the_search_are_read_defensively():
    headers = probe._ssdp_headers(answer(f"http://{IP}/dd.xml"))
    assert headers["location"] == f"http://{IP}/dd.xml" and headers["server"].startswith("Linux")
    for other in (b"", b"\x00\xff" * 900, b"NOTIFY * HTTP/1.1\r\nLOCATION: http://x/\r\n",
                  probe.SSDP_SEARCH, answer(first="HTTP/1.1 404 Not Found"),
                  b"HTTP/1.1 2000 OK\r\n", b"no colon at all\r\n" * 100):  # fmt: skip
        assert probe._ssdp_headers(other) == {}
    first = probe._ssdp_headers(b"HTTP/1.1 200 OK\r\nSERVER: a\r\nserver: b\r\nbroken\r\n")
    assert first == {"server": "a"}


class Lan:
    """Stands in for the UDP socket: a script of (packet, sender) answers, then silence.
    ``pages`` are what the devices' own web servers hold, ``read`` which were asked for."""

    def __init__(self):
        self.answers, self.pages = [], {}
        self.sent, self.options, self.read = [], [], []

    def __call__(self, family, kind):
        assert (family, kind) == (socket.AF_INET, socket.SOCK_DGRAM)  # no raw socket, no root
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def setsockopt(self, *option):
        self.options.append(option)

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendto(self, data, address):
        self.sent.append((data, address))

    def recvfrom(self, size):
        assert size == probe.SSDP_PACKET_BYTES and 0 < self.timeout <= probe.SSDP_WINDOW <= 1.5
        if self.answers:
            data, sender = self.answers.pop(0)
            return data, (sender, 1900)
        time.sleep(self.timeout)
        raise TimeoutError

    def page(self, ip, url):
        self.read.append(url)
        return self.pages[url].encode() if url in self.pages else None


@pytest.fixture
def lan(monkeypatch):
    fake = Lan()
    monkeypatch.setattr(probe.socket, "socket", fake)
    monkeypatch.setattr(probe, "local_host_ips", lambda: ["127.0.0.1", "192.168.50.5"])
    monkeypatch.setattr(probe, "read_description", fake.page)
    return fake


def test_a_search_believes_only_the_home_subnet_and_each_device_about_itself(lan):
    lan.pages = {f"http://{IP}:80/dd.xml": description(),
                 "http://192.168.50.21:80/dd.xml": description(model="Not asked")}  # fmt: skip
    lan.answers = [
        (answer(f"http://{IP}/dd.xml"), IP),
        (answer(f"http://{IP}/dd.xml"), IP),  # said twice, read once
        (answer("http://192.168.50.21/dd.xml"), "192.168.50.30"),  # not its own page
        (answer("http://203.0.113.5/dd.xml"), "203.0.113.5"),  # not from this home
        (b"\xff\x00garbage", "192.168.50.31"),
    ]
    assert probe.discover_ssdp(SUBNET, window=0.05) == {
        IP: "Maker · Sony Corporation; Model · BRAVIA VU2; Name · Living Room TV",
        "192.168.50.30": "Server · Linux UPnP/1.0 Sony-BDP/2.0",
    }
    assert lan.read == [f"http://{IP}:80/dd.xml"]
    assert set(lan.sent) == {(probe.SSDP_SEARCH, ("239.255.255.250", 1900))}
    home = socket.inet_aton("192.168.50.5")
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_IF, home) in lan.options  # not a VPN
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1) in lan.options  # stays in the home
    search = probe.SSDP_SEARCH.decode()
    assert "MX: 1\r\n" in search and "ST: upnp:rootdevice\r\n" in search
    assert search.startswith("M-SEARCH * HTTP/1.1\r\n") and search.endswith("\r\n\r\n")


def test_a_phones_own_page_is_left_alone(lan):
    lan.answers = [(answer(f"http://{IP}/dd.xml", server=None), IP)]
    assert probe.discover_ssdp(SUBNET, window=0.05, leave_alone={IP}) == {} and lan.read == []


def test_one_device_cannot_make_the_probe_read_page_after_page(lan):
    lan.answers = [(answer(f"http://{IP}/{n}.xml"), IP) for n in range(40)]
    assert probe.discover_ssdp(SUBNET, window=0.05) == {IP: "Server · Linux UPnP/1.0 Sony-BDP/2.0"}
    assert len(lan.read) == probe.SSDP_PAGES_PER_DEVICE


def test_a_search_is_bounded_in_packets_bytes_and_time(lan, monkeypatch):
    many = [(answer(), f"192.168.50.{n}") for n in range(10, 30)]
    monkeypatch.setattr(probe, "SSDP_MAX_PACKETS", 5)
    lan.answers = list(many)
    assert len(probe.discover_ssdp(SUBNET, window=0.2)) == 5
    monkeypatch.setattr(probe, "SSDP_MAX_PACKETS", 1000)
    monkeypatch.setattr(probe, "SSDP_MAX_BYTES", 3 * len(answer()))
    lan.answers = list(many)
    assert len(probe.discover_ssdp(SUBNET, window=0.2)) == 3
    lan.answers = []
    started = time.monotonic()
    assert probe.discover_ssdp(SUBNET, window=0.2) == {}
    assert time.monotonic() - started < 1


@pytest.mark.parametrize("subnet", [None, "", "8.8.8.0/24", "127.0.0.0/8", "169.254.0.0/16",
                                    "0.0.0.0/0", "fe80::/64", "nonsense"])  # fmt: skip
def test_a_search_stays_off_anything_but_a_private_home_subnet(lan, subnet):
    assert probe.discover_ssdp(subnet, window=0.05) == {} and lan.sent == []


@pytest.mark.parametrize(
    ("stored", "fresh", "merged"),
    [
        (None, None, None),
        (None, "Server · Linux UPnP/1.0", "Server · Linux UPnP/1.0"),
        ("Server · Linux UPnP/1.0", "Maker · Sony; Model · VU2", "Maker · Sony; Model · VU2"),
        ("Maker · Sony; Model · VU2", "Server · Linux UPnP/1.0", "Maker · Sony; Model · VU2"),
        ("Model · VU2", "Maker · Sony; Model · Other; Name · Hall",
         "Maker · Sony; Model · VU2; Name · Hall"),
        ("Model · VU2", None, "Model · VU2"),
    ],
)  # fmt: skip
def test_merging_ssdp_hints_never_forgets(stored, fresh, merged):
    assert probe.merge_ssdp_hints(stored, fresh) == merged


# ------------------------------------------------------------------ a whole cycle


def test_a_cycle_reports_upnp_once_per_interval_and_skips_phones(quiet_lan, monkeypatch):  # noqa: F811
    asked = []
    neighbours = probe.arp_scan(SUBNET)
    phones = {n["ip_address"] for n in neighbours
              if probe.oui.is_randomized_mac(n["mac_address"])}  # fmt: skip

    def search(subnet, leave_alone=()):
        asked.append((subnet, set(leave_alone)))
        return {neighbours[0]["ip_address"]: "Model · BRAVIA VU2"}

    monkeypatch.setattr(probe, "discover_ssdp", search)
    monkeypatch.setattr(probe, "peer_certificate", lambda ip, port: None)
    monkeypatch.setattr(probe, "open_tcp_ports", lambda ip, ports, timeout: set())
    monkeypatch.setattr(probe, "telnet_is_off", lambda ip, services: False)
    hub = FakeHub()
    probe.run_cycle(hub, use_arp=True)
    probe.run_cycle(hub, use_arp=True)
    assert asked == [(SUBNET, phones)] and phones
    first, second = ([n.get("ssdp_hints") for n in report["discovered"]] for report in hub.reports)
    assert first.count("Model · BRAVIA VU2") == 1 and not any(second)
    probe._memory.last_ssdp -= probe.SSDP_INTERVAL + 1
    probe.run_cycle(hub, use_arp=True)
    assert len(asked) == 2


def test_a_broken_sensor_never_breaks_the_heartbeat(quiet_lan, monkeypatch, capsys):  # noqa: F811
    def broken(*args, **kwargs):
        raise MemoryError("synthetic")

    monkeypatch.setattr(probe, "open_tcp_ports", lambda ip, ports, timeout: set())
    monkeypatch.setattr(probe, "telnet_is_off", lambda ip, services: False)
    for name in ("discover_ssdp", "discover_mdns", "peer_certificate"):
        monkeypatch.setattr(probe, name, broken)
    hub = FakeHub()
    assert probe.run_cycle(hub, use_arp=True)["discovered"] == 3
    assert len(hub.reports[-1]["discovered"]) == 3
    assert "synthetic" not in capsys.readouterr().err  # the message could hold an address


# ------------------------------------------------------------------- mDNS, more kinds


def test_apple_model_names_come_from_device_info_beside_a_real_service():
    """The device-info record has no address of its own: it counts for whoever offers another
    service under the same name, and for nobody else."""
    smb, info = "_smb._tcp.local", "_device-info._tcp.local"
    heard = packet(
        record(dns_name(smb), 12, dns_name(f"Study Mac.{smb}")),
        record(dns_name(f"Study Mac.{smb}"), 33, struct.pack("!3H", 0, 0, 445) + dns_name("m.local")),
        record(dns_name("m.local"), 1, socket.inet_aton(IP)),
        record(dns_name(f"Study Mac.{info}"), 16, txt(model="Mac17,4")),
        record(dns_name(f"Other Mac.{info}"), 16, txt(model="Mac14,2")),
    )
    assert probe.mdns_hints([heard], IP) == "SMB; Device info · Mac17,4"
    assert probe.mdns_hints([heard], "192.168.50.99") is None


def test_the_same_model_is_said_once():
    both = "AirPlay · Mac17,4; Device info · Mac17,4; Apple Companion · Mac17,4; SMB"
    assert probe.merge_mdns_hints(None, both) == "AirPlay · Mac17,4; SMB"
    assert probe.merge_mdns_hints("Device info · Mac17,4", "AirPlay · Mac17,4") == "AirPlay · Mac17,4"
    assert probe.merge_mdns_hints(None, "Apple Companion") == "Apple Companion"

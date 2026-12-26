# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the WAF does with the body of a request: read, refused with a clear answer or passed on whole - never cut. The base rules
run in real web servers here, where nginx or Apache with ModSecurity is installed."""
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse

import pytest

from novashield.remediation import playbooks as pbs
from ports import free_port

KB, MB = 1000, 1000 * 1000
FORM, JSON, UPLOAD, RAW = "application/x-www-form-urlencoded", "application/json", "multipart/form-data; boundary=XX", "application/octet-stream"
NGINX_MODULE = next((p for p in ("/usr/lib/nginx/modules/ngx_http_modsecurity_module.so", "/usr/share/nginx/modules/ngx_http_modsecurity_module.so",
                                 "/usr/lib64/nginx/modules/ngx_http_modsecurity_module.so") if os.path.exists(p)), None)
APACHE_MODULES = next((d for d in ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules") if os.path.exists(f"{d}/mod_security2.so")), None)
# stands in for the CRS: a word that is refused, one that adds to the score, the score's own rule, a rule that takes long and one with multiMatch
WORD = 'SecRule ARGS "@contains forbidden-word" "id:1000,phase:2,deny,status:403,log,auditlog,msg:\'word\',setvar:tx.anomaly_score_pl1=+5"\n' \
       'SecRule ARGS "@contains counted-word" "id:1001,phase:2,pass,log,auditlog,msg:\'counted\',setvar:tx.anomaly_score_pl1=+5"\n' \
       'SecRule ARGS "@contains heavy-word" "id:1002,phase:2,pass,log,auditlog,msg:\'heavy\',setvar:tx.anomaly_score_pl1=+200"\n' \
       'SecRule ARGS "@detectSQLi" "id:942100,phase:2,pass,log,auditlog,multiMatch,t:none,t:urlDecodeUni,msg:\'sql\',setvar:tx.anomaly_score_pl1=+5"\n' \
       'SecRule TX:anomaly_score_pl1 "@ge 50" "id:949110,phase:2,deny,status:403,log,auditlog,msg:\'Inbound Anomaly Score Exceeded\'"\n' \
       'SecRule REQUEST_COOKIES|ARGS_NAMES|ARGS|XML:/* "@contains slow-word" "id:932100,phase:2,deny,status:403,log,auditlog,msg:\'slow\'"\n'


class App(http.server.BaseHTTPRequestHandler):
    """Answers with the number of bytes it got."""
    protocol_version = "HTTP/1.1"

    def answer(self):
        n = 0
        if self.headers.get("Transfer-Encoding"):
            while size := int(self.rfile.readline(), 16):
                n += len(self.rfile.read(size))
                self.rfile.readline()
            self.rfile.readline()
        else:
            n = len(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        self.send_response(200)
        self.send_header("Content-Length", str(len(str(n))))
        self.end_headers()
        self.wfile.write(str(n).encode())

    do_GET = do_POST = do_PUT = do_PROPFIND = do_OPTIONS = answer

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def app():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


class Waf:
    def __init__(self, tmp, kind, app, mode="On", rules=(), allow=(), paranoia=1, first=False, more=""):
        self.port, self.log, self.errors = free_port(), tmp / "audit.log", tmp / "err.log"
        policy = pbs.waf_policy_clean({"rules": list(rules)})["rules"]
        main = pbs._waf_base(mode, paranoia, 5, [], policy, server=kind, first=first).replace(f"{pbs.WAF_LOG_DIR}/audit.log", str(self.log))
        (tmp / "allow.conf").write_text(pbs._waf_allow(list(allow)) + "\n")
        # (mod_security 2 reads what comes after the CRS in a file of its own)
        (tmp / "main.conf").write_text(main + "\n" + WORD + more + ("" if kind == "nginx" else "\n".join(pbs._waf_last(False))) + "\n")
        if kind == "nginx":
            exe = shutil.which("nginx") or "/usr/sbin/nginx"
            if not NGINX_MODULE or not os.path.exists(exe):
                pytest.skip("no nginx with ModSecurity")
            tmps = "".join(f"{x}_temp_path {tmp}/{x};" for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
            (tmp / "n.conf").write_text(f"load_module {NGINX_MODULE}; pid {tmp}/n.pid; error_log {tmp}/err.log; daemon off; master_process off; events {{}}\n"
                                        f"http {{ {tmps} access_log off; client_max_body_size 1g; modsecurity on;\n"
                                        f"modsecurity_rules_file {tmp}/allow.conf; modsecurity_rules_file {tmp}/main.conf;\n"
                                        f"server {{ listen 127.0.0.1:{self.port}; location / {{ proxy_pass http://127.0.0.1:{app}; }} }} }}\n")
            cmd = [exe, "-c", str(tmp / "n.conf"), "-e", str(tmp / "err.log")]
        else:
            exe = next((x for x in ("/usr/sbin/apache2", "/usr/sbin/httpd") if os.path.exists(x)), None)
            if not APACHE_MODULES or not exe:
                pytest.skip("no Apache with ModSecurity")
            load = "\n".join(f"LoadModule {m}_module {APACHE_MODULES}/mod_{m}.so" for m in ("mpm_event", "authz_core", "unixd", "unique_id", "proxy", "proxy_http")
                             if os.path.exists(f"{APACHE_MODULES}/mod_{m}.so"))
            (tmp / "h.conf").write_text(f"ServerRoot {tmp}\nServerName localhost\nListen 127.0.0.1:{self.port}\nPidFile {tmp}/h.pid\nErrorLog {tmp}/err.log\n"
                                        f"{load}\nLoadModule security2_module {APACHE_MODULES}/mod_security2.so\nMutex file:{tmp}\nSecTmpDir {tmp}\nSecDataDir {tmp}\n"
                                        f"Include {tmp}/allow.conf\nInclude {tmp}/main.conf\nProxyPass / http://127.0.0.1:{app}/\n")
            cmd = [exe, "-D", "FOREGROUND", "-f", str(tmp / "h.conf")]
        self.p = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True, start_new_session=True)
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            except OSError:
                if self.p.poll() is not None:
                    pytest.fail(self.p.stderr.read()[-2000:] or (tmp / "err.log").read_text()[-2000:])
                time.sleep(0.05)

    def send(self, body=b"", ctype=FORM, path="/", method="POST", chunked=False, **headers):
        """(status, bytes the application got) - the second one is None when it was not asked."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        body = body.encode() if isinstance(body, str) else body
        try:
            c.request(method, path, iter([body[i:i + 65536] for i in range(0, len(body), 65536)]) if chunked else body,
                      {"Host": "a.example", "Content-Type": ctype, **({"Transfer-Encoding": "chunked"} if chunked else {}), **headers}, encode_chunked=chunked)
        except (BrokenPipeError, ConnectionResetError):
            pass  # refused before all of it was sent
        try:
            r = c.getresponse()
            text = r.read().decode("latin-1")
            return r.status, int(text) if r.status == 200 else None
        finally:
            c.close()

    def entries(self, n=1):
        for _ in range(200):  # they are written after the answer
            lines = self.log.read_text().rpartition("\n")[0].splitlines() if self.log.exists() else []  # (whole ones)
            if len(lines) >= n:
                break
            time.sleep(0.05)
        return [json.loads(l) for l in lines]


def upload(size, text=b"hello"):
    return (b'--XX\r\nContent-Disposition: form-data; name="t"\r\n\r\n' + text + b'\r\n--XX\r\nContent-Disposition: form-data; name="f"; filename="a.jpg"\r\n'
            b"Content-Type: image/jpeg\r\n\r\n" + b"\1" * size + b"\r\n--XX--\r\n")


@pytest.fixture(params=["nginx", "apache"])
def kind(request):
    return request.param


@pytest.fixture
def waf(tmp_path, app, kind):
    started = []

    def make(**kw):
        folder = tmp_path / str(len(started))
        folder.mkdir()
        folder.chmod(0o755)
        started.append(Waf(folder, kind, app, **kw))
        return started[-1]
    yield make
    for w in started:
        w.p.terminate()
        w.p.wait(20)


LARGE = {"form": ("t=" + "a" * MB, FORM), "json": (json.dumps({"t": "a" * MB}), JSON), "xml": ("<a>" + "a" * MB + "</a>", "text/xml")}


def test_bodies_arrive_whole_or_not_at_all(waf):
    w = waf()
    for body, ctype in (("t=" + "a" * 400 * KB, FORM), (json.dumps({"t": "a" * 400 * KB}), JSON), (upload(3 * MB), UPLOAD), ("", FORM), ("", JSON)):
        assert w.send(body, ctype) == (200, len(body))
    for body, ctype in LARGE.values():
        assert w.send(body, ctype) == (413, None)
        assert w.send(body, ctype, chunked=True)[0] in (422, 413)  # its length is known at the end only
    for size in (600 * KB, 14 * MB):  # WebDAV, git, container images
        assert w.send(b"\1" * size, RAW, method="PUT") == w.send(b"\1" * size, RAW, method="PUT", chunked=True) == (200, size)


def test_a_request_without_a_body_may_name_any_type(waf):
    w = waf()
    for ctype in (FORM, JSON, "text/xml", "application/xml; charset=utf-8", "multipart/form-data", UPLOAD, RAW):
        for method in ("GET", "PROPFIND", "OPTIONS", "POST"):  # (http.client names a length of 0 with POST)
            assert w.send(ctype=ctype, method=method) == (200, 0), (ctype, method)
        assert w.send(ctype=ctype, method="GET", **{"Content-Length": "0"}) == w.send(ctype=ctype, chunked=True) == (200, 0), ctype
    assert w.send("<a><b></a>", "text/xml", method="PROPFIND")[0] in (422, 500)


def test_a_long_text_in_a_large_body_goes_without_the_slow_rules(waf):
    w, line = waf(), '17;"Name, first";2026-12-08;\'a\' <b>"b" = c</b>\n'
    for n, slow in ((100, 403), (450 * KB // len(line), 200)):
        for word, status in (("slow-word", slow), ("forbidden-word", 403), ("", 200)):
            text = line * n + word
            for body, ctype in ((json.dumps({"id": 1, "t": text}), JSON), (upload(10, text.encode()), UPLOAD),
                                ("t=" + urllib.parse.quote_plus(text[-200 * KB:]), FORM)):
                assert w.send(body, ctype)[0] == status, (n, word, ctype)
        assert w.send("<a>" + "x" * len(line) * n + "slow-word</a>", "text/xml")[0] == slow
    for n in (21 * KB, 60 * KB, 110 * KB):  # long, but not large
        assert w.send("t=" + "a" * n + "slow-word") == w.send("<a>" + "x" * n + "slow-word</a>", "text/xml") == (403, None), n


def test_a_field_an_application_exclusion_names_stays_excluded(waf):
    """Also next to a long text: an editor sends the rest of the page with the section it saves."""
    w = waf(more='SecAction "id:1004,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=932100;ARGS:wikitext"\n')
    for n in (10 * KB, 40 * KB, 110 * KB):
        assert [w.send(f"{field}=slow-word&suffix=" + "a" * n)[0] for field in ("wikitext", "q")] == [200, 403], n


@pytest.mark.parametrize("size", [21 * KB, 110 * KB, 140 * KB, 400 * KB])
def test_the_slow_rules_read_everything_but_a_long_text(waf, size):
    w, long, word = waf(), "a" * size, "slow-word"
    for body, ctype, more in ((f"t={long}&q={word}", FORM, {}), (f"q={word}&q=x&t={long}", FORM, {}), (f"q=x&q={word}&t={long}", FORM, {}), (f"{word}=1&t={long}", FORM, {}),
                              (json.dumps({"rows": [{"q": f"x\n{word}\n"}, {"q": "x"}], "t": long}), JSON, {}), (upload(10, long.encode()), UPLOAD, {"path": f"/?q={word}"}),
                              (f"t={long}", FORM, {"path": f"/?q={word}"}), (f"<a>{long}</a>", "text/xml", {"path": f"/?q={word}"}), (f"t={long}", FORM, {"Cookie": f"a={word}"})):
        assert w.send(body, ctype, **more) == (403, None), (body[:40], ctype, more)
    assert w.send(f"t={long}&q=x")[0] == w.send(f"<a>{long}</a>", "text/xml")[0] == 200


def test_large_uploads_in_a_form(waf, kind):
    """nginx has its own limit for them (client_max_body_size); the WAF there reads those up to 13 MB, Apache's up to 130 MB."""
    w = waf()
    for size in (13107200 - 300, 13107200, 14 * MB, 40 * MB):
        body = upload(size)
        assert w.send(body, UPLOAD) == w.send(body, UPLOAD, chunked=True) == (200, len(body)), size
    for size, read in ((12 * MB, True), (14 * MB, kind == "apache")):
        assert w.send(upload(size, b"forbidden-word"), UPLOAD)[0] == (403 if read else 200)
    assert w.send("", UPLOAD, path="/?q=forbidden-word") == w.send(upload(14 * MB), UPLOAD, path="/?q=forbidden-word") == (403, None)


def form(*lines, end=b"\r\n"):
    return end.join([b"--XX", b'Content-Disposition: form-data; name="t"', b"", b"hello", b"--XX", *lines, b"Content-Type: image/jpeg", b"", b"\1\2", b"--XX--", b""])


FILE = b'Content-Disposition: form-data; name="f"; filename="a.jpg"'


@pytest.mark.parametrize("name,body,ctype,apache", [
    ("the boundary in quotes", form(FILE), 'multipart/form-data; boundary="XX"', 200), ("an empty line first", b"\r\n" + form(FILE), UPLOAD, 200),
    ("an empty line at the end", form(FILE) + b"\r\n", UPLOAD, 200), ("line feeds only", form(FILE, end=b"\n"), UPLOAD, 200),
    ("no quotes", form(FILE.replace(b'"', b"")), UPLOAD, 200), ("the name of the file twice", form(FILE + b"; filename*=UTF-8''a%C3%BC.jpg"), UPLOAD, 422),  # (its module cannot read that)
])
def test_forms_that_programs_write_in_their_own_way(waf, kind, name, body, ctype, apache):
    w = waf()
    if kind == "apache" and apache != 200:
        assert w.send(body, ctype) == (apache, None)
    else:
        assert w.send(body, ctype) == (200, len(body)), name
        assert w.send(body.replace(b"hello", b"forbidden-word"), ctype) == (403, None), name  # it is read as well


def test_forms_the_application_may_read_otherwise_are_refused(waf):
    w = waf()
    for file in (FILE.replace(b'"a.jpg"', b"'a.jpg'"), FILE.replace(b"name=", b"x="), FILE + b'; filename="b.jpg"'):
        assert w.send(form(file), UPLOAD) == (422, None), file


@pytest.mark.parametrize("method,path", [("PUT", "/remote.php/dav/files/alice/x"), ("PUT", "/cloud/public.php/webdav/x"), ("PUT", "/dav/x"), ("POST", "/_matrix/media/v3/upload?filename=x")])
def test_a_file_is_not_read_as_a_request(waf, method, path):
    """Programs name the type of the file they send, also when it is JSON or XML."""
    w = waf()
    for body, ctype in ((json.dumps(list(range(1500))), JSON), ('{"a": 1 /* x */}', JSON), ('{"a": 1}\n{"a": 2}\n', JSON), ("\ufeff{}", JSON), ("<a><b></a>", "text/xml"), LARGE["json"], LARGE["xml"],
                        ("\1\2", UPLOAD), ("\1\2" * 400 * KB, UPLOAD), ("\1\2" * 400 * KB, FORM)):
        size = len(body.encode())
        assert w.send(body, ctype, path, method) == w.send(body, ctype, path, method, chunked=True) == (200, size), body[:20]
    assert w.send("{}", JSON, path.partition("?")[0] + "?q=forbidden-word", method) == (403, None)
    for m, p in (("POST", "/remote.php/dav/comments/files/1"), ("PUT", "/dav/%2e%2e/api/x"), ("PUT", "/api/x")):  # these are requests
        assert w.send(json.dumps({"q": "forbidden-word"}), JSON, p, m) == (403, None), p


def test_what_is_read_is_checked(waf):
    w = waf()
    word, pad = "forbidden-word", "a" * 400 * KB
    for body, ctype in ((f"q={word}", FORM), (f"t={pad}&q={word}", FORM), (f"q={word}&t={pad}", FORM), (json.dumps({"t": pad, "q": word}), JSON),
                        (upload(MB, word.encode()), UPLOAD)):
        assert w.send(body, ctype) == (403, None)
    # the address is checked with every kind of body, also with one that is not read
    for body, ctype in (("", FORM), (b"\1" * MB, RAW)):
        assert w.send(body, ctype, path=f"/?q={word}") == (403, None)
    assert w.send(path=f"/?q={word}", method="GET") == (403, None)


def test_bodies_that_cannot_be_read_are_refused(waf):
    w = waf()
    for body, ctype in (('x{"q": "forbidden-word"}', JSON), ("<a><b></a>", "text/xml"), (upload(10)[:-8], UPLOAD),
                        (upload(10), UPLOAD.replace("XX", "YY"))):
        assert w.send(body, ctype)[0] in (422, 500)  # 500: mod_security's own answer to an upload without its end
    many = "&".join(f"a{i}={i}" for i in range(1200))
    assert w.send("&".join(f"a{i}={i}" for i in range(900))) == (200, len("&".join(f"a{i}={i}" for i in range(900))))
    assert w.send(many) == w.send(many + "&q=forbidden-word") == w.send(json.dumps(list(range(1200))), JSON) == (413, None)


def test_a_line_of_dashes_is_no_boundary(waf):
    w = waf()
    for text in (b"Hello\r\n-- \r\nBob", b"one\n---\ntwo", b"picture \xff\xd8\n--\x01\x02"):
        body = upload(10, text)
        assert w.send(body, UPLOAD) == (200, len(body))


TICKET = upload(10, b"data:image/png;base64," + b"QUJD" * 200 * KB), UPLOAD  # a form with a picture in its text


@pytest.mark.parametrize("mode", ["DetectionOnly", "the first run of a policy that blocks"])
def test_detection_shows_what_blocking_would_refuse(waf, kind, mode):
    """Everything arrives, also with a module that refuses what is over its limits where it only detects (mod_security from 2.9.12 on)."""
    from novashield import shield

    w = waf(mode="DetectionOnly") if mode == "DetectionOnly" else waf(first=True)
    for body, ctype in (*LARGE.values(), ('x{"q": 1}', JSON), ("&".join(f"a{i}=1" for i in range(1200)), FORM)):
        assert w.send(body, ctype) == (200, len(body))
    seen = [shield.parse_web_line(json.dumps(e), shield.utcnow())[0] for e in w.entries(5)]
    assert {e.kind for e in seen if e} == {"waf_body"}
    ids = [re.search(r"\[(\d+)", e.sample).group(1) for e in seen if e]
    assert ids.count("109010") >= 3 and {"200002", "200007"} <= set(ids)
    for body, ctype, chunked in ((*TICKET, False), (*TICKET, True), *((*x, True) for x in LARGE.values()), ("t=" + "a" * 9 * MB, FORM, True)):
        assert w.send(body, ctype, chunked=chunked) == (200, len(body)), (ctype, chunked)
    n = 5 if kind == "apache" else 6  # (Apache does not read XML that names no length)
    seen = [shield.parse_web_line(json.dumps(e), shield.utcnow())[0] for e in w.entries(5 + n)[5:]]
    assert ["[109010]" in e.sample for e in seen] == [True] * n


def test_a_form_with_too_much_text_is_one_short_entry(waf):
    """Text and files together may have more. The rules read it nowhere: neither where it is refused nor where the WAF only detects."""
    from novashield import shield

    body = upload(MB, b"forbidden-word counted-word heavy-word" + b"\1" * 600 * KB)
    for mode, status in (("On", 413), ("DetectionOnly", 200)):
        w = waf(mode=mode)
        assert w.send(body, UPLOAD)[0] == status
        entry = json.dumps(w.entries()[0])
        ev = shield.parse_web_line(entry, shield.utcnow())[0]
        assert ev.kind == "waf_body" and "[109010]" in ev.sample and len(entry) < 3000


def test_the_work_of_a_rule_on_one_text_has_a_limit(waf, kind):
    """In general, and on nginx for a row of signs that is no tag."""
    w = waf(more='SecRule ARGS "@contains <<<<" "id:941160,phase:2,deny,status:403,log,auditlog,msg:\'tag\',t:none,t:urlDecodeUni,t:htmlEntityDecode"\n'
                 'SecRule ARGS "@rx ^(?:a|aa)+$" "id:1003,phase:2,deny,status:403,log,auditlog,msg:\'row\'"\n')
    for sign in ("<", "&lt;", "%3C"):  # as the rule sees it
        assert [w.send(f"t={urllib.parse.quote(sign * n)}")[0] for n in (100, 300)] == [403, 200 if kind == "nginx" else 403], sign
    started = time.monotonic()
    assert w.send("t=" + "a" * 10)[0] == 403 and w.send("t=" + "a" * 60 + "b")[0] == 200
    assert time.monotonic() - started < 20


def test_an_excluded_path_gets_its_bodies_whole(waf):
    w = waf(rules=[{"id": 109010, "path": "/import"}, {"id": 200007, "path": "/import"}, {"id": 200002, "path": "/odd"}])
    many = "&".join(f"a{i}={i}" for i in range(1200))
    for body, ctype in (*LARGE.values(), (upload(14 * MB), UPLOAD), TICKET, (many, FORM)):
        assert w.send(body, ctype, "/import/now") == (200, len(body))
    assert w.send(many, path="/other") == w.send(*LARGE["form"], "/other") == (413, None)
    assert w.send("x{", JSON, "/odd") == (200, 2) and w.send("x{", JSON, "/other") == (422, None)
    # what can be read is still checked there
    assert w.send("a=1&q=forbidden-word", path="/import/now") == w.send("", path="/import/now?q=forbidden-word") == (403, None)


def test_an_exclusion_for_the_start_page_is_for_that_page(waf):
    w = waf(rules=[{"id": 1000, "path": "/"}, {"id": 1000, "path": "/blog"}, {"id": 1000, "path": "/a%20b/caf%C3%A9"}])
    status = {p: w.send(path=f"{p}?q=forbidden-word", method="GET")[0] for p in
              ("/", "//", "/index.php", "/login", "/admin/users", "/blog", "/blog/x", "/blogs", "/a%20b/caf%C3%A9", "/a%20b/caf%C3%A9/x", "/a%20b")}
    assert [p for p, s in status.items() if s == 200] == ["/", "//", "/blog", "/blog/x", "/a%20b/caf%C3%A9", "/a%20b/caf%C3%A9/x"]


def test_clients_on_the_allowlist(waf):
    w = waf(allow=["192.0.2.0/24", "127.0.0.1/32", "2001:db8::1/128"])
    for body, ctype in ((*LARGE["form"],), ("q=forbidden-word", FORM), ("x{", JSON), (upload(14 * MB), UPLOAD)):
        assert w.send(body, ctype) == (200, len(body))


def test_what_a_proxy_hands_on_is_not_taken_for_the_allowlist(waf):
    """The address is the proxy's then. Where the web server knows its proxies, it is the last one of the header."""
    w, bad = waf(allow=["127.0.0.0/8"]), "q=forbidden-word"
    got = {seen: w.send(bad, FORM, **({"X-Forwarded-For": seen} if seen else {}))[0]
           for seen in ("", "127.0.0.1", "198.51.100.7, 127.0.0.1", "198.51.100.7", "127.0.0.1, 198.51.100.7")}
    assert got == {"": 200, "127.0.0.1": 200, "198.51.100.7, 127.0.0.1": 200, "198.51.100.7": 403, "127.0.0.1, 198.51.100.7": 403}


@pytest.mark.parametrize("mode,status,event", [("DetectionOnly", 200, "waf_alert"), ("On", 403, "waf_block")])
def test_an_entry_in_the_log_names_the_rules_and_stays_short(waf, kind, mode, status, event):
    from novashield import shield

    w = waf(mode=mode)
    fields = lambda n, text: "&".join(f"a{i}={text}" for i in range(n))  # noqa: E731
    for i, (body, rule) in enumerate((
            (fields(20, "counted-word"), 1001), (fields(150, "counted-word"), 1001), (fields(500, "counted-word"), 0),
            (fields(15, "counted-word" + "x" * 30 * KB), 1001), (fields(1, "heavy-word"), 1002),
            (fields(10, "counted-word") + "x" * 60 * KB, 1001),  # an article with its pictures in two fields can have as many
            (fields(11, "counted-word") + "x" * 60 * KB, 1001 if kind == "apache" else 0),
            (fields(1, "heavy-word" + "x" * 60 * KB), 1002 if kind == "apache" else 0))):  # Apache writes the beginning of a text only
        assert w.send(body)[0] == status
        entry = json.dumps(w.entries(i + 1)[i])
        ev, info = shield.parse_web_line(entry, shield.utcnow())
        assert ev.kind == event and info["waf"] and (f"[{rule}]" if rule else f"-> {status} [] too many hits to list") in ev.sample, (i, ev.sample)
        assert rule or len(entry) < 2000


def test_many_hits_of_one_rule_are_one_short_entry(waf, kind):
    from novashield import shield

    form = lambda n: urllib.parse.urlencode({f"a{i}": "1' or 1=1-- -" for i in range(n)})  # noqa: E731
    for mode, status, event in (("DetectionOnly", 200, "waf_alert"), ("On", 403, "waf_block")):
        w = waf(mode=mode, rules=[{"id": 942100, "path": "/notes"}])
        assert w.send(form(150), path="/notes")[0] == 200  # excluded there: neither the rule nor its count
        for i, count in enumerate((9, 12, 150), 1):
            assert w.send(form(count))[0] == (200 if count == 9 else status)  # (9 are less than the stand-in for the score wants)
            entry = json.dumps(w.entries(i)[i - 1])
            if count > 9:
                ev = shield.parse_web_line(entry, shield.utcnow())[0]
                assert ev.kind == event and "[942100" in ev.sample, ev.sample
                assert kind == "apache" or len(entry) < 5000
        assert w.errors.stat().st_size < 5000  # (nginx: one line for a request that is refused)


@pytest.mark.parametrize("name,text", [(930110, "a/../b"), (930110, "%5c..%5cb"), (934100, "eval ("), (942100, "1' or 1=1-- -"), (942130, "1=1")])
def test_hits_are_counted_after_each_step_of_the_decoding(waf, kind, name, text):
    if kind == "apache":
        pytest.skip("mod_security 2 has no need for it")
    w = waf(paranoia=2)
    form = lambda n: urllib.parse.urlencode({f"a{i}": text for i in range(n)})  # noqa: E731
    assert w.send(form(10)) == (403, None) and w.entries(1)[0]["transaction"]["messages"][0]["details"]["ruleId"] == f"1{name}"
    assert w.send(form(9))[0] == 200


def test_limits_do_not_depend_on_the_number_type(waf):
    """The length a client names is compared as text: no number is too large for that."""
    w = waf()
    for length in ("4294967297", "18446744073709551617"):
        c = socket.create_connection(("127.0.0.1", w.port), 10)
        c.sendall(f"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Type: {FORM}\r\nContent-Length: {length}\r\n\r\nq=1".encode())
        assert c.recv(200).split(b" ")[1] in (b"400", b"413")
        c.close()

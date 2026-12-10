import json
import os
import sys
import urllib.error
import urllib.request

from helpers import entry, har

from trumanflow.cli import main
from trumanflow.replay_http import HTTPReplay
from trumanflow.tape import Tape

API = "https://api.example.test"
CDN = "https://cdn.example.test"


def api_har():
    return har(
        entry(url=f"{API}/v1/items?page=1", rtype="Fetch", mime="application/json",
              body=json.dumps({"items": [1, 2], "next": f"{API}/v1/items?page=2", "img": f"{CDN}/a.png"}),
              resp_headers={"Content-Type": "application/json",
                            "Set-Cookie": "s=tfredacted-cookie-1; Domain=api.example.test; Path=/; Secure; HttpOnly"}),
        entry(url=f"{API}/v1/items?page=2", rtype="Fetch", mime="application/json", body='{"items":[3]}'),
        entry("POST", f"{API}/v1/orders", rtype="Fetch", mime="application/json", post='{"item":3}',
              post_mime="application/json", body='{"order":"o-1"}'),
        entry(url=f"{CDN}/a.png", rtype="Image", mime="image/png", body="iVBORw0KGgo=", encoding="base64"),
    )


def get(url, data=None):
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, dict(r.headers), r.read()


def test_http_replay_follows_links_and_logs():
    srv = HTTPReplay(Tape(api_har()), 0, origin=API)
    srv.start()
    try:
        status, headers, body = get(f"{srv.base_url}/v1/items?page=1")
        d = json.loads(body)
        assert status == 200 and d["next"] == f"{srv.base_url}/v1/items?page=2"
        assert d["img"] == f"{srv.base_url}/_tf/cdn.example.test/a.png"
        assert "Secure" not in headers["Set-Cookie"] and "Domain" not in headers["Set-Cookie"]
        assert json.loads(get(d["next"])[2]) == {"items": [3]}
        assert get(d["img"])[2] == b"\x89PNG\r\n\x1a\n"
        assert json.loads(get(f"{srv.base_url}/v1/orders", b'{"item":9}')[2]) == {"order": "o-1"}
        try:
            get(f"{srv.base_url}/v1/admin")
            raise AssertionError("expected 404")
        except urllib.error.HTTPError as e:
            assert e.code == 404 and b"not in replay" in e.read()
    finally:
        srv.stop()
    assert [c.status for c in srv.tape.calls] == [200, 200, 200, 200, 404]


def test_cli_redact_scan_check(tmp_path, capsys):
    raw = tmp_path / "devtools-export.har"
    h = api_har()
    h["log"]["entries"][0]["request"]["headers"] = [{"name": "Authorization", "value": "Bearer abcdefghijklmnop1234"}]
    raw.write_text(json.dumps(h))
    assert main(["scan", str(raw)]) == 1
    out = tmp_path / "tape"
    assert main(["redact", str(raw), str(out)]) == 0
    assert oct(os.stat(out / "tape.har").st_mode)[-3:] == "600"
    assert main(["scan", str(out)]) == 0
    assert "abcdefghijklmnop1234" not in (out / "tape.har").read_text()
    assert main(["check", str(out)]) == 0  # no completeness data for an imported HAR: says so, not an error
    assert "no completeness check" in capsys.readouterr().out


def test_cli_run_needs_a_command(tmp_path):
    p = tmp_path / "t.har"
    p.write_text(json.dumps(api_har()))
    assert main(["run", str(p), "--mode", "http"]) == 2


def test_cli_run_http_mode(tmp_path):
    p = tmp_path / "t.har"
    p.write_text(json.dumps(api_har()))
    agent = ("import os,json,urllib.request as u;b=os.environ['TRUMANFLOW_BASE_URL'];"
             "d=json.load(u.urlopen(b+'/v1/items?page=1'));json.load(u.urlopen(d['next']));"
             "u.urlopen(u.Request(b+'/v1/orders',data=b'{\"item\":3}',headers={'Content-Type':'application/json'}))")
    report = tmp_path / "report.json"
    rc = main(["run", str(p), "--mode", "http", "--origin", API, "--quiet", "--report", str(report),
               "--", sys.executable, "-c", agent])
    d = json.loads(report.read_text())
    assert rc == 0 and d["verdict"] == "matched" and d["missed"] == [] and len(d["agent_steps"]) == 3, d


def test_ac39_protocol_relative_urls_are_rewritten():
    from helpers import entry, har

    from trumanflow.replay_http import HTTPReplay
    t = Tape(har(entry(url="https://shop.example.test/"), entry(url="https://cdn.example.test/a.js")))
    srv = HTTPReplay(t, 0, "https://shop.example.test")
    try:
        body = (b'<a href="//shop.example.test/next">n</a><script src="//cdn.example.test/a.js"></script>'
                b'<a href="//other.test/x">x</a> see https://shop.example.test/y')
        out = srv._rewrite(body, "text/html").decode()
        assert f'href="{srv.base_url}/next"' in out
        assert f'src="{srv.base_url}/_tf/cdn.example.test/a.js"' in out
        assert '"//other.test/x"' in out  # not a recorded origin: left alone
        assert f"{srv.base_url}/y" in out
    finally:
        srv.server.server_close()

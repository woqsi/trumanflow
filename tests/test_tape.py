import json

from helpers import entry, har

from trumanflow.diff import diff
from trumanflow.tape import Tape, is_step

BASE = "https://shop.example.test"


def test_match_ignores_cache_busters_and_redacted_values():
    t = Tape(har(entry(url=f"{BASE}/api/orders?_=1796136768539&page=2&sid=tfredacted-param-1", rtype="Fetch",
                       body='{"n":1}', mime="application/json")))
    r = t.match("GET", f"{BASE}/api/orders?page=2&_=1800000000000&sid=abc")
    assert r is not None and r.status == 200 and r.body == b'{"n":1}'


def test_repeats_replay_in_order_then_last():
    t = Tape(har(entry(url=f"{BASE}/api/poll", body="one", rtype="Fetch"),
                 entry(url=f"{BASE}/api/poll", body="two", rtype="Fetch")))
    assert [t.match("GET", f"{BASE}/api/poll").body for _ in range(3)] == [b"one", b"two", b"two"]


def test_body_fields_pick_the_right_post():
    t = Tape(har(entry("POST", f"{BASE}/api", post='{"op":"search","q":"x"}', post_mime="application/json", body="S",
                       rtype="Fetch"),
                 entry("POST", f"{BASE}/api", post='{"op":"buy","sku":"y","qty":1}', post_mime="application/json",
                       body="B", rtype="Fetch")))
    assert t.match("POST", f"{BASE}/api", '{"op":"buy","sku":"z","qty":5}', "application/json").body == b"B"
    assert t.match("POST", f"{BASE}/api", '{"op":"search","q":"other"}', "application/json").body == b"S"


def test_strict_requires_values():
    h = har(entry("POST", f"{BASE}/api", post='{"op":"buy"}', post_mime="application/json", body="B", rtype="Fetch"))
    assert Tape(h).match("POST", f"{BASE}/api", '{"op":"sell"}', "application/json") is not None
    assert Tape(h, strict=True).match("POST", f"{BASE}/api", '{"op":"sell"}', "application/json") is None
    assert Tape(h, strict=True).match("POST", f"{BASE}/api", '{"op":"buy"}', "application/json") is not None


def test_unknown_is_none_and_logged():
    t = Tape(har(entry(url=f"{BASE}/")))
    assert t.match("GET", f"{BASE}/admin") is None
    assert t.calls[-1].entry is None and t.calls[-1].status == 404


def test_prefers_200_over_304():
    t = Tape(har(entry(url=f"{BASE}/a", status=304, body=""), entry(url=f"{BASE}/a", body="full")))
    assert t.match("GET", f"{BASE}/a").body == b"full"


def test_response_headers_cleaned():
    t = Tape(har(entry(url=f"{BASE}/", resp_headers={"Content-Type": "text/html", "Content-Encoding": "gzip",
                                                    "Content-Length": "999", ":status": "200", "Set-Cookie": "a=b"})))
    names = [n.lower() for n, _ in t.match("GET", f"{BASE}/").headers]
    assert names == ["content-type", "set-cookie"]


def test_steps_without_resource_type():
    # HARs from Playwright have no _resourceType: fall back to method and MIME type
    assert is_step(entry(url=f"{BASE}/", rtype=None, mime="text/html"))
    assert is_step(entry(url=f"{BASE}/api", rtype=None, mime="application/json"))
    assert not is_step(entry(url=f"{BASE}/logo.png", rtype=None, mime="image/png"))
    assert is_step(entry("POST", f"{BASE}/x", rtype=None, mime="text/plain"))


def test_diff_pass_missed_offscript_fields():
    h = har(entry(url=f"{BASE}/"), entry(url=f"{BASE}/style.css", rtype="Stylesheet", mime="text/css"),
            entry("POST", f"{BASE}/api/cart", post='{"sku":"a","qty":1}', post_mime="application/json", rtype="Fetch"),
            entry(url=f"{BASE}/done"))
    t = Tape(h)
    t.match("GET", f"{BASE}/")
    t.match("POST", f"{BASE}/api/cart", '{"sku":"a"}', "application/json", "Fetch")
    t.match("GET", f"{BASE}/admin", resource_type="Document")
    d = diff(t)
    assert d["verdict"] == "diverged"
    assert [m["url"] for m in d["missed"]] == [f"{BASE}/done"]  # the stylesheet is not a step
    assert [m["url"] for m in d["off_script"]] == [f"{BASE}/admin"]
    assert d["field_differences"][0]["missing_fields"] == ["qty"]
    json.dumps(d)  # the report is JSON-serialisable

    t2 = Tape(h)
    for url in ("/", "/done"):
        t2.match("GET", BASE + url)
    t2.match("POST", f"{BASE}/api/cart", '{"sku":"b","qty":3}', "application/json", "Fetch")
    d2 = diff(t2)
    # an unredacted tape compares values in plain text; these synthetic entries have no usable timings, so no order
    assert d2["missed"] == [] and d2["value_differences"][0]["fields"] == ["qty", "sku"] and d2["out_of_order"] == 0


def test_playwright_attached_bodies(tmp_path):
    (tmp_path / "abc.json").write_bytes(b'{"from":"file"}')
    e = entry(url=f"{BASE}/api/x", rtype=None, mime="application/json")
    e["response"]["content"] = {"size": 15, "mimeType": "application/json", "_file": "abc.json"}
    (tmp_path / "pw.har").write_text(json.dumps(har(e)))
    t = Tape.load(str(tmp_path / "pw.har"))
    assert t.match("GET", f"{BASE}/api/x").body == b'{"from":"file"}'


def test_multipart_matches_on_field_names_across_boundaries():
    rec = ('--AAA\r\nContent-Disposition: form-data; name="sku"\r\n\r\nx\r\n'
           '--AAA\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nhello\r\n--AAA--\r\n')
    live = rec.replace("AAA", "BBB").replace("hello", "other")
    other = '--CCC\r\nContent-Disposition: form-data; name="nope"\r\n\r\nx\r\n--CCC--\r\n'
    t = Tape(har(entry("POST", f"{BASE}/upload", post=rec, post_mime="multipart/form-data; boundary=AAA", rtype="Fetch",
                       body="ok")))
    t.match("POST", f"{BASE}/upload", live, "multipart/form-data; boundary=BBB", "Fetch")
    t.match("POST", f"{BASE}/upload", other, "multipart/form-data; boundary=CCC", "Fetch")
    d = diff(t)
    assert d["field_differences"] == [{"agent_step": 2, "method": "POST", "url": f"{BASE}/upload",
                                       "missing_fields": ["file", "sku"],
                                       "extra_fields": ["nope"]}]

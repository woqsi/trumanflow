"""Concrete bugs from the Fable 5.2 design review (woqsi/ops#55, 9 Dec), each reproduced before it was fixed:
request.bodySize and attachment paths are sealed, attachments are confined to the tape's folder, number spelling
doesn't break the seal, and `;k=v` path parameters are redacted. No Chrome."""

import json

from helpers import entry, har
from test_pass_rule import B, J, at, get
from test_round7_regressions import edit, tape_dir

from trumanflow.cli import safe_url
from trumanflow.redact import inline_attachments, redact_har
from trumanflow.tape import Tape


def test_bug1_editing_request_body_size_breaks_the_seal(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), at(entry("POST", f"{B}/api/confirm", rtype="Fetch",
                                                                    body="{}"), 2)))
    edit(folder, lambda h: h["log"]["entries"][1]["request"].update(bodySize=9))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_bug2_an_attachment_outside_the_tape_folder_is_never_served(tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("LOCAL-FILE-CONTENT")
    h = har(get(f"{B}/a", 0, ""))
    for rel in (str(secret), "../outside.txt"):
        h["log"]["entries"][0]["response"]["content"]["_file"] = rel
        d = tmp_path / "tape"
        d.mkdir(exist_ok=True)
        t = Tape(json.loads(json.dumps(h)), str(d))
        assert b"LOCAL-FILE-CONTENT" not in t.match("GET", f"{B}/a", resource_type="Document").body


def test_bug2_an_attachment_inside_the_tape_folder_still_is(tmp_path):
    d = tmp_path / "tape"
    d.mkdir()
    (d / "body.html").write_text("<p>attached</p>")
    h = har(get(f"{B}/a", 0, ""))
    h["log"]["entries"][0]["response"]["content"]["_file"] = "body.html"
    assert Tape(h, str(d)).match("GET", f"{B}/a", resource_type="Document").body == b"<p>attached</p>"


def test_bug2_redact_never_inlines_a_file_from_outside_the_har_folder(tmp_path):
    (tmp_path / "outside.txt").write_text("LOCAL-FILE-CONTENT")
    d = tmp_path / "har"
    d.mkdir()
    h = har(get(f"{B}/a", 0, ""))
    h["log"]["entries"][0]["response"]["content"]["_file"] = "../outside.txt"
    inline_attachments(h, str(d))
    assert "LOCAL-FILE-CONTENT" not in json.dumps(h)


def test_bug6_rewriting_a_number_as_a_float_keeps_the_seal(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), at(entry("POST", f"{B}/p", post=J({"n": 1}),
                                                                    post_mime="application/json", rtype="Fetch"), 2)))
    edit(folder, lambda h: [e.update(time=float(e["time"])) for e in h["log"]["entries"]])
    assert Tape.load(folder, key_file=key).seal == "ok"
    edit(folder, lambda h: h["log"]["entries"][0].update(time=7.5))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_bug9_a_session_id_path_parameter_is_redacted():
    u = f"{B}/cart;jsessionid=0123456789abcdef0123456789abcdef/items"
    h, _ = redact_har(har(get(u, 0, "<a href='/cart;jsessionid=0123456789abcdef0123456789abcdef'>c</a>")))
    assert "0123456789abcdef" not in json.dumps(h)
    assert "0123456789abcdef" not in safe_url(u)

"""QA's round-7 Codex addendum (woqsi/ops#57, N9-N14): re-redaction placeholders, recorded chains that aren't one
chain, GraphQL decimals, literal keys with an index, ignored-cursor order, plus-encoded names. No Chrome."""

import copy
import json
import os
from urllib.parse import quote

from helpers import entry, har
from test_pass_rule import B, J, at, diff, get
from test_round1_regressions import xhr
from test_round7_regressions import tape_dir

from trumanflow.record import redact_into
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import body_values, field_name, query_values


def post(path, s, body='{"n":1}'):
    return at(entry("POST", B + path, post=body, post_mime="application/json", rtype="Fetch", body="{}",
                    mime="application/json"), s)


# ---- N9: a second pass never reuses a placeholder --------------------------------------------------------------------
def test_n9_re_redacting_with_a_new_redact_field_keeps_two_writes_apart(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), xhr("/session?token=west", 3), post("/orders?dest=west", 6),
                                         post("/orders?dest=east", 9)))
    h = json.load(open(os.path.join(folder, "tape.har")))
    meta = {}
    h2 = redact_into(copy.deepcopy(h), meta, redact=True, key_file=key, redact_fields=("dest",))
    urls = [e["request"]["url"] for e in h2["log"]["entries"] if "/orders" in e["request"]["url"]]
    assert len(set(urls)) == 2, urls
    t = Tape(h2, key=bytes.fromhex(open(key).read().strip()))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/session?token=west", resource_type="XHR")
    t.match("POST", f"{B}/orders?dest=east", '{"n":1}', "application/json", "Fetch")
    assert "missed" in diff(t, fail_on=("missed",))["failed_on"]


# ---- N10: recorded chains that aren't one chain (#90 §3: a non-chain read made optional is a bug) --------------------
def _only_last(es, last):
    t = Tape(har(get(f"{B}/a", 0), *es))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", B + last, resource_type="XHR")
    return diff(t, fail_on=("missed",))


def test_n10_a_chain_that_changes_two_parameters_isnt_one_chain():
    es = [xhr(f"/api/s?q={q}&tab={t}", 3 + 0.2 * i) for i, (q, t) in enumerate([("a", "x"), ("ab", "x"), ("ab", "xy")])]
    assert len(_only_last(es, "/api/s?q=ab&tab=xy")["missed"]) == 2


def test_n10_reads_on_different_hidden_paths_are_not_one_chain():
    codes = ["Kq8Zx3Lm7Vb2", "Pq2Hd7Jk4Mn9", "Wz6Tr1Yc8Bn5"]
    raw = har(get(f"{B}/a", 0), *[xhr(f"/invite/{c}?q={q}", 3 + 0.2 * i) for i, (c, q) in
                                  enumerate(zip(codes, ["a", "ab", "abc"]))])
    h, _ = redact_har(raw)
    t = Tape(h)
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/invite/{codes[2]}?q=abc", resource_type="XHR")
    assert len(diff(t, fail_on=("missed",))["missed"]) == 2


def test_n10_an_identical_retry_is_not_a_third_member():
    es = [xhr(f"/item?id={v}", 3 + i) for i, v in enumerate(["1", "1", "12"])]
    d = _only_last(es, "/item?id=12")
    assert d["missed"] and d["missed"][0]["url"].endswith("id=1")


def test_n10_a_real_typing_chain_still_folds():
    es = [xhr(f"/api/s?q={v}", 3 + 0.2 * i) for i, v in enumerate(["l", "la", "lap", "laptop"])]
    assert _only_last(es, "/api/s?q=laptop")["missed"] == []


# ---- N11-N12: exact GraphQL decimals; a literal key with an index ----------------------------------------------------
def test_n11_graphql_variables_compare_exact_decimals():
    def u(d):
        return f"{B}/graphql?variables=" + quote('{"amount":1.000000000000000000000000000' + d + '}')
    assert query_values(u("1")) != query_values(u("2"))


def test_n12_a_literal_key_with_an_index_is_its_own_field():
    assert field_name('["quantity[1]"]') != field_name('["quantity[2]"]')
    assert field_name("items[3].sku") == "items[].sku"
    a = {field_name(p) for p in body_values(J({"quantity[1]": 1}), "application/json")}
    b = {field_name(p) for p in body_values(J({"quantity[2]": 1}), "application/json")}
    assert a != b


# ---- N13: ignored cursors keep recorded order ------------------------------------------------------------------------
def test_n13_ignored_cursor_polls_are_served_in_recorded_order(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), xhr("/poll?since=1000", 3, '{"page":1}'),
                                         xhr("/poll?since=10000", 6, '{"page":2}')))
    t = Tape.load(folder, key_file=key, ignore_params=("since",))
    t.match("GET", f"{B}/a", resource_type="Document")
    bodies = [t.match("GET", f"{B}/poll?since={v}", resource_type="XHR").body for v in (5, 6)]
    assert bodies == [b'{"page":1}', b'{"page":2}']


# ---- N14: a plus-encoded parameter name ------------------------------------------------------------------------------
def test_n14_a_plus_encoded_parameter_name_is_hidden_in_links():
    page = "<a href='/suggest?user+name=Testville&amp;p=2'>n</a>"
    h, _ = redact_har(har(get(f"{B}/suggest?user+name=Testville", 0, page)))
    assert "Testville" not in json.dumps(h)

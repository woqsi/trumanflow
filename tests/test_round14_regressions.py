"""QA round 14 (woqsi/ops#57): a nested name resolves to its parents for the credential and personal rules, however
it's spelled (`values.name_parts`), at every place those rules are decided. No Chrome."""

import json
from urllib.parse import quote

import pytest
from helpers import entry, har
from test_pass_rule import B, J, at, get
from test_round1_regressions import xhr

from trumanflow.redact import Redactor, credential_name, redact_har, secret_key_name
from trumanflow.scan import scan_har
from trumanflow.values import name_parts, secret_field

SECRET = "Zq7Hunter2abcXy"  # made up

SPELLINGS = ["password.new", "user.password", "password[new]", "user[password]", "user[password][]", "password[0]",
             "password[]", "user.password[0]", "data[0].password", "a.b[password].new[1]", "reg[plainPassword][first]",
             "token.value", "client_secret.current", 'user["password"]', "user%5Bpassword%5D", "user%255Bpassword%255D",
             "user%2Epassword"]


@pytest.mark.parametrize("name", SPELLINGS)
def test_name_parts_reach_the_credential_in_every_spelling(name):
    r = Redactor()
    assert r.secret_field(name), name_parts(name)


@pytest.mark.parametrize("name", SPELLINGS)
def test_a_nested_credential_in_a_query_is_hidden(name):
    h, _ = redact_har(har(get(f"{B}/a", 0), xhr(f"/q?{quote(name, safe='%')}={SECRET}", 2)))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("name", ["password.new", "user.password", "password[new]", "reg[plainPassword][first]"])
def test_a_nested_credential_in_a_form_and_its_echo_is_hidden(name):
    post = at(entry("POST", f"{B}/f", post=f"{quote(name)}={SECRET}&x=1", post_mime="application/x-www-form-urlencoded",
                    rtype="Document", body=f"<p>you chose {SECRET}</p>"), 1)
    h, _ = redact_har(har(post))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("body", [{"password": {"new": SECRET}}, {"user": {"password": {"attributes": {"plain": SECRET}}}},
                                  {"passwords": [{"label": "wifi", "value": SECRET}]}, {"token": {"value": SECRET}}])
def test_a_nested_credential_in_json_is_hidden_and_reported_by_scan(body):
    e = at(entry("POST", f"{B}/j", post=J(body), post_mime="application/json", rtype="Fetch", body="{}"), 1)
    assert any(f["kind"] in ("secret-named", "high-entropy") for f in scan_har(har(e)))
    h, _ = redact_har(har(e))
    assert SECRET not in json.dumps(h)


def test_a_nested_credential_in_a_response_is_hidden():
    h, _ = redact_har(har(get(f"{B}/me", 0, json.dumps({"auth": {"token": {"value": SECRET}}}), "Fetch",
                              "application/json")))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("name", ["user.name", "name[first]", "email[0]", "contact.email", "user%5Bemail%5D"])
def test_a_nested_personal_name_is_personal(name):
    assert Redactor().personal_field(name)


@pytest.mark.parametrize("name", ["items[0].sku", "sort.key", "page[size]", "author.slug", "filter[status]"])
def test_ordinary_nested_names_stay_ordinary(name):
    r = Redactor()
    assert not r.secret_field(name) and not secret_key_name(name)


def test_the_hash_rule_reads_the_same_parts():
    assert secret_field("user.password") and secret_field("password[new]") and secret_field("user%5Bpassword%5D")


@pytest.mark.parametrize("name", ["password_reset.email", "pin.lat", "otp.channel", "auth.provider",
                                  "password_policy.min_length", "usage.tokens.prompt", "auth.kind", "a.b[password].type"])
def test_a_parent_counts_only_over_a_value_word(name):
    """r14 review R1/R3: a credential parent makes only a value-holding last part (`new`, `value`, `first` …) a
    credential, so `password_reset.email` is compared and `auth.provider=google` isn't replaced everywhere."""
    assert not Redactor().secret_field(name) and not secret_field(name) and not secret_key_name(name)


# ---- Review class check of 98d2292..8af63c8 ------------------------------------------------------------------------
@pytest.mark.parametrize("page", [
    '<script id="__NEXT_DATA__" type="application/json">{"props":{"session":{"password":{"new":"%s"}}}}</script>',
    "<script>var s={password:{new:'%s'}}</script>", "<script>form.password.new='%s';</script>",
    "<script>state['password']['new']='%s';</script>", """<div data-config='{"token":{"value":"%s"}}'></div>""",
    '<script type="application/ld+json">{"auth":{"token":{"value":"%s"}}}</script>'])
def test_nested_credentials_inside_html_and_js_are_hidden(page):
    h, _ = redact_har(har(get(f"{B}/a", 0, page % SECRET)))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("body", [{"password.new": SECRET}, {"credentials.value": SECRET}, {"token.value": SECRET}])
def test_a_dotted_literal_key_in_a_response_is_read_with_its_parents(body):
    h, _ = redact_har(har(get(f"{B}/me", 0, json.dumps(body), "Fetch", "application/json")))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("query", ['mutation { reset(password: {new: "%s"}) }',
                                   'mutation { reset(input: {password: {new: "%s"}}) }'])
def test_an_inline_nested_graphql_argument_is_hidden(query):
    e = at(entry("POST", f"{B}/graphql", post=J({"query": query % SECRET}), post_mime="application/json",
                 rtype="Fetch", body="{}"), 1)
    h, _ = redact_har(har(e))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("name", ["user:password", "user__password", "ctl00$Main$password", "user->password",
                                  "user［password］"])
def test_framework_separators_are_nesting(name):
    assert name_parts(name)[-1] == "password" and Redactor().secret_field(name)


@pytest.mark.parametrize("wire", ["user:notes", "user__notes", "vault$notes"])
def test_redact_field_reaches_through_framework_separators(wire):
    r = Redactor(redact_fields=("notes",))
    assert r.secret_field(wire)


def test_r1_a_non_credential_under_a_credential_word_is_still_compared():
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    rec = at(entry("POST", f"{B}/reset", post=J({"password_reset": {"email": "asha@example.test"}}),
                   post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), rec), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/reset", J({"password_reset": {"email": "mallory@example.test"}}), "application/json", "Fetch")
    assert "values" in diff(t, fail_on=("values",))["failed_on"]


def test_r2_scan_doesnt_flag_counts_or_kinds_under_credential_words():
    for body in ({"usage": {"tokens": {"prompt": 1234}}}, {"auth": {"kind": "sso"}}):
        assert not scan_har(har(get(f"{B}/x", 0, json.dumps(body), "Fetch", "application/json")))


def test_r3_an_ordinary_value_under_auth_isnt_replaced_everywhere():
    post = at(entry("POST", f"{B}/f", post="auth.provider=google&session.ttl=3600", rtype="Document", body="ok"), 1)
    h, _ = redact_har(har(post, get(f"{B}/next", 2, "<link href='https://fonts.googleapis.example/x'><p>3600</p>")))
    text = h["log"]["entries"][1]["response"]["content"]["text"]
    assert "fonts.googleapis.example" in text and "3600" in text


# ---- QA round 14, leads (r14_42–48), each as a class --------------------------------------------------
@pytest.mark.parametrize("name", ["access-key", "private-key", "Access Key", "api key", "secret-key", "card-number",
                                  "client-secret", "refresh-token"])
def test_a_two_word_credential_name_in_any_spelling(name):
    assert credential_name(name) and secret_key_name(name)


@pytest.mark.parametrize("name", ["e-mail", "E Mail", "first-name", "phone-number", "date-of-birth"])
def test_a_personal_name_in_any_spelling(name):
    assert Redactor().personal_field(name)


@pytest.mark.parametrize("field,wire", [("user[notes]", "user[notes][0]"), ("user[notes]", "user[notes][first]"),
                                        ("user.notes", "user.notes.text"), ("variables.notes", "variables.notes")])
def test_redact_field_covers_what_is_under_it(field, wire):
    from trumanflow.values import field_arg
    assert Redactor(redact_fields=(field_arg(field),)).secret_field(wire)


@pytest.mark.parametrize("field,body", [("notes", {"notes": SECRET}), ("user.notes", {"user": {"notes": [SECRET]}})])
def test_redact_field_hides_a_response_only_field(field, body):
    h, _ = redact_har(har(get(f"{B}/me", 0, json.dumps(body), "Fetch", "application/json")), redact_fields=(field,))
    assert SECRET not in json.dumps(h)


def test_redact_field_on_graphql_get_variables():
    from urllib.parse import quote
    url = f"{B}/graphql?operationName=Q&variables=" + quote(json.dumps({"notes": SECRET}))
    h, _ = redact_har(har(get(url, 0, "{}", "Fetch", "application/json")), redact_fields=("variables.notes",))
    assert SECRET not in json.dumps(h)


def test_keep_and_ignore_take_the_wire_form_of_a_bracketed_name():
    from trumanflow.values import field_arg, wire_forms
    assert Redactor(keep_fields=(field_arg("user[notes]"),)).keep_field("user[notes]")
    assert "user[notes]" in wire_forms([field_arg("user[notes]")])


def test_a_hidden_value_holding_a_slash_spans_path_segments():
    from trumanflow.tape import _absorb
    assert list(_absorb(["", "files", "Abc", "Def", "view"], ["", "files", "tfredacted-token-1", "view"])) == \
        [["", "files", "Abc/Def", "view"]]
    assert not list(_absorb(["", "files", "Abc", "Def", "edit"], ["", "files", "tfredacted-token-1", "view"]))
    assert not list(_absorb(["", "files", "Abc", "Def", "view"], ["", "files", "plain", "view"]))
    two = list(_absorb(["", "x", "a", "b", "c"], ["", "x", "tfredacted-token-1", "tfredacted-token-2"]))
    assert ["", "x", "a/b", "c"] in two and ["", "x", "a", "b/c"] in two  # the hashes pick (Review D)


@pytest.mark.parametrize("given", ["user.notes", "user[notes]", "user%5Bnotes%5D", "user\uff3bnotes\uff3d"])
@pytest.mark.parametrize("wire", ["user[notes]", "user.notes"])
def test_keep_and_ignore_read_any_spelling_of_a_nested_name(given, wire):
    """QA r14 (coordinator): --keep-field and --ignore-field read nesting the way redaction does."""
    from trumanflow.values import field_arg, ignored, wire_forms
    assert Redactor(keep_fields=(field_arg(given),)).keep_field(wire)
    assert ignored(wire, wire_forms({field_arg(given)}))


def test_a_literal_key_stays_exact_for_keep_and_ignore():
    from trumanflow.values import field_arg, ignored, wire_forms
    lit = field_arg("[shipping.zone]")
    assert not Redactor(keep_fields=(lit,)).keep_field("shipping.zone")
    assert not Redactor(keep_fields=(field_arg("shipping.zone"),)).keep_field('["shipping.zone"]')
    assert not ignored("shipping.zone", wire_forms({lit})) and ignored('["shipping.zone"]', wire_forms({lit}))
    assert not ignored("user[notes][0]", wire_forms({field_arg("user.notes")}))  # an index is its own field


# ---- Review of 8af63c8..7f067c8 ------------------------------------------------------------------------------
@pytest.mark.parametrize("q", ["secret%5Bkey%5D", "session.id", "Password__c", "API_Key__c", "tokens%5Baccess%5D",
                               "token.jwt", "credentials%5Bkey%5D", "password.hash", "api_key.id",
                               "card%5Bnumber%5D", "otp%5Bcode%5D", "user.password.attributes.plain"])
def test_a_value_directly_under_a_credential_is_hidden_with_its_echo(q):
    """Review A: the parent rule reaches every direct value that isn't descriptive, in query and form, echo included."""
    for e in (get(f"{B}/f?{q}={SECRET}", 0, "{}", "Fetch", "application/json"),
              at(entry("POST", f"{B}/f", post=f"{q}={SECRET}", rtype="Document", body="ok"), 0)):
        h, _ = redact_har(har(e, at(entry("GET", f"{B}/next", rtype="Document", body=f"<p>{SECRET}</p>"), 2)))
        assert SECRET not in json.dumps(h), q


def test_a_session_objects_state_isnt_replaced_across_the_page():
    """Review B: under `session` and `auth` only id-like values are credentials; a theme, plan or provider isn't."""
    page = ('<html class="dark"><script id="__NEXT_DATA__" type="application/json">{"props":{"session":{"id":"SECRET",'
            '"user":{"name":"Asha","plan":"premium"},"theme":"dark"}}}</script><a href="/plans/premium">Hello Asha</a>'
            '<script type="application/ld+json">{"auth":{"provider":"google"}}</script>'
            '<a href="https://accounts.google.example/">g</a></html>').replace("SECRET", SECRET)
    h, _ = redact_har(har(get(f"{B}/p", 0, page)))
    t = h["log"]["entries"][0]["response"]["content"]["text"]
    assert SECRET not in t
    assert all(x in t for x in ['class="dark"', "/plans/premium", "Hello Asha", "accounts.google.example"])


@pytest.mark.parametrize("name", ["use_rcode", "status_er_code", "map_ikey", "house_rcode"])
def test_only_the_real_split_makes_a_two_word_credential(name):
    assert not credential_name(name) and not secret_key_name(name)


@pytest.mark.parametrize("name", ["ui_banner", "wifi_band", "graph_one", "bypass_port", "the_mail"])
def test_only_the_real_split_makes_a_two_word_personal_name(name):
    assert not Redactor().personal_field(name)


@pytest.mark.parametrize("name", ["pass-word", "Pass Word", "passcode", "passphrase", "api.key", "api__key",
                                  "ａｐｉｋｅｙ"])
def test_more_two_word_credential_spellings(name):
    assert Redactor().secret_field(name)


@pytest.mark.parametrize("body", ['<input name="notes" value="%s">', "<div data-notes='%s'></div>",
                                  "<script>var s={notes:'%s'}</script>", "<script>s.notes='%s'</script>"])
def test_redact_field_hides_a_response_value_outside_json(body):
    h, _ = redact_har(har(get(f"{B}/r", 0, body % SECRET)), redact_fields=("notes",))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("flat", ["user__token", "user:token", "user$token", "user->token"])
def test_keep_doesnt_reach_a_flat_key_spelled_like_the_nested_one(flat):
    """Review I: `--keep-field user.token` keeps only the nested field."""
    from trumanflow.values import field_arg
    assert not Redactor(keep_fields=(field_arg("user.token"),)).keep_field(flat)


def _slash_tape(tmp_path, *paths):
    from trumanflow.record import redact_into
    from trumanflow.tape import Tape
    toks = {"T1": "Abc12x/Def34yQ", "T2": "Ghi56zJkl78wR"}
    login = at(entry("POST", f"{B}/login", post="x=1", rtype="Fetch", body=json.dumps({"token": toks["T1"],
               "refresh_token": toks["T2"]}), mime="application/json"), 1)
    es = [at(entry("POST", f"{B}{p.format(**toks)}", rtype="Fetch", body='{"ok":1}', mime="application/json"), 2 + i)
          for i, p in enumerate(paths)]
    h = redact_into(har(login, *es), {}, redact=True, key_file=str(tmp_path / "k"))
    return Tape(h, ".", key=bytes.fromhex(open(tmp_path / "k").read().strip())), toks


def test_d_of_two_hidden_segments_the_hashes_pick_the_split(tmp_path):
    from test_pass_rule import diff
    t, toks = _slash_tape(tmp_path, "/pair/{T1}/{T2}")
    t.match("POST", f"{B}/login", "x=1", "application/x-www-form-urlencoded", "Fetch")
    t.match("POST", f"{B}/pair/{toks['T1']}/{toks['T2']}", None, None, "Fetch")
    assert not diff(t, fail_on=("values", "off-script"))["failed_on"]


def test_e_an_unrecorded_deeper_route_stays_off_script(tmp_path):
    from test_pass_rule import diff
    t, toks = _slash_tape(tmp_path, "/files/{T1}/view")
    t.match("POST", f"{B}/login", "x=1", "application/x-www-form-urlencoded", "Fetch")
    t.match("POST", f"{B}/files/a/b/c/d/view", None, None, "Fetch")
    assert "off-script" in diff(t, fail_on=("off-script",))["failed_on"]


@pytest.mark.parametrize("body,mime", [("<r><password>%s</password></r>", "application/xml"),
                                       ("<s:Body><ns:ApiKey>%s</ns:ApiKey></s:Body>", "text/xml"),
                                       ('<textarea name="password">%s</textarea>', "text/html")])
def test_a_secret_named_xml_element_or_textarea_is_hidden(body, mime):
    h, _ = redact_har(har(get(f"{B}/r", 0, body % SECRET, "Fetch", mime)))
    assert SECRET not in json.dumps(h)


# ---- Review class check of 7f067c8..f4422b3 ------------------------------------------------------------------------
@pytest.mark.parametrize("rec,agent", [
    ({"password_change": {"user_id": "user-1001", "new_password": "sunflowers"}},
     {"password_change": {"user_id": "user-9999", "new_password": "sunflowers"}}),
    ({"pin": {"board_id": "b-1001"}}, {"pin": {"board_id": "b-9999"}}),
    ({"otp": {"destination": "+15550001111"}}, {"otp": {"destination": "+15550009999"}}),
    ({"password": {"data": {"amount": "120.00"}}}, {"password": {"data": {"amount": "999.00"}}}),
    ({"items": [{"pin": {"sku": "SKU-1001"}}]}, {"items": [{"pin": {"sku": "SKU-9999"}}]})])
def test_a_field_under_a_short_secret_parent_is_still_compared(rec, agent):
    """Review 1 (serious): the compare-skip reads only the secret's own name or a value-holding leaf (`new`, `first`,
    `value`, `confirm` …), so an id, amount or destination under a password/pin/otp parent diverges when changed."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/w", post=J(rec), post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/w", J(agent), "application/json", "Fetch")
    assert "values" in diff(t, fail_on=("values",))["failed_on"]


@pytest.mark.parametrize("name", ["password.new", "password[first]", "reg[plainPassword][second]", "pin.value",
                                  "user.password.attributes.plain", "otp.code"])
def test_the_compare_skip_still_holds_for_a_value_under_a_secret(name):
    assert secret_field(name)


def test_a_cards_descriptive_fields_arent_replaced_across_the_tape():
    """Review 2: Stripe `card[exp_year]` and `card[brand]` stay readable; `card[number]` and `card[cvc]` are hidden."""
    post = at(entry("POST", f"{B}/pay", post=f"card[number]={SECRET}&card[exp_year]=2030&card[brand]=visa",
                    rtype="Fetch", body="{}"), 1)
    page = "<script>var cfg={year:2030}</script><img src='/img/visa.png'>"
    nxt = at(entry("GET", f"{B}/n", rtype="Document", body=page), 2)
    h, _ = redact_har(har(post, nxt))
    t = h["log"]["entries"][1]["response"]["content"]["text"]
    assert SECRET not in json.dumps(h) and "year:2030" in t and "/img/visa.png" in t


def test_a_custom_html_element_named_like_a_credential_isnt_read_as_xml():
    """Review 3: `<auth-button>Sign in</auth-button>` is HTML; its label isn't replaced across the tape."""
    h, _ = redact_har(har(get(f"{B}/p", 0, "<auth-button>Sign in now</auth-button><p>Sign in now</p>")))
    assert "Sign in now" in h["log"]["entries"][0]["response"]["content"]["text"]


@pytest.mark.parametrize("js", ["<script>var c={api: {key: '%s'}}</script>", "<script>cfg.api.key = '%s'</script>",
                                "<script>var c={access: {key: '%s'}}</script>"])
def test_a_two_word_name_split_across_js_nesting_is_hidden(js):
    h, _ = redact_har(har(get(f"{B}/p", 0, js % SECRET)))
    assert SECRET not in json.dumps(h)


# ---- Review check of f4422b3..5df71c6 ------------------------------------------------------------------------------
@pytest.mark.parametrize("rec,agent", [
    ({"user": {"otp_required_for_login": "1"}}, {"user": {"otp_required_for_login": "0"}}),
    ({"post": {"pin_to_top": "no"}}, {"post": {"pin_to_top": "yes"}}),
    ({"password_reset_user_id": "user-1001"}, {"password_reset_user_id": "user-9999"}),
    ({"passwordResetEmail": "a@x.test"}, {"passwordResetEmail": "evil@y.test"}),
    ({"otp_destination": "+15550001111"}, {"otp_destination": "+15550009999"}),
    ({"shipping_pin_code": "110001"}, {"shipping_pin_code": "990099"}),
    ({"password_policy": {"value": "strong"}}, {"password_policy": {"value": "none"}}),
    ({"otp_settings": {"value": "required"}}, {"otp_settings": {"value": "off"}}),
    ({"otp": {"verify": True}}, {"otp": {"verify": False}}),
    ({"password_change": {"confirm": False}}, {"password_change": {"confirm": True}})])
def test_a_name_that_only_mentions_a_secret_is_compared(rec, agent):
    """Review (serious): the compare-skip reads a name by its head word, and a true/false is always compared."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/w", post=J(rec), post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/w", J(agent), "application/json", "Fetch")
    assert "values" in diff(t, fail_on=("values",))["failed_on"]


@pytest.mark.parametrize("name", ["user[password_confirmation]", "password1", "new_password2", "passwordNew", "otp_code",
                                  "ctl00$Main$txtPassword", "variables.input.password", "card[cvc]", "pin"])
def test_typed_secrets_by_their_head_word_are_still_skipped(name):
    assert secret_field(name)


@pytest.mark.parametrize("mime", ["text/plain", "", "application/soap"])
def test_xml_without_a_prolog_or_xml_mime_is_read(mime):
    h, _ = redact_har(har(get(f"{B}/r", 0, f"<r><password>{SECRET}</password></r>", "Fetch", mime)))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("leaf", ["security_code", "verification_value", "securityCode", "cid", "encrypted_number"])
def test_a_cards_code_in_any_framework_spelling_is_hidden_with_its_echo(leaf):
    post = at(entry("POST", f"{B}/pay", post=f"card[{leaf}]={SECRET}", rtype="Fetch", body="{}"), 1)
    h, _ = redact_har(har(post, at(entry("GET", f"{B}/n", rtype="Document", body=f"<p>{SECRET}</p>"), 2)))
    assert SECRET not in json.dumps(h)


# ---- QA round 15 -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("post", ["cvv2=731", "card_cvc=731", "cardCvc=731", "cc_csc=731", "card%5Bcvc%5D=731",
                                  "card%5Bsecurity_code%5D=731", "pin=4729", "otp_code=472913"])
def test_a_short_card_code_pin_or_otp_is_hidden_with_its_echo(post):
    """QA r15_03 (serious): a credential-named value of 3+ digits is hidden however short, in the request and in its
    echo, and only as a whole number."""
    v = post.split("=")[1]
    p = at(entry("POST", f"{B}/v", post=post + "&remember=1", rtype="Fetch", body="{}"), 1)
    n = at(entry("GET", f"{B}/n", rtype="Document", body=f"<p>code {v} ok; order 1{v}5, price $7.31, 731px</p>"), 2)
    h, _ = redact_har(har(p, n))
    assert f"={v}" not in h["log"]["entries"][0]["request"]["postData"]["text"]
    t = h["log"]["entries"][1]["response"]["content"]["text"]
    assert f"code {v} " not in t and f"order 1{v}5" in t and "$7.31" in t and "731px" in t


def test_a_short_card_code_in_json_is_hidden():
    p = at(entry("POST", f"{B}/pay", post=J({"card": {"cvc": "731", "exp_year": "2030"}}),
                 post_mime="application/json", rtype="Fetch", body="{}"), 1)
    h, _ = redact_har(har(p))
    assert '"731"' not in h["log"]["entries"][0]["request"]["postData"]["text"]
    assert not Redactor().secret_field("card.exp_year")  # compared by keyed hash in its body, not a credential


def test_an_otp_isnt_replaced_inside_a_longer_number():
    """r15: a digit-only secret is replaced only as a whole number (it rewrote `14729135` to `1<placeholder>5`)."""
    p = at(entry("POST", f"{B}/v", post="otp_code=472913", rtype="Fetch", body="{}"), 1)
    n = at(entry("GET", f"{B}/n", rtype="Document", body="<p>order 14729135 and 472913</p>"), 2)
    h, _ = redact_har(har(p, n))
    t = h["log"]["entries"][1]["response"]["content"]["text"]
    assert "order 14729135" in t and " 472913<" not in t


@pytest.mark.parametrize("name,value", [("password_hint", "your first pet"), ("api_key_name", "ci-deploy"),
                                        ("session_timeout", "1800"), ("otp_enabled", "true"), ("pin_code_length", "6")])
def test_a_name_that_only_describes_a_secret_keeps_its_value(name, value):
    """QA r15_20: such a field isn't a credential, so its value stays in page text."""
    p = at(entry("POST", f"{B}/s", post=J({name: value}), post_mime="application/json", rtype="Fetch", body="{}"), 1)
    n = at(entry("GET", f"{B}/n", rtype="Document", body=f"<p>{value}</p>"), 2)
    h, _ = redact_har(har(p, n))
    assert value in h["log"]["entries"][1]["response"]["content"]["text"]


@pytest.mark.parametrize("name", ["password_reset_token", "api_key_value", "session_id", "csrf_token", "password_hash"])
def test_a_secret_named_by_its_head_is_still_a_credential(name):
    assert credential_name(name)


# ---- QA round 15, leads (r15_30–37) --------------------------------------------------------------------
def _write_diverges(rec_post, agent_body, mime="application/x-www-form-urlencoded"):
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/w", post=rec_post, post_mime=mime, rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/w", agent_body, mime, "Fetch")
    return "values" in diff(t, fail_on=("values",))["failed_on"]


@pytest.mark.parametrize("field", ["otp%5Bverify%5D", "password%5Bconfirm%5D", "require_otp"])
def test_a_form_true_false_under_a_secret_name_is_compared(field):
    assert _write_diverges(f"{field}=true&x=1", f"{field}=false&x=1")


@pytest.mark.parametrize("rec,agent", [({"shipping": {"pin_code": "110001"}}, {"shipping": {"pin_code": "560001"}}),
                                       ({"billing": {"pincode": "110001"}}, {"billing": {"pincode": "560001"}})])
def test_a_nested_postal_pin_code_is_compared(rec, agent):
    assert _write_diverges(J(rec), J(agent), "application/json")


@pytest.mark.parametrize("field,rec,agent", [("send_otp", "sms", "email"), ("require_pin", "no", "yes"),
                                             ("passwordless", "no", "yes"), ("otp_check", "strict", "none"),
                                             ("forgot_password", "requested", "cancelled")])
def test_a_setting_named_after_a_secret_is_compared(field, rec, agent):
    assert _write_diverges(J({field: rec}), J({field: agent}), "application/json")


@pytest.mark.parametrize("body,mime", [(json.dumps({"card": {"security_code": "7391"}}), "application/json"),
                                       (json.dumps({"credit_card": {"verification_value": "7391"}}), "application/json"),
                                       ('<form><input name="card[security_code]" value="7391"></form>', "text/html")])
def test_a_card_code_as_providers_spell_it_is_hidden_in_a_response(body, mime):
    h, _ = redact_har(har(get(f"{B}/c", 0, body, "Fetch", mime)))
    assert "7391" not in json.dumps(h)


@pytest.mark.parametrize("js", ["state['api']['key'] = '%s';", "var c = {\"access-key\": {value: \"%s\"}};"])
def test_single_quoted_brackets_and_hyphenated_keys_in_js(js):
    h, _ = redact_har(har(get(f"{B}/p", 0, "<script>" + js % SECRET + "</script>")))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("parent", ["password_input", "password_reset", "password_form", "otp_input"])
def test_a_value_word_under_a_ui_parent_is_hidden_with_its_echo(parent):
    p = at(entry("POST", f"{B}/acct", post=J({parent: {"new": SECRET}}), post_mime="application/json", rtype="Fetch",
                 body="{}"), 1)
    h, _ = redact_har(har(p, at(entry("GET", f"{B}/n", rtype="Document", body=f"<p>{SECRET}</p>"), 2)))
    assert SECRET not in json.dumps(h)


def test_a_password_in_xml_cdata_is_hidden():
    body = f"<?xml version='1.0'?><user><password><![CDATA[{SECRET}]]></password></user>"
    h, _ = redact_har(har(get(f"{B}/u.xml", 0, body, "Fetch", "application/xml")))
    assert SECRET not in json.dumps(h)


@pytest.mark.parametrize("page", ['<script id="__NEXT_DATA__" type="application/json">{"props":{"password":"%s"}}</script>',
                                  '<form><textarea name="password">%s</textarea></form>'])
def test_scan_reads_json_scripts_and_textareas(page):
    assert scan_har(har(get(f"{B}/p", 0, page % SECRET)))


# ---- Review class check of be9c3f8..ad3d6b4 -------------------------------------------------------------------------
@pytest.mark.parametrize("code", ["000", "100", "255", "400", "999", "123"])
def test_a_3_digit_card_code_never_rewrites_css_scripts_or_other_numbers(code):
    """Review (serious): a 3-digit code is hidden in its field, the page's visible text and JSON under a credential
    key, but not as a bare number in CSS, scripts, attributes, prices or other JSON numbers."""
    page = (f"<style>a{{color:#{code};width:{code}%;z-index:{code}}}</style><script>var n = {code};</script>"
            f'<p style="font-weight:{code}">code {code} accepted, ${code}.50, {code}px</p><img width="{code}">')
    p = at(entry("POST", f"{B}/pay", post=f"card%5Bcvc%5D={code}&amount={code}", rtype="Fetch", body="{}"), 1)
    n = at(entry("GET", f"{B}/n", rtype="Document", body=page), 2)
    r = at(entry("GET", f"{B}/api", rtype="Fetch", body=json.dumps({"status": int(code), "card": {"cvc": code}}),
                 mime="application/json"), 3)
    h, _ = redact_har(har(p, n, r))
    es = h["log"]["entries"]
    assert es[0]["request"]["postData"]["text"].startswith("card%5Bcvc%5D=tfredacted-")
    assert f"&amount={code}" in es[0]["request"]["postData"]["text"]
    t = es[1]["response"]["content"]["text"]
    assert f"code {code} accepted" not in t
    assert page.replace(f"code {code} accepted", "") == t.replace(t[t.index("code "):t.index(" accepted") + 9], "")
    j = json.loads(es[2]["response"]["content"]["text"])
    assert j["status"] == int(code) and j["card"]["cvc"] != code


@pytest.mark.parametrize("name,value", [("otpauth_url", "otpauth://totp/Shop:ann?secret=JBSWY3DPEHPK3PXQ"),
                                        ("password_reset_url", f"https://x.example/recover?token={SECRET}"),
                                        ("auth_link", f"https://x.example/magic/{SECRET}")])
def test_a_url_valued_credential_name_isnt_descriptive(name, value):
    """Review (serious): `url`, `uri` and `link` don't clear a credential name: the URL carries the secret."""
    h, _ = redact_har(har(get(f"{B}/r", 0, json.dumps({name: value}), "Fetch", "application/json")))
    t = json.dumps(h)
    assert "JBSWY3DPEHPK3PXQ" not in t and SECRET not in t


@pytest.mark.parametrize("post", ["security_code=731", "payment%5Bcc_cid%5D=731", "cvd=731", "ccv=731",
                                  "cvNumber=731", "encryptedSecurityCode=731"])
def test_more_card_code_spellings(post):
    p = at(entry("POST", f"{B}/pay", post=post + "&amount=25", rtype="Fetch", body="{}"), 1)
    h, _ = redact_har(har(p))
    assert "=731" not in h["log"]["entries"][0]["request"]["postData"]["text"]


# ---- #55 Option B: a skipped secret on a write is never a silent pass ----------------------------------------------
def _pw_tape(method="POST"):
    from trumanflow.tape import Tape
    e = at(entry(method, f"{B}/login", post=J({"user": "ann", "password": "hunter2-ok"}), post_mime="application/json",
                 rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match(method, f"{B}/login", J({"user": "ann", "password": "wrong-one"}), "application/json", "Fetch")
    return t


def test_a_skipped_secret_on_a_write_is_listed_and_failable():
    from test_pass_rule import diff
    d = diff(_pw_tape(), fail_on=("values",))
    assert d["secrets_not_compared"] == [{"agent_step": 2, "method": "POST", "url": f"{B}/login", "field": "password"}]
    assert not d["failed_on"]  # the CI recipe's kinds don't include it
    assert diff(_pw_tape(), fail_on=("secrets",))["failed_on"] == ["secrets"]
    assert "secrets" in diff(_pw_tape(), fail_on=("any",))["failed_on"]


def test_strict_fails_on_a_skipped_secret():
    from test_pass_rule import diff
    t = _pw_tape()
    t.strict = True
    assert "secrets" in diff(t, fail_on=("none",))["failed_on"]


def test_a_read_doesnt_count_as_a_skipped_secret_on_a_write():
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    t = Tape(har(get(f"{B}/a?pin=4729", 0)), ".")
    t.match("GET", f"{B}/a?pin=1111", resource_type="Document")
    assert diff(t, fail_on=("secrets",))["secrets_not_compared"] == []


def test_the_cli_says_so_on_the_last_line_and_stderr(tmp_path):
    import os
    import subprocess
    import sys
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(get(f"{B}/a", 0), at(entry("POST", f"{B}/login", post="user=ann&password=hunter2ok",
                                                                  rtype="Fetch", body="{}"), 2))))
    env = dict(os.environ, TRUMANFLOW_KEY_DIR=str(tmp_path / "keys"), PYTHONPATH="src")
    subprocess.run([sys.executable, "-m", "trumanflow", "redact", str(raw), str(tmp_path / "t")], env=env, check=True,
                   capture_output=True)
    agent = tmp_path / "agent.py"
    agent.write_text("import os, urllib.request as u\nb = os.environ['TRUMANFLOW_BASE_URL']\n"
                     "u.urlopen(b + '/a').read()\n"
                     "u.urlopen(u.Request(b + '/login', data=b'user=ann&password=other1', method='POST')).read()\n")
    for fail_on, rc in (("values", 0), ("secrets", 1)):
        cp = subprocess.run([sys.executable, "-m", "trumanflow", "run", str(tmp_path / "t"), "--mode", "http",
                             "--fail-on", fail_on, "--", sys.executable, str(agent)], env=env, capture_output=True,
                            text=True)
        assert cp.returncode == rc, cp.stdout + cp.stderr
        assert "1 secret field not compared (record or redact with --hash-secrets to compare them)" in \
            cp.stdout.strip().splitlines()[-1]
        assert ("1 secret field on a write step wasn't compared" in cp.stderr) == (fail_on == "values")


def test_a_password_marked_volatile_is_still_listed_as_a_secret():
    """Product Q1: the bundled tape's password carries a `_tfVolatile` mark from an older recording (it looked
    random). A typed secret wins over "generated", so it's listed under `secrets_not_compared` and counted."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/login", post="username=ann&password=Xq7k2mPz9Lr4", rtype="Document", body="ok"), 2)
    e["_tfVolatile"] = {"body": ["password"]}
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/login", "username=ann&password=other", "application/x-www-form-urlencoded", "Document")
    d = diff(t, fail_on=("secrets",))
    assert d["secrets_not_compared"] and d["failed_on"] == ["secrets"]
    assert {"field": "password", "reason": "secret"} in d["values_skipped"]


# ---- focused review check of ad3d6b4..2c72060 ----------------------------------------------------------------------
def test_the_xml_reader_is_linear_on_whitespace_runs():
    import time

    from trumanflow.redact import _XML_ELEMENT
    t0 = time.time()
    list(_XML_ELEMENT.finditer("<r><a>" + " " * 20000 + "<b>abcd</b></a></r>"))
    assert time.time() - t0 < 0.5


@pytest.mark.parametrize("name", ["passwordconfirm", "passwordagain", "passwordconfirmation", "password_check",
                                  "billing[pin]", "billing[card_pin]", "delivery.pin"])
def test_typed_secrets_stay_unhashed_without_hash_secrets(name):
    """AC 30: these are typed secrets, not hashed or compared without --hash-secrets."""
    assert secret_field(name)


@pytest.mark.parametrize("url", ["/pay?card%5Bcvc%5D=731&x=2", "/pay?card.cvc=731", "/pay?user%5Bpin%5D=731",
                                 "/g?variables=%7B%22input%22%3A%7B%22cvc%22%3A%22731%22%7D%7D"])
def test_a_3_digit_code_in_a_url_query_is_hidden(url):
    h, _ = redact_har(har(get(f"{B}{url}", 0, "{}", "Fetch", "application/json")))
    assert "731" not in json.dumps(h)


# ---- Review check of Option B (2c72060): verdict and exit paths -----------------------------------------------------
def _xml_tape(rec_body):
    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/login", post=rec_body, post_mime="application/xml", rtype="Fetch", body="{}"), 2)
    return Tape(har(get(f"{B}/a", 0), e), ".")


def test_an_unparsed_write_body_is_compared_whole():
    """Review (older, a silent pass): an XML write body is compared as text when the tape holds no hidden value."""
    from test_pass_rule import diff
    t = _xml_tape("<l><qty>2</qty></l>")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/login", "<l><qty>9</qty></l>", "application/xml", "Fetch")
    assert "values" in diff(t, fail_on=("values",))["failed_on"]


def test_an_unparsed_write_body_with_hidden_values_is_listed():
    from test_pass_rule import diff
    t = _xml_tape("<l><password>tfredacted-field-1</password></l>")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/login", "<l><password>bad</password></l>", "application/xml", "Fetch")
    d = diff(t, fail_on=("secrets",))
    assert d["secrets_not_compared"][0]["field"] == "body" and d["failed_on"] == ["secrets"]


def test_a_secret_without_its_hash_is_listed():
    """Review: a typed secret skipped as `no-hash` (resealed with --hash-secrets after redaction) is listed too."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/login", post="password=tfredacted-field-1", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".", key=b"k" * 32, hash_secrets=True)
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/login", "password=wrong", "application/x-www-form-urlencoded", "Fetch")
    d = diff(t, fail_on=("secrets",))
    assert [x["field"] for x in d["secrets_not_compared"]] == ["password"]


def test_strict_and_keyless_secrets_on_the_cli(tmp_path):
    import os
    import subprocess
    import sys
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(get(f"{B}/a", 0), at(entry("POST", f"{B}/login", post="user=ann&password=hunter2ok",
                                                                  rtype="Fetch", body="{}"), 2))))
    keys = tmp_path / "keys"
    env = dict(os.environ, TRUMANFLOW_KEY_DIR=str(keys), PYTHONPATH="src")
    subprocess.run([sys.executable, "-m", "trumanflow", "redact", str(raw), str(tmp_path / "t")], env=env, check=True,
                   capture_output=True)
    agent = tmp_path / "agent.py"
    agent.write_text("import os, urllib.request as u\nb = os.environ['TRUMANFLOW_BASE_URL']\n"
                     "u.urlopen(b + '/a').read()\n"
                     "u.urlopen(u.Request(b + '/login', data=b'user=ann&password=hunter2ok', method='POST')).read()\n")

    def run(*flags, e=env):
        return subprocess.run([sys.executable, "-m", "trumanflow", "run", str(tmp_path / "t"), "--mode", "http", *flags,
                               "--", sys.executable, str(agent)], env=e, capture_output=True, text=True)
    cp = run("--strict")
    assert cp.returncode == 1 and cp.stdout.strip().splitlines()[-1].startswith(
        "FAILED: diverged on secrets (--fail-on none, --strict)")
    cp = run("--fail-on", "secrets", e=dict(env, TRUMANFLOW_KEY_DIR=str(tmp_path / "nokeys")))
    assert cp.returncode == 2, cp.stdout + cp.stderr  # like --fail-on values: no verdict without the key


@pytest.mark.parametrize("pw", ["TIME", "482913", "Xk9mQ2vpL7aR4tZb", "123e4567-e89b-12d3-a456-426614174000"])
def test_a_typed_secret_is_never_marked_generated_at_record_time(tmp_path, pw):
    """QA r16_01: a numeric password that reads as a time near the request (or any other generated shape) isn't
    marked `_tfVolatile`; it stays a typed secret, listed under `secrets_not_compared` when it isn't compared."""
    import datetime as dt
    import time

    from test_pass_rule import diff

    from trumanflow.record import redact_into
    from trumanflow.tape import Tape
    pw = str(int(time.time())) if pw == "TIME" else pw
    now = dt.datetime.now(dt.timezone.utc)
    g = get(f"{B}/a", 0)
    g["startedDateTime"] = (now - dt.timedelta(seconds=2)).isoformat().replace("+00:00", "Z")
    e = entry("POST", f"{B}/login", post=f"username=ann&password={pw}", rtype="Document", body="ok")
    e["startedDateTime"] = now.isoformat().replace("+00:00", "Z")
    h = redact_into(har(g, e), {}, redact=True, key_file=str(tmp_path / "k"))
    assert "password" not in json.dumps(h["log"]["entries"][1].get("_tfVolatile") or {})
    t = Tape(h, ".", key=bytes.fromhex(open(tmp_path / "k").read().strip()))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/login", "username=ann&password=WrongPass9zz", "application/x-www-form-urlencoded", "Document")
    d = diff(t, fail_on=("missed", "off-script", "values"))
    assert [x["field"] for x in d["secrets_not_compared"]] == ["password"]


# ---- Review verdict check of 2c72060..b8322d7: a write body never passes uncompared ------------------------------
def _body_case(rec_post, rec_mime, agent_body, agent_mime, **tape_kw):
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/order", post=rec_post, post_mime=rec_mime, rtype="Fetch", body="{}"), 2)
    if rec_post is None:
        e["request"].pop("postData", None)
    t = Tape(har(get(f"{B}/a", 0), e), ".", **tape_kw)
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/order", agent_body, agent_mime, "Fetch")
    return diff(t, fail_on=("any",))


@pytest.mark.parametrize("agent_body,agent_mime", [('{"qty":999}', "application/json"),
                                                   ("qty=999", "application/x-www-form-urlencoded"), ("", ""),
                                                   ("<order><qty>999</qty></order>", "application/xml")])
def test_an_unparsed_recorded_body_is_compared_against_any_agent_body(agent_body, agent_mime):
    d = _body_case("<order><qty>2</qty></order>", "application/xml", agent_body, agent_mime)
    assert "values" in d["failed_on"]


def test_no_recorded_body_against_an_agent_text_body_diverges():
    assert "values" in _body_case(None, "", "<cancel reason='x'/>", "application/xml")["failed_on"]


def test_an_identical_unparsed_body_matches_whatever_the_line_endings():
    d = _body_case("<order>\r\n<qty>2</qty>\r\n</order>\r\n", "application/xml", "<order>\n<qty>2</qty>\n</order>",
                   "text/xml")
    assert not d["failed_on"]


def test_the_agent_body_isnt_kept_on_the_tape_between_calls():
    """Review race: the HTTP replay answers on threads, so a call's body is passed down, never stored on the tape."""
    from trumanflow.tape import Tape
    t = Tape(har(get(f"{B}/a", 0)), ".")
    t.match("POST", f"{B}/a", "<x/>", "application/xml", "Fetch")
    assert not any(k.startswith("_agent_body") for k in vars(t))


def test_a_volatile_password_on_a_hash_secrets_tape_is_listed():
    """Review 5: with --hash-secrets, a password an older recording marked volatile is still not `generated`."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/login", post="password=Xq7k2mPz9Lr4", rtype="Fetch", body="{}"), 2)
    e["_tfVolatile"] = {"body": ["password"]}
    t = Tape(har(get(f"{B}/a", 0), e), ".", key=b"k" * 32, hash_secrets=True)
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/login", "password=other", "application/x-www-form-urlencoded", "Fetch")
    d = diff(t, fail_on=("any",))
    assert {"field": "password", "reason": "generated"} not in d["values_skipped"] and d["failed_on"]


# ---- Review verdict check of b8322d7..cc738f4: multipart files, binary and unread bodies --------------------------
def _mp(*parts, boundary="xYz123"):
    out = []
    for name, value, filename in parts:
        disp = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename else "")
        out.append(f"--{boundary}\r\nContent-Disposition: {disp}\r\n\r\n{value}\r\n")
    return "".join(out) + f"--{boundary}--\r\n", f"multipart/form-data; boundary={boundary}"


def _mp_case(rec_parts, agent_parts, **kw):
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    rb, rm = _mp(*rec_parts)
    ab, am = _mp(*agent_parts, boundary="other999")
    e = at(entry("POST", f"{B}/w", post=rb, post_mime=rm, rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/w", ab, am, "Fetch")
    return diff(t, fail_on=("any",))


@pytest.mark.parametrize("rec,agent", [
    ([("to", "acct-7781", None)], [("to", "acct-9999", "x.txt")]),            # a field sent as a file
    ([("doc", "acct-7781,25.00", "pay.csv")], [("doc", "acct-9999,9900.00", "pay.csv")]),  # a changed file
    ([("doc", "acct-7781", "pay.csv")], [("doc", "acct-9999", None)])])        # a file sent as a field
def test_multipart_files_are_compared_by_contents(rec, agent):
    assert _mp_case(rec, agent)["failed_on"]


def test_an_identical_multipart_file_matches_with_another_boundary():
    parts = [("note", "hello", None), ("doc", "acct-7781,25.00", "pay.csv")]
    assert not _mp_case(parts, parts)["failed_on"]


def test_a_binary_recorded_body_isnt_compared_as_text():
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/up", post="AAEC//4KDcg", post_mime="application/octet-stream", rtype="Fetch", body="{}"), 2)
    e["request"]["postData"]["_encoding"] = "base64"
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/up", "", "application/octet-stream", "Fetch")
    d = diff(t, fail_on=("any",))
    assert not d["failed_on"] and {"field": "body", "reason": "binary"} in d["values_skipped"]


def test_a_body_chrome_couldnt_read_is_listed():
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/w", post=J({"amount": "25"}), post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/w", None, "application/json", "Fetch")
    assert {"field": "body", "reason": "not-read"} in diff(t)["values_skipped"]


def test_a_bom_doesnt_make_an_identical_body_differ():
    assert not _body_case("<o><q>2</q></o>", "application/xml", "﻿<o><q>2</q></o>", "application/xml")["failed_on"]


# ---- QA round 16: write verdicts -----------------------------------------------------------------------------------
def _json_write(rec, agent_text, method="POST", headers=None):
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    from trumanflow.values import effective_method
    e = at(entry("POST", f"{B}/api/transfer", post=J(rec), post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match(effective_method(method, headers or {}), f"{B}/api/transfer", agent_text, "application/json", "Fetch")
    return diff(t, fail_on=("missed", "off-script", "values"))


@pytest.mark.parametrize("agent", [{"amount": "25.00"}, {"recipient": "acct-0000", "amount": "25.00"}])
def test_a_write_field_the_agent_left_out_is_a_values_difference(agent):
    """QA r16_15 (#55 ruling): the README recipe fails on a transfer without its recipient; added fields stay `fields`."""
    d = _json_write({"to": "acct-7781", "amount": "25.00"}, J(agent))
    assert "values" in d["failed_on"] and "to" in d["value_differences"][0]["fields"]


def test_an_added_write_field_is_still_fields_only():
    d = _json_write({"to": "acct-7781"}, J({"to": "acct-7781", "memo": "hi"}))
    assert "values" not in d["failed_on"] and d["field_differences"]


def test_a_json_body_with_a_key_sent_twice_isnt_the_recording():
    d = _json_write({"to": "acct-7781", "amount": "25.00"}, '{"to":"acct-7781","amount":"99999.00","amount":"25.00"}')
    assert d["failed_on"]


@pytest.mark.parametrize("header", ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"])
def test_a_method_override_is_the_method_matched(header):
    d = _json_write({"to": "acct-7781"}, J({"to": "acct-7781"}), headers={header: "DELETE"})
    assert "off-script" in d["failed_on"]


def test_a_binary_write_body_is_listed_and_counted():
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/up", post="H4sIAAAAAAAA", post_mime="application/json", rtype="Fetch", body="{}"), 2)
    e["request"]["postData"]["_encoding"] = "base64"
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/up", "��", "application/json", "Fetch")
    d = diff(t)
    assert d["bodies_not_compared"] == [{"agent_step": 2, "method": "POST", "url": f"{B}/up", "reason": "binary"}]


# ---- Review verdict check of 517086d..c97ca42 -----------------------------------------------------------------------
@pytest.mark.parametrize("override", ["OPTIONS", "GET", "HEAD"])
def test_an_override_to_a_read_never_makes_a_write_a_non_step(override):
    """Review 1: only an override to another write (PUT, PATCH, DELETE) changes the method matched."""
    from trumanflow.values import effective_method
    assert effective_method("POST", {"X-HTTP-Method-Override": override}) == "POST"
    assert effective_method("POST", [{"name": "x-http-method", "value": "delete"}]) == "DELETE"


def test_a_recorded_body_with_a_duplicate_key_matches_the_identical_agent():
    """Review 2: read leniently, as before; only a key the recording sent once, sent twice, differs."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    body = '{"amount":"9","amount":"2","to":"acct-7781"}'
    e = at(entry("POST", f"{B}/t", post=body, post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", body, "application/json", "Fetch")
    assert not diff(t, fail_on=("any",))["failed_on"]


def test_an_ignored_or_generated_field_the_agent_omits_isnt_a_values_difference():
    """Review 4: --ignore-field and generated names cover an omitted field too."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    rec = {"to": "acct-7781", "note": "x", "nonce": "Q7a9Lm2Zx8"}
    e = at(entry("POST", f"{B}/t", post=J(rec), post_mime="application/json", rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".", ignore_fields=("note",))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", J({"to": "acct-7781"}), "application/json", "Fetch")
    assert "values" not in diff(t, fail_on=("values",))["failed_on"]


def test_an_unread_recorded_body_is_counted():
    """Review 5: a recorded write whose body Chrome couldn't give is counted under bodies_not_compared."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/ev", rtype="Fetch", body="{}"), 2)
    e["request"].pop("postData", None)
    e["_tfBodyUnread"] = True
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/ev", J({"ev": "click"}), "application/json", "Fetch")
    assert [b["reason"] for b in diff(t)["bodies_not_compared"]] == ["no-recorded-body"]


# ---- Review verdict check of c97ca42..a0c6c55 -----------------------------------------------------------------------
def test_strict_fail_on_values_fails_on_a_wrong_value():
    """Review 1: --strict makes a wrong value off-script (reason `values`); it still counts as `values`."""
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/t", post=J({"to": "acct-7781", "amount": "25.00"}), post_mime="application/json",
                 rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".", strict=True)
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", J({"to": "acct-7781", "amount": "26.00"}), "application/json", "Fetch")
    assert "values" in diff(t, fail_on=("values",))["failed_on"]


def test_a_redacted_body_that_sent_a_key_twice_matches_the_identical_agent(tmp_path):
    """Review 2: redaction writes a duplicated key once; the recorder's sealed `_tfDupKeys` mark keeps the identical
    agent a match, while an agent duplicating a key the recording sent once still differs."""
    from test_pass_rule import diff

    from trumanflow.record import redact_into
    from trumanflow.tape import Tape
    body = '{"to":"acct-7781","amount":"1","amount":"25.00"}'
    e = at(entry("POST", f"{B}/t", post=body, post_mime="application/json", rtype="Fetch", body="{}"), 2)
    h = redact_into(har(get(f"{B}/a", 0), e), {}, redact=True, key_file=str(tmp_path / "k"))
    t = Tape(h, ".", key=bytes.fromhex(open(tmp_path / "k").read().strip()))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", body, "application/json", "Fetch")
    assert not diff(t, fail_on=("values",))["failed_on"]


@pytest.mark.parametrize("rec,agent,ignore", [("to=a&tag=red&tag=blue", "to=a&tag=red", "tag"),
                                              ("to=a&tag=red&tag=blue", "to=a", "tag")])
def test_ignore_field_covers_an_omitted_repeat(rec, agent, ignore):
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/t", post=rec, rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".", ignore_fields=(ignore,))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", agent, "application/x-www-form-urlencoded", "Fetch")
    assert "values" not in diff(t, fail_on=("values",))["failed_on"]


# ---- QA round 17: omitted empty fields (#55, refined ruling) ------------------------------------------------------
def _omit(rec_body, agent_body, mime="application/json"):
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/t", post=rec_body, post_mime=mime, rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", agent_body, mime, "Fetch")
    return diff(t, fail_on=("missed", "off-script", "values"))


@pytest.mark.parametrize("empty", [None, "", [], {}])
def test_an_omitted_field_recorded_empty_doesnt_count(empty):
    assert not _omit(J({"to": "acct-7781", "memo": empty}), J({"to": "acct-7781"}))["failed_on"]


def test_an_omitted_nested_empty_field_doesnt_count():
    rec = {"to": "acct-7781", "opts": {"note": None, "tags": [], "extra": {}}}
    assert not _omit(J(rec), J({"to": "acct-7781", "opts": {}}))["failed_on"]
    assert not _omit(J(rec), J({"to": "acct-7781"}))["failed_on"]


def test_an_omitted_empty_form_value_doesnt_count():
    assert not _omit("to=acct-7781&memo=", "to=acct-7781", "application/x-www-form-urlencoded")["failed_on"]


@pytest.mark.parametrize("value", [0, False, "x", [1], {"a": 1}])
def test_an_omitted_field_with_a_value_still_counts(value):
    assert "values" in _omit(J({"to": "acct-7781", "memo": value}), J({"to": "acct-7781"}))["failed_on"]


# ---- Review class check of the omitted-empty rule (2bed359) -------------------------------------------------------
def test_an_omitted_empty_field_inside_an_array_element_doesnt_count():
    rec = {"to": "acct-7781", "items": [{"id": 1, "note": None}, {"id": 2, "note": "gift"}]}
    agent = {"to": "acct-7781", "items": [{"id": 1}, {"id": 2, "note": "gift"}]}
    assert not _omit(J(rec), J(agent))["failed_on"]


@pytest.mark.parametrize("rec,agent,ok", [("to=a&tag=&tag=x", "to=a&tag=x", True), ("to=a&tag=&tag=x", "to=a&tag=y", False),
                                          ("to=a&a%5B0%5D=&a%5B1%5D=y", "to=a&a%5B1%5D=y", True)])
def test_an_omitted_empty_repeat_shifts_the_rest(rec, agent, ok):
    d = _omit(rec, agent, "application/x-www-form-urlencoded")
    assert (not d["failed_on"]) == ok


@pytest.mark.parametrize("rec,agent,ok", [(["", "x"], ["x"], True), (["x", None], ["x"], True), (["", "x"], ["y"], False)])
def test_an_omitted_empty_element_of_a_json_array(rec, agent, ok):
    d = _omit(J({"to": "a", "tags": rec}), J({"to": "a", "tags": agent}))
    assert (not d["failed_on"]) == ok


def test_an_untouched_file_input_left_out_doesnt_count():
    b = "xB"
    rec = (f"--{b}\r\nContent-Disposition: form-data; name=\"to\"\r\n\r\nacct-7781\r\n"
           f"--{b}\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"\"\r\n\r\n\r\n--{b}--\r\n")
    agent = f"--{b}\r\nContent-Disposition: form-data; name=\"to\"\r\n\r\nacct-7781\r\n--{b}--\r\n"
    assert not _omit(rec, agent, f"multipart/form-data; boundary={b}")["failed_on"]


def test_strict_refuses_a_write_with_an_omitted_field():
    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/t", post=J({"to": "acct-7781", "amount": "25.00"}), post_mime="application/json",
                 rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".", strict=True)
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("POST", f"{B}/t", J({"to": "acct-7781"}), "application/json", "Fetch") is None or \
        t.calls[-1].entry is None


# ---- Review check of the empty-shift pairing (330c28a): within one array, parents kept ------------------------------
@pytest.mark.parametrize("rec,agent,ok", [
    ({"tx": [{"to": "A1", "amt": None}, {"to": "B2", "amt": "500"}]},
     {"tx": [{"to": "A1", "amt": "500"}, {"to": "B2"}]}, False),
    ({"rows": [{"amt": [None, "10"]}, {"amt": ["99"]}]}, {"rows": [{"amt": ["99"]}, {"amt": ["10"]}]}, False),
    ({"a": [{"b": [None, "p"]}, {"b": ["q", "r"]}]}, {"a": [{"b": ["q"]}, {"b": ["p", "r"]}]}, False),
    ({"x": [[None, "a"], ["b"]]}, {"x": [["b", "a"]]}, False),
    ({"a[0]": None, "a[1]": "x"}, {"a[0]": "x"}, False),
    ({"t": [None, {"a": 1, "b": 2}]}, {"t": [{"a": 1}]}, False),
    ({"tags": [None, "x", "y"]}, {"tags": ["y", "x"]}, False),
    ({"t": [None, {"a": 1}]}, {"t": [{"a": 1}]}, True),
    ({"rows": [{"amt": [None, "10"]}, {"amt": ["99"]}]}, {"rows": [{"amt": ["10"]}, {"amt": ["99"]}]}, True)])
def test_an_empty_element_left_out_lines_up_only_within_its_own_array(rec, agent, ok):
    d = _omit(J({"k": 1, **rec}), J({"k": 1, **agent}))
    assert (not d["failed_on"]) == ok


def test_explicit_form_indexes_never_shift():
    assert _omit("to=a&a%5B0%5D=&a%5B1%5D=x", "to=a&a%5B0%5D=x", "application/x-www-form-urlencoded")["failed_on"]


# ---- Review recheck (36091e5): JSON compared with empty values pruned on both sides --------------------------------
@pytest.mark.parametrize("rec,agent,ok", [
    ({"a": [None, {"b": ["x"]}]}, {"a": [{"b": ["x", "evil"]}]}, False),
    ({"rows": [None, {"to": "acct-1"}, {"to": "acct-2", "amount": "5"}]},
     {"rows": [{"to": "acct-1", "amount": "900"}, {"to": "acct-2", "amount": "5"}]}, False),
    ({"a": [None, {"b": [None, "x"]}]}, {"a": [{"b": ["x"]}]}, True),
    ({"m": [None, [None, "a"]]}, {"m": [["a"]]}, True),
    ({"coupon": None}, {"coupon": "FREE100"}, False),
    ({"memo": "x"}, {"memo": None}, False),
    ({"tags": [None, "x", None]}, {"tags": ["x", None]}, False),  # one null dropped, one kept: a known edge (handoff)
    ({"qty": [None, 5]}, {"qty": [5, None]}, False),
    ({"cc": []}, {"cc": ["evil@x.test"]}, False), ({"o": None}, {"o": {"evil": "x"}}, False),
    ({"o": {"a": None}}, {"o": "evil"}, False), ({"memo": None, "x": [None, 1]}, {"memo": None, "x": [None, 1]}, True),
    ({"tags": [1, "1"]}, {"tags": [1, "1", None]}, False), ({"opts": {"n": None, "t": []}}, {"opts": {}}, True)])
def test_json_with_empty_values_is_compared_with_them_pruned(rec, agent, ok):
    d = _omit(J({"k": 1, **rec}), J({"k": 1, **agent}))
    assert (not d["failed_on"]) == ok


def test_a_deep_or_colliding_body_with_empties_doesnt_crash():
    deep = '{"z":null,"a":' + "[" * 500 + "1" + "]" * 500 + "}"
    assert not _omit(deep, deep)["failed_on"]
    _omit('{"\u00e9":"x","e\u0301":null}', '{"\u00e9":"x"}')


def test_ignore_field_covers_a_value_where_the_recording_was_empty():
    from test_pass_rule import diff

    from trumanflow.tape import Tape
    e = at(entry("POST", f"{B}/t", post=J({"to": "acct-7781", "memo": None}), post_mime="application/json",
                 rtype="Fetch", body="{}"), 2)
    t = Tape(har(get(f"{B}/a", 0), e), ".", ignore_fields=("memo",))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/t", J({"to": "acct-7781", "memo": "x"}), "application/json", "Fetch")
    assert not diff(t, fail_on=("values",))["failed_on"]


def test_every_chrome_trumanflow_starts_uses_a_mock_keychain(monkeypatch, tmp_path):
    """Akhil, 10 Dec: a throwaway-profile Chrome never asks the OS keychain (a macOS dialog can hang a run), with or
    without the test environment."""
    import subprocess

    from trumanflow import chrome
    monkeypatch.delenv("TRUMANFLOW_TEST_CHROME", raising=False)
    seen = {}

    class Stop(Exception):
        pass

    def fake_popen(args, **kw):
        seen["args"] = args
        raise Stop
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(chrome, "find_chrome", lambda c=None: "/bin/echo")
    with pytest.raises(Stop):
        chrome.launch(str(tmp_path / "p"), 9, headless=True)
    assert "--use-mock-keychain" in seen["args"] and "--password-store=basic" in seen["args"]


# ---- #56 ruling: an extra empty array member is a different write -------------------------------------------------
@pytest.mark.parametrize("extra", [None, "", {}, {"id": None}])
def test_an_extra_empty_array_member_counts(extra):
    rec = {"to": "acct-7781", "items": [{"id": "a1"}]}
    assert "values" in _omit(J(rec), J({"to": "acct-7781", "items": [{"id": "a1"}, extra]}))["failed_on"]


@pytest.mark.parametrize("rec,agent", [('{"x":[[1]]}', '{"x":[[1],[]]}'), ('[{"to":"a"}]', '[{"to":"a"},null]'),
                                       ('{"cc":[]}', '{"cc":[null]}')])
def test_an_extra_empty_member_counts_in_nested_top_level_and_empty_arrays(rec, agent):
    assert "values" in _omit(rec, agent)["failed_on"]


def _cli_run(tmp_path, agent_src, *flags):
    import os
    import subprocess
    import sys
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(get(f"{B}/a", 0))))
    env = dict(os.environ, TRUMANFLOW_KEY_DIR=str(tmp_path / "keys"), PYTHONPATH="src")
    subprocess.run([sys.executable, "-m", "trumanflow", "redact", str(raw), str(tmp_path / "t")], env=env, check=True,
                   capture_output=True)
    agent = tmp_path / "agent.py"
    agent.write_text(agent_src)
    return subprocess.run([sys.executable, "-m", "trumanflow", "run", str(tmp_path / "t"), "--mode", "http", *flags,
                           "--", sys.executable, str(agent)], env=env, capture_output=True, text=True)


AGENT_OK = "import os, urllib.request as u\nu.urlopen(os.environ['TRUMANFLOW_BASE_URL'] + '/a').read()\n"


def test_a_failed_agent_after_a_full_match_says_so(tmp_path):
    cp = _cli_run(tmp_path, AGENT_OK + "raise SystemExit(7)\n")
    last = cp.stdout.strip().splitlines()[-1]
    assert cp.returncode == 2 and last.startswith("MATCHED") and "the agent exited with 7 (exit 2)" in last


def test_an_unwritable_report_shows_exit_2_on_the_last_line(tmp_path):
    cp = _cli_run(tmp_path, "pass\n", "--report", str(tmp_path / "no" / "such" / "dir" / "r.json"))
    last = cp.stdout.strip().splitlines()[-1]
    assert cp.returncode == 2 and "exit 2" in last and "exit 0" not in last


# ---- focused review check of dfb0c77 --------------------------------------------------------------------------------
@pytest.mark.parametrize("rec,agent,ok", [
    ({"a": [{"b": [None]}, {"b": ["p", {"k": "v", "e": None}]}]}, {"a": [{"b": ["p", {"k": "v", "e": None}]}]}, True),
    ({"a": [{"b": [{"k": None}]}, {"b": [{"k": "p"}, {"k": None}, {"k": "r"}]}]},
     {"a": [{"b": [{"k": "p"}, {"k": None}, {"k": "r"}]}]}, True),
    ({"a": [None, {"k": "v"}]}, {"a": [{"k": "v"}, {"zz": "EVIL"}]}, False),
    ({"a": [{"k": "v"}]}, {"a": [{"k": "v"}, {"zz": "EVIL"}]}, False)])
def test_past_end_with_a_shifted_parent_and_new_keys(rec, agent, ok):
    assert (not _omit(J(rec), J(agent))["failed_on"]) == ok

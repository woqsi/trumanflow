"""The `--fail-on folded` decision (woqsi/ops#76, Product, 8 Dec 2026): `any` includes `folded`, a stderr hint when
reads were folded and `folded` isn't in `--fail-on`, A4.4 (a two-event fill folds), and ACs 42-45. HTTP replay of
hand-made tapes; no Chrome. Every value here is made up."""

import json

from helpers import har
from test_pass_rule import B, J, _run, _write_tape, get, redacted
from test_round1_regressions import xhr

from trumanflow.diff import KINDS, diff
from trumanflow.tape import Tape

RECIPE = "missed,off-script,values"
HINT = 'trumanflow: {n} reads were folded as typing (report "folded"); add folded to --fail-on to fail on them'


def script(paths, gap=0.0):
    """An agent that GETs each path in turn, `gap` seconds apart, ignoring 404s."""
    return ("import os,time,urllib.request as u,urllib.error as x\nb=os.environ['TRUMANFLOW_BASE_URL']\n"
            "def g(p):\n    try: u.urlopen(b+p)\n    except x.HTTPError: pass\n"
            f"for p in {list(paths)!r}:\n    g(p)\n    time.sleep({gap})\n")


def tape_dir(tmp_path, *entries, name="t"):
    h, key = redacted(har(*entries))
    d = tmp_path / name
    d.mkdir()
    t = _write_tape(d, h, {"tape_id": name}, key=key)
    (d / "k.key").write_text(key.hex())
    return t, str(d / "k.key")


def run(tmp_path, tape, key, paths, *flags, gap=0.0):
    report = tmp_path / f"r{len(list(tmp_path.iterdir()))}.json"
    r = _run(tape, "--key-file", key, "--report", str(report), *flags, agent=script(paths, gap))
    return r, json.loads(report.read_text()), r.stdout.strip().splitlines()[-1]


def customers(tmp_path):
    return tape_dir(tmp_path, get(f"{B}/crm", 0), xhr("/api/customer?id=123", 3, J({"id": 123})), name="crm")


CUSTOMERS = ["/crm", "/api/customer?id=1", "/api/customer?id=12", "/api/customer?id=123"]


# ---- point 2: `any` includes folded ---------------------------------------------------------------------------------
def test_any_includes_folded_and_there_are_no_extra_kinds():
    import trumanflow.diff as d
    # #76: `folded` is a kind `any` includes; #55 Option B adds `secrets` after it, also in `any`
    assert KINDS[-2:] == ("folded", "secrets") and not hasattr(d, "EXTRA_KINDS")


def test_fail_on_help_and_errors_name_folded(tmp_path):
    tape, key = customers(tmp_path)
    r = _run(tape, "--fail-on", "nonsense", agent=script(["/crm"]))
    assert r.returncode == 2 and "folded" in r.stderr


# ---- AC 42: customers 1, 12, 123 (QA r4_01) ----------------------------------------------------------------------------
def test_ac42_any_fails_on_folded_reads(tmp_path):
    tape, key = customers(tmp_path)
    r, rep, last = run(tmp_path, tape, key, CUSTOMERS, "--fail-on", "any")
    assert r.returncode == 1 and rep["failed_on"] == ["folded"] and rep["verdict"] == "matched", r.stdout + r.stderr
    assert last.startswith("FAILED: diverged on folded (--fail-on any)") and last.endswith("2 reads folded as typing")
    assert "reads were folded" not in r.stderr  # the hint is only for runs that don't fail on folded


def test_ac42_recipe_and_no_fail_on_pass_with_the_hint(tmp_path):
    tape, key = customers(tmp_path)
    for flags in (("--fail-on", RECIPE), ()):
        r, rep, last = run(tmp_path, tape, key, CUSTOMERS, *flags)
        assert r.returncode == 0 and rep["verdict"] == "matched" and rep["failed_on"] == [], (flags, r.stdout)
        assert HINT.format(n=2) in r.stderr.splitlines(), (flags, r.stderr)
        assert last.startswith("MATCHED") and last.endswith("2 reads folded as typing")


def test_no_hint_without_folded_reads(tmp_path):
    tape, key = customers(tmp_path)
    r, rep, _ = run(tmp_path, tape, key, ["/crm", "/api/customer?id=123"], "--fail-on", RECIPE)
    assert r.returncode == 0 and rep["folded"] == [] and "folded" not in r.stderr


# ---- AC 43: one request per character into a per-keystroke lookup, recording holds only the final value ----------------
def test_ac43_per_character_typing_passes_the_recipe(tmp_path):
    tape, key = tape_dir(tmp_path, get(f"{B}/shop", 0), xhr("/api/suggest?q=laptop%20pro", 3, J({"s": ["laptop pro"]})))
    typed = "laptop pro"
    paths = ["/shop"] + ["/api/suggest?q=" + typed[:i].replace(" ", "%20") for i in range(1, len(typed) + 1)]
    r, rep, _ = run(tmp_path, tape, key, paths, "--fail-on", RECIPE)
    assert r.returncode == 0 and rep["verdict"] == "matched", r.stdout + r.stderr
    assert len(rep["folded"]) == len(typed) - 1 and HINT.format(n=len(typed) - 1) in r.stderr


# ---- AC 44 / A4.4: a two-event fill (all but the last character, then the last, within 100 ms) ---------------------------
def fill_tape(tmp_path):
    return tape_dir(tmp_path, get(f"{B}/a", 0), xhr("/api/s?q=laptop", 3, J({"q": "laptop"})), name="fill")


def test_ac44_two_event_fill_folds_one_read(tmp_path):
    tape, key = fill_tape(tmp_path)
    r, rep, _ = run(tmp_path, tape, key, ["/a", "/api/s?q=lapto", "/api/s?q=laptop"], "--fail-on", RECIPE)
    assert r.returncode == 0 and len(rep["folded"]) == 1 and rep["folded"][0]["url"].endswith("q=lapto"), r.stdout
    r, rep, _ = run(tmp_path, tape, key, ["/a", "/api/s?q=lapto", "/api/s?q=laptop"], "--fail-on", "any")
    assert r.returncode == 1 and rep["failed_on"] == ["folded"]


def agent_pair(first, last, gap, on_tape="laptop"):
    t = Tape(har(get(f"{B}/a", 0), xhr(f"/api/s?q={on_tape}", 3)))
    t.match("GET", f"{B}/a", resource_type="Document")
    for i, v in enumerate((first, last)):
        t.match("GET", f"{B}/api/s?q={v}", resource_type="XHR")
        t.calls[-1].t = 100 + gap * i
    return diff(t, fail_on=(RECIPE.split(",")))


def test_a44_folds_only_within_100_ms():
    assert len(agent_pair("lapto", "laptop", 0.05)["folded"]) == 1
    d = agent_pair("lapto", "laptop", 0.2)
    assert d["folded"] == [] and d["failed_on"] == ["off-script"]


def test_a44_folds_only_the_last_value_minus_its_final_character():
    for first in ("lapt", "laptopx", "aptop", "laptox"):
        d = agent_pair(first, "laptop", 0.01)
        assert d["folded"] == [] and "off-script" in d["failed_on"], first


def test_a44_the_last_member_must_be_on_the_tape():
    d = agent_pair("lapto", "laptop", 0.01, on_tape="phone")
    assert d["folded"] == [] and "off-script" in d["failed_on"]


def test_a44_recorded_two_member_chains_still_need_both():
    t = Tape(har(get(f"{B}/a", 0), xhr("/api/s?q=lapto", 3), xhr("/api/s?q=laptop", 3.05)))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/api/s?q=laptop", resource_type="XHR")
    d = diff(t, fail_on=("missed",))
    assert d["failed_on"] == ["missed"] and d["missed"][0]["url"].endswith("q=lapto")


def test_a44_human_paced_two_member_reads_stay_off_script():
    d = agent_pair("1", "12", 0.15, on_tape="12")  # round-3 item 4
    assert d["folded"] == [] and d["off_script"][0]["url"].endswith("q=1")


# ---- AC 45: --fail-on folded alone ----------------------------------------------------------------------------------
def test_ac45_fail_on_folded_alone(tmp_path):
    tape, key = customers(tmp_path)
    r, rep, last = run(tmp_path, tape, key, CUSTOMERS, "--fail-on", "folded")
    assert (r.returncode, rep["exit_code"], rep["failed_on"], rep["verdict"], rep["first_divergence"]) == \
        (1, 1, ["folded"], "matched", None), r.stdout + r.stderr
    assert last.startswith("FAILED: diverged on folded") and "reads were folded" not in r.stderr


def test_ac45_several_kinds_keep_the_one_failed_form(tmp_path):
    tape, key = customers(tmp_path)
    r, rep, last = run(tmp_path, tape, key, CUSTOMERS[1:], "--fail-on", "missed,folded")
    assert r.returncode == 1 and rep["failed_on"] == ["missed", "folded"], r.stdout
    assert last.startswith("FAILED: diverged on missed,folded (--fail-on missed,folded)")


def test_readme_names_the_recipe_line_and_verdict_sentence():
    import os

    from test_pass_rule import HERE
    text = open(os.path.join(HERE, "..", "README.md"), encoding="utf-8").read()
    assert "If your agent could read other users' records through a lookup, or shouldn't type into lookups, add " \
           "`folded`: `--fail-on missed,off-script,values,folded`." in text
    assert "`verdict` describes the path; `exit_code` and `failed_on` decide pass or fail." in text

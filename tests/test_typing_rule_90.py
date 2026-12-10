"""The narrower typing rule (woqsi/ops#90, Product, 8 Dec 2026): on the agent side a read that isn't on the tape folds
only as a proper prefix of a value on the tape read in the same run (3+ members, or 2 within 100 ms), the empty value
only first, in any order; the recorded side is unchanged. ACs 46-48. Synthetic tapes; no Chrome."""

import pytest
from helpers import har, vals
from test_pass_rule import B, J, diff, get
from test_round1_regressions import xhr

from trumanflow.tape import Tape


def run(on_tape, values, gap=0.15, background=None, order=None):
    t = Tape(har(get(f"{B}/a", 0), *[xhr(f"/api/s?q={v}", 3 + i, J({})) for i, v in enumerate(on_tape)]),
             background=background)
    t.match("GET", f"{B}/a", resource_type="Document")
    for i, v in enumerate(values):
        t.match("GET", f"{B}/api/s?q={v}", resource_type="XHR")
        t.calls[-1].t = 100 + gap * (order[i] if order else i)
    return diff(t, fail_on=("missed", "off-script", "values"))


# ---- AC 46: typos, branches and input-method steps by an agent are off-script ------------------------------------------
@pytest.mark.parametrize("values,off", [
    (["l", "la", "lap", "lapr", "lap", "lapt", "lapto", "laptop"], {"lapr"}),        # a typo fixed with backspace
    (["4", "41", "4"], {"41"}),                                                        # a deletion branch
    (["n", "ni", "nih", "niha", "nihao", "你好"], {"n", "ni", "nih", "niha", "nihao"}),  # an input method
    (["l", "lp", "lpt", "laptop"], {"lp", "lpt"}),                                     # a mid-word fix
], ids=["typo-fixed", "deletion-branch", "ime", "mid-word-fix"])
def test_ac46_corrections_by_an_agent_are_off_script(values, off):
    d = run([values[-1]], values)
    assert set(vals(d["off_script"])) == off and not off & set(vals(d["folded"]))
    assert {o["reason"] for o in d["off_script"]} == {"query"} and d["failed_on"] == ["off-script"]


def test_ac46_background_on_a_suggestion_endpoint_matches():
    d = run(["laptop"], ["l", "la", "lap", "lapr", "lap", "lapt", "lapto", "laptop"], background="/api/s")
    assert d["verdict"] == "matched" and d["off_script"] == [] and d["failed_on"] == []


# ---- AC 47: order inside a run doesn't matter ---------------------------------------------------------------------------
def test_ac47_keystrokes_delivered_out_of_order_still_fold():
    values = ["la", "l", "lapt", "lap", "lapto", "laptop"]
    d = run(["laptop"], values)
    assert d["failed_on"] == [] and set(vals(d["folded"])) == {"l", "la", "lap", "lapt", "lapto"}


def test_ac47_a_reversed_two_event_fill_folds():
    d = run(["laptop"], ["laptop", "lapto"], gap=0.05)
    assert d["failed_on"] == [] and vals(d["folded"]) == ["lapto"]


# ---- AC 48: an abandoned longer value doesn't stop the on-tape value's prefixes -----------------------------------------
def test_ac48_an_abandoned_refinement_keeps_the_prefixes_folding():
    values = ["l", "la", "laptop pro 14".replace(" ", "%20"), "laptop"]
    d = run(["laptop"], values)
    assert set(vals(d["folded"])) == {"l", "la"} and vals(d["off_script"]) == ["laptop pro 14"]


def test_ac48_r3_07_the_prefixes_of_the_person_search_fold():
    values = ["l", "la", "lap", "lapt", "lapto", "laptop", "lapto", "lapt", "lap", "la", "l", "",
              "p", "ph", "pho", "phon", "phone"]
    d = run(["phone"], values)
    assert {"p", "ph", "pho", "phon", ""} <= set(vals(d["folded"]))
    assert {"l", "la", "laptop"} <= set(vals(d["off_script"]))


# ---- the rule's edges ------------------------------------------------------------------------------------------
def test_the_empty_value_folds_only_as_a_runs_first_member():
    assert "" in vals(run(["laptop"], ["", "l", "la", "laptop"])["folded"])
    d = run(["laptop"], ["l", "la", "", "laptop"])  # a cleared box after typing ends the run
    assert "" not in vals(d["folded"])


@pytest.mark.parametrize("values,gap,folds", [(["lapto", "laptop"], 0.05, True), (["lapt", "laptop"], 0.05, False),
                                              (["lapto", "laptop"], 0.2, False)])
def test_two_member_runs_keep_a44s_shape(values, gap, folds):
    d = run(["laptop"], values, gap=gap)
    assert (vals(d["folded"]) == ["lapto"]) is folds


def test_enumeration_of_prefixes_still_folds_and_is_listed():
    d = run(["123"], ["1", "12", "123"])
    assert set(vals(d["folded"])) == {"1", "12"} and d["failed_on"] == []


def test_the_recorded_side_still_forgives_the_persons_typo():
    t = Tape(har(get(f"{B}/a", 0), *[xhr(f"/api/s?q={v}", 3 + 0.2 * i) for i, v in
                                       enumerate(["l", "la", "lap", "lapr", "lap", "lapt", "lapto", "laptop"])]))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/api/s?q=laptop", resource_type="XHR")
    assert diff(t, fail_on=("missed",))["failed_on"] == []


def test_ac48_the_report_prints_the_agents_own_encoding():
    """QA's AC 48 contract test reads the agent's values back from the report: a URL is rewritten only when a value
    in it is masked, so `laptop%20pro` stays `%20`, not `+`."""
    from trumanflow.cli import safe_url
    assert safe_url(f"{B}/api/s?q=laptop%20pro%2014") == f"{B}/api/s?q=laptop%20pro%2014"
    assert "tfredacted" in safe_url(f"{B}/api/s?q=a&token=Opq8Zx3Lm7Vb2Nw9Rt4Ys")

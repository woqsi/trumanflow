"""Contract amendment A6 (woqsi/ops#55, from QA's interim round-6 leads): the abandoned-branch limit per box over
the whole run (A6.1), A4.1 per member plus A5.2 (A6.2), composition runs of up to 12 characters (A6.3), and a
last-step replacement only from composable input into a composed script (A6.4). Synthetic tapes; no Chrome."""

import pytest
from helpers import har
from test_pass_rule import B, J, diff, get
from test_round1_regressions import xhr

from trumanflow.diff import _compose
from trumanflow.tape import Tape


def run_boxes(on_tape, reads):
    """on_tape: [(path, param, value)]; reads: [(path, param, value) or ("sleep", seconds)] made by the agent."""
    t = Tape(har(get(f"{B}/a", 0), *[xhr(f"{p}?{k}={v}", 3 + i, J({})) for i, (p, k, v) in enumerate(on_tape)]))
    t.match("GET", f"{B}/a", resource_type="Document")
    now = 100.0
    for r in reads:
        if r[0] == "sleep":
            now += r[1]
            continue
        p, k, v = r
        t.match("GET", f"{B}{p}?{k}={v}", resource_type="XHR")
        t.calls[-1].t = now
        now += 0.15
    return diff(t, fail_on=("missed", "off-script", "values"))


def vals_of(items):
    return {x["url"].rsplit("=", 1)[1] for x in items}


ACC = "/api/account"


# ---- A6.1: one abandoned branch per box, over the whole run -------------------------------------------------------
def test_a61_enumeration_split_across_chains_by_the_gap():
    reads = []
    for other in ("41", "42", "43"):
        reads += [(ACC, "id", "4"), (ACC, "id", other), (ACC, "id", "4"), ("sleep", 2.5)]
    d = run_boxes([(ACC, "id", "4")], reads)
    # #90: no branch allowance on the agent side any more: every other record is off-script
    assert d["folded"] == [] and {"41", "42", "43"} <= vals_of(d["off_script"])
    assert d["failed_on"] == ["off-script"]


def test_a61_boxes_are_separate_and_branches_are_off_script():
    reads = [(ACC, "id", "4"), (ACC, "id", "41"), (ACC, "id", "4"),
             ("/api/s", "q", "lap"), ("/api/s", "q", "lapx"), ("/api/s", "q", "lap"), ("/api/s", "q", "laptop")]
    d = run_boxes([(ACC, "id", "4"), ("/api/s", "q", "laptop")], reads)
    assert vals_of(d["folded"]) == {"lap"} and {"41", "lapx"} == vals_of(d["off_script"])


def test_a61_one_branch_in_the_run_is_off_script_now():
    d = run_boxes([(ACC, "id", "4")], [(ACC, "id", "4"), (ACC, "id", "41"), (ACC, "id", "4"), ("sleep", 2.5),
                                       (ACC, "id", "4")])
    assert d["folded"] == [] and vals_of(d["off_script"]) == {"41"}


# ---- A6.2: A4.1 per member stays ------------------------------------------------------------------------------------------
def test_a62_a_member_two_edits_away_is_off_script_even_as_the_only_branch():
    reads = [("/api/s", "q", v) for v in ("bos", "bosxy", "bos", "bost", "boston")]
    d = run_boxes([("/api/s", "q", "boston")], reads)
    assert "bosxy" in vals_of(d["off_script"])


# ---- A6.3: up to 12 composable characters per composition step -----------------------------------------------------------
@pytest.mark.parametrize("a,b,ok", [("とうきょう", "東京", True), ("zhonghuaminz", "中华民", True),
                                     ("zhonghuaminzu", "中华民", False), ("らっぷ", "ラップ", True),
                                     ("てすと", "ﾃｽﾄ", True), ("ㄱ", "기", True), ("김", "기미", True),
                                     ("さとみ", "さとこ", False), ("にほん", "日本", True)])
def test_a63_composition_steps(a, b, ok):
    assert _compose(a, b, 12) is ok


def test_a63_a_kana_conversion_by_an_agent_folds_only_prefixes():
    """#90: A6.3 stays on the recorded side. By an agent, only 東京 (a prefix of 東京都) folds; the kana and 東京と
    (と isn't 都) are off-script."""
    from urllib.parse import unquote
    vals = ["と", "とう", "とうき", "とうきょ", "とうきょう", "東京", "東京と", "東京都"]
    d = run_boxes([("/api/s", "q", "東京都")], [("/api/s", "q", v) for v in vals])
    assert {unquote(v) for v in vals_of(d["folded"])} == {"東京"}
    assert {unquote(v) for v in vals_of(d["off_script"])} == set(vals[:5]) | {"東京と"}


@pytest.mark.parametrize("word", ["zhonghuaminz", "zhonghuaminzu"])
def test_a63_pinyin_by_an_agent_is_off_script_at_any_length(word):
    vals = [word[:i] for i in range(1, len(word) + 1)] + ["中华民", "中华民z", "中华民族"]
    d = run_boxes([("/api/s", "q", "中华民族")], [("/api/s", "q", v) for v in vals])
    assert "off-script" in d["failed_on"] and len(d["folded"]) == 1  # 中华民, a prefix of 中华民族


# ---- A6.4: a last-step replacement turns composable input into the composed script ---------------------------------------
@pytest.mark.parametrize("a,b,ok", [("nihao", "你好", True), ("iphone kesu", "iphone ケース", True),
                                     ("watashiwagakuseidesu", "私は学生です", True), ("김", "박", False),
                                     ("山田", "田中", False), ("山田", "やまだ", False), ("bobby", "bobж", False),
                                     ("privet", "привет", False)])
def test_a64_last_step_conversions(a, b, ok):
    assert _compose(a, b, None) is ok


@pytest.mark.parametrize("vals,other", [(["ㄱ", "기", "김", "박"], "김"), (["や", "やま", "やまだ", "山田", "田中"], "山田"),
                                        (["や", "やま", "山", "山田", "やまだ"], "山田")])
def test_a64_replacing_a_finished_word_is_not_typing(vals, other):
    d = run_boxes([("/api/user", "q", vals[-1])], [("/api/user", "q", v) for v in vals])
    assert other not in vals_of(d["folded"]) and "off-script" in d["failed_on"]

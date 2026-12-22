"""The texts people read follow the writing rules in AGENTS.md."""

import json
import re
import runpy
from html import unescape
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = runpy.run_path(str(ROOT / "scripts/check_writing.py"))
PAGE_INTERNALS = re.compile(r"\b(?:mDNS|frames?|payload)\b", re.IGNORECASE)


def script_texts(name: str) -> dict[str, str]:
    """Return the English texts in a page's `T` table."""
    source = (ROOT / name).read_text()
    table = source[source.index("var T = {") : source.index("var t = T.en")]
    found = re.findall(r'(\w+):\s*("(?:[^"\\]|\\.)*")', table)
    return {f"{name}:{key}": json.loads(text) for key, text in found}


def setup_texts() -> dict[str, str]:
    """Return the setup page's texts without their markup."""
    texts = {}
    for key, value in json.loads((ROOT / "gateway/strings.json").read_text())["en"].items():
        for number, text in enumerate(value if isinstance(value, list) else [value]):
            plain = unescape(re.sub(r"<[^>]+>", "", text))
            texts[f"gateway/strings.json:{key}[{number}]"] = plain
    return texts


TEXTS = {
    **script_texts("companion/page.html"),
    **script_texts("companion/ui-off.html"),
    **setup_texts(),
}


def test_every_page_has_texts() -> None:
    """The readers above still find the texts of all three pages."""
    for name, least in (("companion/page.html", 60), ("companion/ui-off.html", 4)):
        assert len(script_texts(name)) >= least
    assert len(setup_texts()) >= 20


@pytest.mark.parametrize("where", TEXTS)
def test_text_reads_well(where: str) -> None:
    """Each text is short, plain and uses today's names."""
    assert CHECK["screen_problems"](TEXTS[where]) == [], TEXTS[where]
    assert not PAGE_INTERNALS.search(TEXTS[where]), TEXTS[where]


@pytest.mark.parametrize(
    "text",
    [
        "Waiting; try again.",
        "On: keeps a copy.",
        "The controller did not answer.",
        "Enter the device password.",
        "word " * 31,
        "One. Two. Three. Four. Five. Six.",
    ],
)
def test_the_check_catches(text: str) -> None:
    """A text that breaks a rule is reported."""
    assert CHECK["problems"](text)


def test_guides_are_read_as_people_see_them() -> None:
    """Code and developer sections don't count, and each paragraph keeps its line."""
    guide = "# Top\n\nRun `a; b`.\n\n```sh\nc; d\n```\n\n- One.\n- Two;\n  three.\n"
    assert CHECK["paragraphs"](guide + "\n## Development\n\nOld; text.\n") == [
        (1, "Top"),
        (3, "Run code."),
        (9, "One."),
        (10, "Two; three."),
    ]

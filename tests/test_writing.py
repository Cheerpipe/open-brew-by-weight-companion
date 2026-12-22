"""The texts people read follow the writing rules in AGENTS.md."""

import json
import re
from html import unescape
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAX_CHARACTERS = 250
MAX_SENTENCES = 5
MAX_WORDS = 30

PROBLEMS = {
    "semicolon": re.compile(r";"),
    "On:/Off: pattern": re.compile(r"\b(?:On|Off):"),
    "stiff negative": re.compile(r"\b(?:is|are|was|were|do|does|did|could|can|will) ?not\b"),
    "internal word": re.compile(r"\b(?:mDNS|softap|frames?|payload)\b", re.IGNORECASE),
    "old name": re.compile(r"\bdevice (?:password|name)\b", re.IGNORECASE),
}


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


def problems(text: str) -> list[str]:
    """Name every writing rule the text breaks."""
    sentences = [part for part in re.split(r"(?<=[.!?:])\s+", text) if part]
    found = [name for name, pattern in PROBLEMS.items() if pattern.search(text)]
    if len(text) > MAX_CHARACTERS:
        found.append("too long")
    if len(sentences) > MAX_SENTENCES:
        found.append("too many sentences")
    if any(len(sentence.split()) > MAX_WORDS for sentence in sentences):
        found.append("sentence too long")
    return found


def test_every_page_has_texts() -> None:
    """The readers above still find the texts of all three pages."""
    for name, least in (("companion/page.html", 60), ("companion/ui-off.html", 4)):
        assert len(script_texts(name)) >= least
    assert len(setup_texts()) >= 20


@pytest.mark.parametrize("where", TEXTS)
def test_text_reads_well(where: str) -> None:
    """Each text is short, plain and uses today's names."""
    assert problems(TEXTS[where]) == [], TEXTS[where]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("Waiting; try again.", "semicolon"),
        ("On: keeps a copy.", "On:/Off: pattern"),
        ("The controller did not answer.", "stiff negative"),
        ("Enter the device password.", "old name"),
        ("word " * 31, "sentence too long"),
        ("One. Two. Three. Four. Five. Six.", "too many sentences"),
    ],
)
def test_the_check_catches(text: str, problem: str) -> None:
    """A text that breaks a rule is reported."""
    assert problem in problems(text)

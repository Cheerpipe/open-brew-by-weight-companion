"""Shots and History pages that are sent again: a row the screen already holds unchanged goes as its
bare id, as the controller's own standing pages do (the firmware's docs/INTEGRATION_API.md, "History
live updates" and "Stats live updates"). A stand-in for the archive's copy holds the rows; `Browser`
puts each page together the way the Web UI does and refuses an id it cannot resolve.
"""

import asyncio
import contextlib
import json
from typing import TYPE_CHECKING, Any

import aiohttp
import pytest
from aiohttp import web
from test_relay import Idle

from companion import mux, pages
from companion.service import Companion

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Mapping
    from pathlib import Path

KINDS = ("stats", "history")
type Row = tuple[int, str, bool]


def row(kind: str, rid: int, *, rating: int = 0, only: bool = False) -> Row:
    """A row as the copy frames it: a shot of about 1 KB with its curve, or an activation."""
    marks = pages.marks(only, 1)
    if kind == "history":
        return rid, pages.history_row({"id": rid, "type": "shot", "rating": rating}, marks), only
    curve: dict[str, object] = {"wCg": list(range(rid, rid + 250))}
    return rid, pages.stats_row({"id": rid, "rating": rating, **curve}, marks), only


class Copy:
    """The archive's copy, newest row first, as the mux reads it."""

    def __init__(self, kind: str, rows: list[Row]) -> None:
        self.kind, self.rows = kind, rows
        self.current = True
        self.open = asyncio.Event()
        self.open.set()
        self.counters = {"served": 0, "fallbacks": 0}

    def serving(self) -> bool:
        return True

    async def ready(self, _store: str) -> bool:
        await self.open.wait()
        return self.current

    def whole(self, offset: int, limit: int, boot: object = 7) -> pages.Page:
        rows = self.rows[offset : offset + limit]
        return {
            "boot": boot,
            "epoch": 5,
            "good": len(self.rows),
            "total": len(self.rows),
            "offset": offset,
            "limit": limit,
            "hasMore": offset + len(rows) < len(self.rows),
            "rows": rows,
            "archive": {"generations": [], "holes": []} if any(only for *_, only in rows) else None,
        }

    async def page(
        self, _store: str, _query: Mapping[str, object], offset: int, limit: int, boot: object
    ) -> pages.Page:
        return self.whole(offset, limit, boot)

    async def header(
        self, window: object, preset: object, _epoch: int, _filters: object
    ) -> tuple[dict[str, object]]:
        return ({"window": window, "preset": preset},)


class Browser:
    """One screen, and the Web UI's model of its standing page."""

    def __init__(self, companion: Companion, kind: str) -> None:
        self.mux, self.kind = companion.screens.mux, kind
        self.screen = mux.Screen(self.mux, web.WebSocketResponse(), "192.168.1.9")
        self.screen.bound = True
        self.mux.screens.add(self.screen)
        self.held: list[Any] = []

    def op(self, **fields: object) -> None:
        self.mux._op(self.screen, {"op": self.kind, "on": True, **fields})

    @staticmethod
    def identity(whole: Any) -> tuple[int, bool]:
        """(id, archive only) of a whole row."""
        fields = whole if isinstance(whole, dict) else whole[-1]
        return (whole["id"] if isinstance(whole, dict) else whole[0]), "archiveOnly" in fields

    async def takes(self) -> tuple[list[dict[str, Any]], list[Any]]:
        """The frames sent since, and their rows as sent; the standing page is put together."""
        await asyncio.sleep(0.02)
        frames = [json.loads(text) for text in self.screen.queue]
        frames = [frame for frame in frames if frame.get("type") == self.kind]
        self.screen.queue.clear()
        sent = [item for frame in frames for item in frame[mux.ROWS[self.kind]]]
        known = {self.identity(whole): whole for whole in self.held}
        page = [known[item, False] if isinstance(item, int) else item for item in sent]
        if frames and frames[0]["request"] < 100:  # Fetches take the requests from 100 on.
            self.held = page
        return frames, sent


def whole_rows(copy: Copy, offset: int = 0, limit: int = 10) -> list[Any]:
    return [json.loads(text) for _, text, _ in copy.rows[offset : offset + limit]]


def whole_ids(sent: list[Any]) -> list[int]:
    """The ids of the rows sent whole."""
    return [Browser.identity(item)[0] for item in sent if not isinstance(item, int)]


class Setup:
    """A companion whose pages of one kind come from a `Copy`, and the ops it sent upstream."""

    def __init__(self, companion: Companion, copy: Copy) -> None:
        self.companion, self.copy = companion, copy
        self.upstream: list[Mapping[str, object]] = []
        self.mux = companion.screens.mux
        self.view = self.mux.views[copy.kind]

    def up(self, op: Mapping[str, object]) -> bool:
        self.upstream.append(op)
        return True

    def browser(self) -> Browser:
        return Browser(self.companion, self.copy.kind)

    async def opened(self, **fields: object) -> Browser:
        """A screen whose first page arrived: a snapshot of whole rows."""
        browser = self.browser()
        browser.op(**{"request": 1, "offset": 0, "limit": 10, **fields})
        frames, sent = await browser.takes()
        assert frames[0]["snapshot"] is True
        assert len(whole_ids(sent)) == len(sent) > 0
        return browser


@contextlib.asynccontextmanager
async def setup(
    data: Path, kind: str, monkeypatch: pytest.MonkeyPatch, rows: list[Row] | None = None
) -> AsyncIterator[Setup]:
    async with aiohttp.ClientSession() as http:
        companion = Companion("Kitchen server", data, http, Idle)
        copy = Copy(kind, rows or [row(kind, rid) for rid in range(20, 0, -1)])
        monkeypatch.setattr(companion, "archive", copy)
        made = Setup(companion, copy)
        monkeypatch.setattr(made.mux, "up", made.up)
        made.mux.home.apply({"snapshot": True, "boot": 7, "changes": {"presets.activeId": 1}})
        yield made


@pytest.mark.parametrize("kind", KINDS)
def test_a_new_record_costs_one_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """After a new record, and after a rating, only that row is whole; the page put together from
    the ids, and its tag, are the whole page's."""

    async def scenario() -> None:
        async with setup(tmp_path, kind, monkeypatch) as made:
            browser, copy = await made.opened(), made.copy
            for change, whole in ((row(kind, 21), 21), (row(kind, 18, rating=4), 18)):
                copy.rows = sorted(
                    [change, *(old for old in copy.rows if old[0] != change[0])], reverse=True
                )
                made.view.refresh()
                frames, sent = await browser.takes()
                assert whole_ids(sent) == [whole]
                assert len(sent) == 10
                assert [frame["snapshot"] for frame in frames] == [False], "one short frame"
                assert browser.held == whole_rows(copy)
                page = copy.whole(0, 10)
                _, tag = (
                    pages.history_frame(page, 1, snapshot=True)
                    if kind == "history"
                    else pages.stats_frames(
                        page, 1, 1, snapshot=True, header={"window": 10, "preset": 1}
                    )
                )
                assert frames[0]["tag"] == tag, "a later subscribe can name this page"

    asyncio.run(scenario())


@pytest.mark.parametrize("kind", KINDS)
def test_a_row_only_the_archive_holds_is_always_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Its id may name another record in another history, so it never stands for the row."""

    async def scenario() -> None:
        rows = [
            row(kind, 5),
            row(kind, 4),
            row(kind, 5, only=True),
            row(kind, 3, only=True),
        ]
        async with setup(tmp_path, kind, monkeypatch, rows) as made:
            browser = await made.opened()
            made.view.refresh()
            _, sent = await browser.takes()
            assert sent[:2] == [5, 4]
            assert whole_ids(sent) == [5, 3]
            assert browser.held == whole_rows(made.copy)
            # The controller let 4 go: now only the archive holds it, under the same id.
            made.copy.rows[1] = row(kind, 4, only=True)
            made.view.refresh()
            _, sent = await browser.takes()
            assert whole_ids(sent) == [4, 5, 3]

    asyncio.run(scenario())


def test_a_window_or_preset_change_sends_the_header_and_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        async with setup(tmp_path, "stats", monkeypatch) as made:
            browser = await made.opened()
            for fields, header in (
                ({"window": 50}, {"window": 50, "preset": 1}),
                ({"preset": 3}, {"window": 50, "preset": 3}),
            ):
                browser.op(**fields)
                frames, sent = await browser.takes()
                assert sent == list(range(20, 10, -1))
                assert [frame["snapshot"] for frame in frames] == [False]
                assert frames[0]["stats"] == header
                assert browser.held == whole_rows(made.copy)

    asyncio.run(scenario())


def test_a_window_change_before_the_first_page_gets_a_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The change supersedes the page still being built, so its own page is the screen's first."""

    async def scenario() -> None:
        async with setup(tmp_path, "stats", monkeypatch) as made:
            made.copy.open.clear()
            browser = made.browser()
            browser.op(request=1, offset=0, limit=10)
            browser.op(window=50)
            assert await browser.takes() == ([], [])
            made.copy.open.set()
            frames, sent = await browser.takes()
            assert [frame["snapshot"] for frame in frames] == [True, *[False] * (len(frames) - 1)]
            assert {frame["seq"] for frame in frames} == {1}, "one page"
            assert frames[0]["stats"]["window"] == 50
            assert sent == whole_rows(made.copy)

    asyncio.run(scenario())


@pytest.mark.parametrize("kind", KINDS)
def test_what_starts_again_starts_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """A resync, repeated or not, a new subscribe and a fallback to the controller each forget what
    the screen held."""

    async def scenario() -> None:
        async with setup(tmp_path, kind, monkeypatch) as made:
            browser, whole = await made.opened(), whole_rows(made.copy)
            for _ in range(2):  # The second one within 30 s also asks the controller.
                browser.mux._op(browser.screen, {"op": "resync"})
                frames, sent = await browser.takes()
                assert frames[0]["snapshot"] is True
                assert sent == whole
            assert made.upstream == [{"op": "resync"}], "its own pages never come from there"

            browser.op(request=2, offset=0, limit=10)
            frames, sent = await browser.takes()
            assert frames[0]["snapshot"] is True
            assert sent == whole

            browser.mux._op(browser.screen, {"op": kind, "on": False})
            assert not browser.screen.records[kind].held
            browser.op(request=3, offset=0, limit=10)
            _, sent = await browser.takes()
            assert sent == whole

            # The copy cannot catch up: the controller sends the page, and the next one of the
            # companion's is whole again.
            made.copy.current = False
            made.view.refresh()
            assert await browser.takes() == ([], [])
            assert made.upstream[-1]["op"] == kind
            assert not browser.screen.records[kind].held
            made.copy.current = True
            browser.op(request=4, offset=0, limit=10)
            frames, sent = await browser.takes()
            assert frames[0]["snapshot"] is True
            assert sent == whole

    asyncio.run(scenario())


@pytest.mark.parametrize("kind", KINDS)
def test_scrolls_and_exports_stay_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """A fetch carries whole rows, also those of the standing page, and changes nothing of what the
    next standing page leaves out."""

    async def scenario() -> None:
        async with setup(tmp_path, kind, monkeypatch) as made:
            browser = await made.opened()
            for request, offset, limit in ((100, 10, 10), (101, 0, 20)):
                browser.op(fetch=True, request=request, offset=offset, limit=limit)
                _, sent = await browser.takes()
                assert sent == whole_rows(made.copy, offset, limit)
            made.copy.rows.insert(0, row(kind, 21))
            made.view.refresh()
            _, sent = await browser.takes()
            assert whole_ids(sent) == [21]
            del made.copy.rows[0]  # The user deleted it: 11, only in the fetches, comes whole.
            made.view.refresh()
            _, sent = await browser.takes()
            assert whole_ids(sent) == [11]
            assert browser.held == whole_rows(made.copy)

    asyncio.run(scenario())


@pytest.mark.parametrize("kind", KINDS)
def test_each_screen_gets_ids_for_what_it_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    async def scenario() -> None:
        async with setup(tmp_path, kind, monkeypatch) as made:
            first, second = await made.opened(limit=5), await made.opened(offset=3, limit=5)
            made.copy.rows.insert(0, row(kind, 21))
            made.view.refresh()
            _, sent = await first.takes()
            assert whole_ids(sent) == [21]
            assert first.held == whole_rows(made.copy, 0, 5)
            _, sent = await second.takes()
            assert whole_ids(sent) == [18], "the row that moved into its page"
            assert second.held == whole_rows(made.copy, 3, 5)

    asyncio.run(scenario())

"""The relay: every screen's REST call reaches the controller signed and sealed.

A relay session needs no clock and nothing stored: a GET returns the
controller's challenge, a POST proves the pairing secret and both sides derive
Kr (signing) and Kb (sealing) from it. Each request then carries
`X-OBBW-Relay: <version> <q> <addr> <screen> <mac>`, its body and credential
headers sealed with AES-256-GCM under Kb: no password, session token or sign-in
body crosses the hop in the clear. Without a relay session, or with the
Web UI through the companion turned off (disabled), it refuses, and before
pairing nothing is relayed at all.
"""

import asyncio
import hmac
import ipaddress
import json
import os
import re
from typing import TYPE_CHECKING, Literal

import aiohttp
from cryptography.exceptions import InvalidTag
from yarl import URL

from . import crypto, log
from .store import offload

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .service import Companion

type Mode = Literal["passthrough", "ready", "disabled"]

PATH = "/api/v1/companion/relay"
INFO = "/api/v1/integration/info"
# Exactly what an older controller's info answers: only info has `authRequired`, so no other sealed
# answer can pass for it, and a device on the network cannot make a newer controller look older.
LEGACY_INFO = frozenset({"apiVersion", "name", "firmwareVersion", "authRequired"})
BOUND_ANSWERS = 1  # `relayFeatures` from which a controller binds answers (relay version 3).
PROTOCOL = 1
CTX_SESSION, CTX_PASSWORD, CTX_BODY = 0, 1, 2
COUNTER_MAX = 0xFFFFFFFF
CLIENT_ID = re.compile(r"[0-9a-f]{16,24}")
# The relay header's browser address when there is none: the placeholder the firmware's link
# protocol defines ("0.0.0.0"), a header value only and never an address anything binds to.
NO_ADDRESS = str(ipaddress.IPv4Address(0))
# What the controller reads from a browser's request; everything else stays here.
FORWARDED = (
    "Content-Type",
    "X-WebUI-Session",
    "X-WebUI-Activity",
    "X-Device-Password",
    "X-OTA-Transfer",
    "X-OTA-Offset",
    "X-OTA-Length",
    "X-OTA-Allow-Downgrade",
    "Content-Range",
)
# What the controller's API answers may carry to a browser. Nothing else passes, HTML above all.
API_TYPES = frozenset(
    {
        "application/json",
        "application/octet-stream",
        "application/x-tar",
        "text/csv",
        "text/plain",
    }
)
API_HEADERS = frozenset(
    {"cache-control", "content-disposition", "content-encoding", "content-type", "etag", "vary"}
)
# Sealed values stay out of the hop-by-hop set and of the browser's answer.
SEALED_RESPONSE_HEADER = "X-OBBW-Enc"
READ_LIMIT = 64 * 1024  # JSON answers are read whole: claims, commands and errors are small.
# Sealed answers remembered per session: more than can ever be in flight, so one arriving
# below them is old, not late.
ANSWER_WINDOW = 256
# Every relayed request is bounded (an OTA chunk is one 64 KiB POST, far under
# this), matching nginx's own 5-minute proxy_read_timeout. The total does not
# reach the two WebSockets: aiohttp drops the timer on upgrade, by design.
TIMEOUT = aiohttp.ClientTimeout(total=300, connect=5, sock_read=180)
RENEW_S = 10
HANDSHAKE_S = 10  # The handshake holds the lock every other caller waits on.


def address(text: str | None) -> str:
    """The browser's address from nginx's X-Real-IP, as the header carries it."""
    try:
        return str(ipaddress.ip_address((text or "").split("%")[0]))
    except ValueError:
        return NO_ADDRESS


async def read_capped(reply: aiohttp.ClientResponse, limit: int = READ_LIMIT) -> bytes:
    """The whole body, or ValueError past `limit`, whatever the answer claims its length is."""
    body = await reply.content.read(limit + 1)
    while len(body) <= limit and (more := await reply.content.read(limit + 1)):
        body += more
    if len(body) > limit:
        raise ValueError("the answer is too large")
    return body


class Reply(aiohttp.ClientResponse):
    """A controller's answer; `data` holds its whole body when it is a small JSON answer."""

    data: bytes | None = None


class Relay:
    def __init__(self, companion: Companion) -> None:
        self.companion = companion
        self.client_id = os.urandom(
            12
        ).hex()  # The controller's one Web UI client for every screen.
        self.mode: Mode = "passthrough"
        # Whether the controller wants the link; None until it answered.
        self.link: bool | None = None
        self.key: bytes | None = None
        self.body_key: bytes | None = None
        # Attempts at a relay session, and those that made one.
        self.counter, self.generation, self.sessions = 0, 0, 0
        self.answers: set[int] = set()
        self.answers_floor = 0
        self.version = 2  # The relay version of this session's requests.
        self.features: int | None = None  # What the controller offers; None until it said.
        self.lock = asyncio.Lock()
        self.http: aiohttp.ClientSession | None = None
        self.reported: str | None = None
        self.renew_at = float("-inf")

    def session(self) -> aiohttp.ClientSession:
        """Connections that close after each request and pass bodies through untouched."""
        if self.http is None or self.http.closed:
            self.http = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(force_close=True),
                auto_decompress=False,
                timeout=TIMEOUT,
                response_class=Reply,
            )
        return self.http

    async def close(self) -> None:
        if self.http is not None:
            await self.http.close()

    def reset(self, link: bool | None = None) -> None:
        self.key, self.body_key, self.counter = None, None, 0
        self._set_mode("passthrough")
        self._set_link(link)

    def _set_mode(self, mode: Mode) -> None:
        left = self.mode == "ready" and mode != "ready"
        self.mode = mode
        if left:
            self.companion.screens.mux.relay_ended()

    def _set_link(self, link: bool | None) -> None:
        if link != self.link:
            self.link = link
            self.companion.link_wanted(link)

    def _note(self, state: str) -> None:
        if state != self.reported:
            self.reported = state
            log(state)

    # --- Handshake -------------------------------------------------------------
    async def proves(self, base: str) -> bool:
        """Whether the device at `base` holds the pairing secret, by the handshake's own proof (a
        signed `erase` from a controller that forgot this companion counts). It changes nothing
        here; a success only makes the controller start a new relay session."""
        pairing = await offload(self.companion.store.pairing)
        if pairing is None:
            return True
        url, secret, nonce = base + PATH, pairing["secret"], os.urandom(16)
        status, reply = await self.companion.controller_request("GET", url)
        forgot = status == 404 and reply.get("error") == "COMPANION_NOT_PAIRED"
        try:
            if not forgot and (status != 200 or reply.get("protocol") != PROTOCOL):
                return False
            challenge = bytes(16) if forgot else crypto.unb64(reply.get("challenge"), 16)
            status, reply = await self.companion.controller_request(
                "POST",
                url,
                {
                    "id": self.companion.id,
                    "nonce": crypto.b64(nonce),
                    "mac": crypto.b64(crypto.mac(secret, b"R", challenge, nonce)),
                },
            )
            if status == 200:
                expected = crypto.mac(secret, b"Q", challenge, nonce)
                return hmac.compare_digest(crypto.unb64(reply.get("mac"), 32), expected)
            erase = reply.get("erase") if status == 404 else None
            return bool(erase) and hmac.compare_digest(
                crypto.unb64(erase, 32), crypto.mac(secret, b"E", nonce)
            )
        except ValueError:
            return False

    async def handshake(self, since: int | None = None) -> Mode:
        """A new relay session; callers waiting at the same time share one. With `since`, only when
        no session was made after that one (`sessions`), by a handshake still running included; the
        link that asks has just been checked, so this one does not poke it."""
        generation, made = self.generation, self.sessions
        async with self.lock:
            if generation == self.generation if since is None else since == self.sessions:
                self.generation += 1
                try:
                    await self._handshake()
                    if since is None and self.sessions != made:
                        # The controller just proved itself again: a dead link socket is found now.
                        self.companion.poke()
                except ValueError:
                    self.reset(True)
                    self._note(
                        "the controller sent a malformed relay answer; "
                        "the Web UI through the companion waits for a secure session"
                    )
        return self.mode

    def _busy(self, status: int) -> bool:
        """A 5xx ends nothing the relay has learned; the controller could not answer now."""
        return status >= 500 and self.mode != "passthrough"

    async def paired(self) -> bool:
        return await offload(self.companion.store.pairing) is not None

    async def renew(self) -> Mode:
        """A request found no session: a handshake, at most one every RENEW_S after a failed one,
        so a lasting failure does not turn every Web UI request into a challenge and a proof."""
        now = asyncio.get_running_loop().time()
        if now >= self.renew_at:
            await self.handshake()
            if self.key is None:
                self.renew_at = now + RENEW_S
        return self.mode

    async def _handshake(self) -> None:
        companion, pairing = self.companion, await offload(self.companion.store.pairing)
        if companion.controller is None:
            return
        if pairing is None:
            self.reset()
            return
        url = companion.base_url() + PATH
        status, reply = await companion.controller_request("GET", url)
        if status is None or self._busy(status):
            return  # Unreachable or busy: keep what we have and try again when it announces itself.
        if status == 404 and reply.get("error") == "COMPANION_NOT_PAIRED":
            await self._prove(
                url, pairing["secret"], bytes(16)
            )  # Only to learn whether it forgot us.
        elif status != 200 or reply.get("protocol") != PROTOCOL:
            self.reset(True)
            self._note(
                f"the relay handshake answered HTTP {status} "
                f"with protocol {reply.get('protocol')!r}; "
                "the Web UI through the companion waits for a secure session"
            )
        else:
            await self._prove(url, pairing["secret"], crypto.unb64(reply.get("challenge"), 16))

    async def _prove(self, url: str, secret: bytes, challenge: bytes) -> None:
        companion, nonce = self.companion, os.urandom(16)
        proof = crypto.mac(secret, b"R", challenge, nonce)
        status, reply = await companion.controller_request(
            "POST", url, {"id": companion.id, "nonce": crypto.b64(nonce), "mac": crypto.b64(proof)}
        )
        if status is None or self._busy(status):
            return
        if status == 200:
            if not hmac.compare_digest(
                crypto.unb64(reply.get("mac"), 32), crypto.mac(secret, b"Q", challenge, nonce)
            ):
                self.reset()
                self._note(
                    "the controller did not prove the pairing secret; "
                    "the Web UI through the companion waits for a secure session"
                )
                return
            key = crypto.relay_key(secret, challenge, nonce)
            body_key = crypto.relay_body_key(key)
            # The old keys keep signing during the read, so nothing of this session shows until
            # it is whole: a counter started over would repeat a nonce under them.
            features, first = None, None
            if reply.get("ui") is not False:
                offered = await self._read_features(key, body_key)
                if offered is None:
                    self.reset(True)
                    self._note(
                        "the controller did not say what it offers; "
                        "the Web UI through the companion waits for a secure session"
                    )
                    return
                features, first = offered
                if features < BOUND_ANSWERS:
                    self._note(
                        "the controller's firmware cannot tie answers to their requests; "
                        "update it to protect sign-ins from a device on this network"
                    )
            self.answers, self.answers_floor = set() if first is None else {first}, 0
            self.counter = 0 if first is None else 1
            self.features, self.version = features, 3 if (features or 0) >= BOUND_ANSWERS else 2
            self.key, self.body_key = key, body_key
            self.sessions += 1
            self.renew_at = float("-inf")
            self._set_mode("disabled" if reply.get("ui") is False else "ready")
            self._set_link(reply.get("link") is True)
            await companion.recognized()
            self._note(
                "relay ready: every screen shares the controller's Web UI"
                if self.mode == "ready"
                else "the controller turned the Web UI through the companion off"
            )
        elif status == 404 and reply.get("error") == "COMPANION_NOT_PAIRED":
            erase = reply.get("erase")
            if erase and hmac.compare_digest(
                crypto.unb64(erase, 32), crypto.mac(secret, b"E", nonce)
            ):
                self.reset()
                await companion.erase("the controller forgot this companion")
            else:
                self.reset()
                companion.not_recognized()
        else:
            self.reset()
            self._note(
                f"the controller refused the relay: "
                f"HTTP {status} {reply.get('error') or ''}".strip()
            )

    async def _read_features(self, key: bytes, body_key: bytes) -> tuple[int, int] | None:
        """What this controller offers and the counter of its answer, read as the new session's
        first request (q 1) and always as version 2, which every controller takes: its answer cannot
        change within a boot, so it needs no binding. None without a sealed answer of exactly the
        right shape: nothing else may lower what the session uses."""
        tag = crypto.relay_tag(key, "GET", INFO, 1, NO_ADDRESS, self.client_id, "")
        try:
            async with asyncio.timeout(HANDSHAKE_S):
                reply = await self._send(
                    "GET",
                    INFO,
                    {
                        "X-WebUI-Client": self.client_id,
                        "X-OBBW-Relay": f"2 1 {NO_ADDRESS} {self.client_id} {tag}",
                    },
                    b"",
                )
            try:
                counter = int(reply.headers.get(SEALED_RESPONSE_HEADER, ""))
                if reply.status != 200 or reply.data is None:
                    return None
                info = json.loads(crypto.relay_open(body_key, counter, reply.data))
            finally:
                reply.release()
        except aiohttp.ClientError, TimeoutError, OSError, ValueError, InvalidTag:
            return None
        if not isinstance(info, dict):
            return None
        features = info.get("relayFeatures")
        if set(info) == LEGACY_INFO:
            return 0, counter
        return (
            (features, counter)
            if type(features) is int
            and features >= 1
            and set(info) == {*LEGACY_INFO, "relayFeatures"}
            else None
        )

    # --- Requests --------------------------------------------------------------
    def admit(
        self, method: str, uri: str, addr: str, screen: str, session: str = ""
    ) -> tuple[str | None, int, str]:
        """Allocate q and build the header with the session sealed for it.

        Returns (header, q, sealed session or ""), or (None, 0, "") when the
        session needs a new handshake first.
        """
        if self.key is None or self.body_key is None or self.counter >= COUNTER_MAX:
            return None, 0, ""
        self.counter += 1
        q = self.counter
        sealed = (
            ""
            if session == ""
            else crypto.b64(crypto.relay_seal(self.body_key, CTX_SESSION, q, session.encode()))
        )
        tag = crypto.relay_tag(self.key, method, uri, q, addr, screen, sealed, self.version)
        return f"{self.version} {q} {addr} {screen} {tag}", q, sealed

    def header(
        self, method: str, uri: str, addr: str, screen: str, session: str = ""
    ) -> str | None:
        """The signed X-OBBW-Relay value; None when the session needs a new handshake first."""
        return self.admit(method, uri, addr, screen, session)[0]

    async def signed(
        self, method: str, uri: str, addr: str, screen: str, session: str = ""
    ) -> str | None:
        value = self.header(method, uri, addr, screen, session)
        if value is None and self.mode != "disabled":
            await self.renew()
            value = (
                self.header(method, uri, addr, screen, session) if self.mode == "ready" else None
            )
        return value

    async def sealed(
        self, method: str, uri: str, addr: str, screen: str, session: str = ""
    ) -> tuple[str | None, int, str]:
        """`signed`, keeping the q and the sealed session that belong to it."""
        value, q, sealed_session = self.admit(method, uri, addr, screen, session)
        if value is None and self.mode != "disabled":
            await self.renew()
            if self.mode == "ready":
                value, q, sealed_session = self.admit(method, uri, addr, screen, session)
        return value, q, sealed_session

    @staticmethod
    def forwarded(incoming: Mapping[str, str], client: str | None = None) -> dict[str, str]:
        """The whitelisted request headers; `client` replaces the browser's X-WebUI-Client."""
        headers = {name: incoming[name] for name in FORWARDED if name in incoming}
        client = client or incoming.get("X-WebUI-Client")
        if client:
            headers["X-WebUI-Client"] = client
        return headers

    async def request(
        self,
        method: str,
        uri: str,
        incoming: Mapping[str, str],
        body: bytes,
        addr: str,
        screen: str,
        rewrite: bool,
    ) -> Reply | None:
        """One relayed request, sealed and signed, retried once after RELAY_STALE (no handler ran
        then).

        Returns the open response with `data` set to its whole body when it is a small
        JSON answer (None otherwise: the caller streams it), or None without a relay session.
        """
        for attempt in (0, 1):
            session = incoming.get("X-WebUI-Session", "")
            value, q, sealed_session = await self.sealed(method, uri, addr, screen, session)
            # The keys this request was signed and sealed with: another screen's
            # request may rotate the session while this one is in flight, and the
            # answer still has to open with the keys that asked.
            body_key, version = self.body_key, self.version
            if value is None or body_key is None:
                return None
            headers = self.forwarded(incoming, self.client_id if rewrite else None)
            if sealed_session:
                headers["X-WebUI-Session"] = sealed_session
            if headers.get("X-Device-Password"):
                headers["X-Device-Password"] = crypto.b64(
                    crypto.relay_seal(
                        body_key, CTX_PASSWORD, q, headers["X-Device-Password"].encode()
                    )
                )
            headers["X-OBBW-Relay"] = value
            # Firmware update ranges are the one relayed body that travels as it
            # is: the image is not secret, and the controller pins its integrity
            # with the session's sha256 (docs/COMPANION_LINK.md).
            plain = method == "PATCH" and uri.split("?", 1)[0] == "/api/v1/ota"
            sealed_body = body if plain else body and crypto.relay_seal(body_key, CTX_BODY, q, body)
            reply = await self._send(method, uri, headers, sealed_body)
            if (
                reply.data is not None
                and reply.status == 401
                and attempt == 0
                and _error(reply.data) == "RELAY_STALE"
            ):
                reply.release()
                self.forget(body_key)
                continue
            await self._open(reply, body_key, crypto.relay_answer_aad(q, reply.status), version)
            return reply
        return None

    def forget(self, body_key: bytes | None) -> None:
        """The session that signed with `body_key` is over, unless another request replaced it."""
        if self.body_key is body_key:
            self.key, self.body_key = None, None

    def _fresh(self, body_key: bytes, counter: int) -> bool:
        """Each sealed answer opens once, so a recorded one replayed from the controller's address
        is refused. An answer from the session before this one is not tracked: it was asked for."""
        if body_key is not self.body_key:
            return True
        if counter <= self.answers_floor or counter in self.answers:
            return False
        self.answers.add(counter)
        if len(self.answers) > ANSWER_WINDOW:
            self.answers_floor = min(self.answers)
            self.answers.discard(self.answers_floor)
        return True

    async def _open(self, reply: Reply, body_key: bytes, additional: bytes, version: int) -> None:
        """Open a sealed answer; a seal that does not open is never delivered. The controller seals
        every whole JSON answer it sends to a relayed request, so one that claims success without a
        seal did not come from it. Refusals grant nothing and may come before admission, and
        streamed JSON (a list too long to seal) is never read here. Under version 3 the seal also
        names this request and status, so an answer held back from another request cannot open."""
        counter = reply.headers.get(SEALED_RESPONSE_HEADER)
        if counter is None and (reply.data is None or reply.status >= 400):
            return
        try:
            if counter is None:
                raise ValueError("a successful answer without a seal")
            # Too large to read whole, so it cannot open either.
            sealed = reply.data if reply.data is not None else await read_capped(reply)
            number = int(counter)
            reply.data = crypto.relay_open(
                body_key, number, sealed, additional if version >= 3 else None
            )
            if not self._fresh(body_key, number):
                raise ValueError("a sealed answer seen before")
        except (InvalidTag, ValueError, TypeError) as error:
            reply.release()
            log("the controller's sealed answer did not open; starting a new relay session")
            self.forget(body_key)  # The next request makes a new session.
            raise aiohttp.ClientResponseError(
                reply.request_info, (), status=502, message="the sealed answer did not open"
            ) from error
        reply.release()

    async def integration(self, authorization: str) -> Reply:
        """Ask the controller whether it accepts Home Assistant's integration token, in clear
        like Home Assistant itself does: its cheapest route that the login guards."""
        return await self._send(
            "GET", "/api/v1/integration/request", {"Authorization": authorization}, b""
        )

    async def passthrough(
        self, method: str, uri: str, incoming: Mapping[str, str], body: bytes
    ) -> Reply:
        """A question with no session to sign it, while the Web UI through the companion is off."""
        return await self._send(method, uri, self.forwarded(incoming), body)

    async def _send(self, method: str, uri: str, headers: dict[str, str], body: bytes) -> Reply:
        reply = await self.session().request(
            method,
            URL(self.companion.base_url() + uri, encoded=True),
            headers=headers,
            data=body or None,
            allow_redirects=False,
            skip_auto_headers=("User-Agent", "Accept", "Accept-Encoding"),
        )
        if not isinstance(reply, Reply):  # The session's response_class: never another.
            raise TypeError(f"unexpected response class {type(reply).__name__}")
        reply.data = None
        if (
            reply.content_type == "application/json"
            and reply.content_length is not None  # Without a length it is a stream.
            and reply.content_length <= READ_LIMIT
            and not any(
                name in reply.headers for name in ("Content-Encoding", "Content-Disposition")
            )
        ):
            reply.data = await reply.read()
        return reply


def _error(data: bytes) -> object:
    try:
        value = json.loads(data)
    except ValueError:
        return None
    return value.get("error") if isinstance(value, dict) else None


def response_headers(reply: aiohttp.ClientResponse) -> list[tuple[str, str]]:
    """Only what the Web UI's API answers use, under the companion's trusted origin: a device
    answering from the controller's address cannot add a header the browser would act on. An answer
    that is not a download can never become a page."""
    kept = [(name, value) for name, value in reply.headers.items() if name.lower() in API_HEADERS]
    attachment = "Content-Disposition" in reply.headers
    return [
        *kept,
        ("X-Content-Type-Options", "nosniff"),
        *(() if attachment else (("Content-Security-Policy", "sandbox"),)),
    ]

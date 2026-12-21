"""What a device on the LAN or a malformed answer must not be able to do: erase a pairing, stand in
for the controller, read past a size limit, end a background task, or leave half a certificate."""

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography import x509
from cryptography.exceptions import InvalidTag
from test_gateway import BASE, TXT
from test_relay import ID, SECRET, Idle, V
from zeroconf import BadTypeInNameException, ServiceStateChange

import fake_controller
import gateway
from companion import crypto, lamarzocco, service
from companion import relay as relay_module
from companion.assets import UNREGISTER, parse_listing
from companion.lamarzocco import Installation, LaMarzocco, stomp_frame
from companion.service import OPEN_ACCESS, Companion, web_app
from companion.store import Store

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = Path(__file__).resolve().parents[1]
CLIENT = {"X-WebUI-Client": "abcdefabcdefabcd", "X-WebUI-Session": "attacker"}
type Target = tuple[str, tuple[str, int]]


class Info:
    """What Zeroconf answers about a service."""

    server = "micra.local."
    properties = TXT

    def __init__(self, address: str, port: int) -> None:
        self.address, self.port = address, port

    def parsed_addresses(self, _version: object) -> list[str]:
        return [self.address]


def target_of(server: TestServer) -> Target:
    assert server.port is not None
    return ("Cafe Bar", ("127.0.0.1", server.port))


def dead_target() -> Target:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return ("Cafe Bar", ("127.0.0.1", port))


class Rig:
    """A paired companion, with its pages served, and the fake controller it talks to."""

    def __init__(self, data: Path) -> None:
        self.data = data
        self.fake = fake_controller.Controller(SECRET, ID)
        self.server = TestServer(self.fake.app(), host="127.0.0.1")

    async def __aenter__(self) -> Rig:
        store = Store(self.data)
        store.write("identity", {"id": ID, "key": "11" * 32})
        store.save_pairing(SECRET, "Cafe Bar")
        await self.server.start_server()
        self.http = aiohttp.ClientSession()
        self.companion = Companion("Kitchen server", self.data, self.http, Idle)
        await self.companion.open_log()
        self.companion.set_controller(target_of(self.server))
        await self.companion.relay.handshake()
        await asyncio.sleep(0.05)  # The handshake set_controller started has ended too.
        self.client = TestClient(TestServer(web_app(self.companion)))
        await self.client.start_server()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.client.close()
        await self.server.close()
        await self.http.close()
        await self.companion.relay.close()
        await self.companion.logs.close()


def test_anonymous_pair_keeps_a_working_pairing(tmp_path: Path) -> None:
    """F-01: the page's Pair and Erase cannot end a pairing, even with the controller off."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            companion = rig.companion
            companion.set_controller(dead_target())
            reply = await rig.client.post("/__companion/pair", json={})
            assert reply.status == 409, "a working pairing is not asked for again"
            assert companion.pairing.state == "paired"
            reply = await rig.client.post("/__companion/erase", json={})
            assert reply.status == 409
            assert companion.store.pairing() is not None
            reply = await rig.client.get("/__companion/")
            assert reply.headers["X-Frame-Options"] == "DENY", "never inside another page's frame"
            companion.pairing.state = "not_recognized"  # The one pairing the page may end.
            reply = await rig.client.post("/__companion/erase", json={})
            assert reply.status == 200
            assert companion.store.pairing() is None

    asyncio.run(scenario())


def test_each_pairing_attempt_has_its_own_key(tmp_path: Path) -> None:
    """F-06: a key seen in one attempt says nothing about the next. F-22: a request's time is
    bounded whatever the answer claims."""

    async def scenario() -> None:
        requests: list[dict[str, str]] = []
        controller_key = crypto.b64(crypto.public_point(crypto.new_key()))

        async def post(request: web.Request) -> web.Response:
            requests.append(await request.json())
            return web.json_response(
                {"state": "pending", "controllerKey": controller_key, "expiresInS": 1e300},
                status=202,
            )

        async def get(_request: web.Request) -> web.Response:
            return web.json_response({"state": "denied"})

        app = web.Application()
        app.router.add_post("/api/v1/companion/pair", post)
        app.router.add_get("/api/v1/companion/pair", get)
        server = TestServer(app, host="127.0.0.1")
        await server.start_server()
        Store(tmp_path).write("identity", {"id": ID, "key": "11" * 32})
        async with aiohttp.ClientSession() as http:
            companion = Companion("Kitchen server", tmp_path, http, Idle)
            companion.controller = target_of(server)
            for _ in range(2):
                assert companion.pairing.start(manual=True)
                await asyncio.sleep(0.2)
                assert companion.pairing.expires_at - time.monotonic() <= 600
                task = companion.pairing.task
                assert task is not None
                await task
            await companion.relay.close()
        await server.close()
        commitments = [r["commitment"] for r in requests if "commitment" in r]
        reveals = [r["publicKey"] for r in requests if "publicKey" in r]
        assert len(set(commitments)) == 2
        assert len(set(reveals)) == 2

    asyncio.run(scenario())


def test_a_new_address_must_prove_the_pairing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-02: an impostor at a new address is never adopted, and its answers open nothing."""

    async def scenario() -> None:
        monkeypatch.setattr(service, "PROVE_RETRY_S", (0,))
        async with Rig(tmp_path) as rig:
            companion, answers = rig.companion, list[bool]()

            async def busy(_request: web.Request) -> web.Response:
                return web.json_response({"error": "BUSY"}, status=503)

            async def forged(_request: web.Request) -> web.Response:
                return web.json_response(
                    {"loginRequired": False, "signedIn": True, "adminUnlocked": True}
                )

            app = web.Application()
            app.router.add_get("/api/v1/companion/relay", busy)
            app.router.add_route("*", "/api/{tail:.*}", forged)
            impostor = TestServer(app, host="127.0.0.1")
            await impostor.start_server()
            await companion.prove(target_of(impostor), answers.append)
            await companion.prove(target_of(rig.server), answers.append)
            await companion.prove(dead_target(), answers.append)
            assert answers == [False, True, False]

            await companion.relay.handshake()
            companion.set_controller(target_of(impostor))
            assert companion.relay.key is None, "the old keys never sign for a new address"
            await asyncio.sleep(0.1)
            reply = await rig.client.get("/__companion/log", headers=CLIENT)
            assert reply.status == 401
            assert not await companion.logs.grants()
            await impostor.close()

    asyncio.run(scenario())


def test_prove_answers_for_a_forgotten_companion(tmp_path: Path) -> None:
    """A controller that forgot this companion still proves the secret, so the erase can arrive."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            base = rig.companion.base_url()
            rig.fake.mode = "forgotten"
            assert await rig.companion.relay.proves(base)
            rig.fake.mode = "bad_erase"
            assert not await rig.companion.relay.proves(base)
            rig.fake.mode = "bad_proof"
            assert not await rig.companion.relay.proves(base)
            rig.fake.mode = "ok"
            assert await rig.companion.relay.proves(base)

    asyncio.run(scenario())


def test_prove_needs_nothing_before_pairing(tmp_path: Path) -> None:
    async def scenario() -> None:
        Store(tmp_path).write("identity", {"id": ID, "key": "11" * 32})
        async with aiohttp.ClientSession() as http:
            companion = Companion("Kitchen server", tmp_path, http, Idle)
            assert await companion.relay.proves("http://127.0.0.1:9")
            await companion.relay.close()

    asyncio.run(scenario())


def test_a_relayed_success_must_be_sealed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-02: whole JSON that claims success without a seal is refused; a refusal passes."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:

            def plain(
                _identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                return web.json_response(payload, status=status)

            monkeypatch.setattr(rig.fake, "answer", plain)
            reply = await rig.client.get("/api/v1/status/admin", headers=CLIENT)
            assert reply.status == 409, "a refusal grants nothing and passes as it came"
            rig.fake.active = CLIENT["X-WebUI-Client"]
            reply = await rig.client.get("/api/v1/status/admin", headers=CLIENT)
            assert reply.status == 502
            assert rig.companion.relay.key is None, "the next request makes a new session"

    asyncio.run(scenario())


def test_a_sealed_answer_opens_once() -> None:
    """F-02: the replay window, across its floor."""

    relay = relay_module.Relay(cast("Companion", None))
    key = bytes(32)
    relay.body_key = key
    assert relay._fresh(key, 1)
    assert not relay._fresh(key, 1), "the same answer again"
    assert relay._fresh(bytes(31) + b"\1", 1), "the session before this one is not tracked"
    for counter in range(2, relay_module.ANSWER_WINDOW + 3):
        assert relay._fresh(key, counter)
    assert not relay._fresh(key, 1), "below the window is old, not late"
    assert not relay._fresh(key, relay.answers_floor)


def test_answers_are_read_up_to_a_limit(tmp_path: Path) -> None:
    """F-09: chunked JSON has no length to check, so the read itself stops. Streamed JSON from the
    controller still passes through."""

    async def scenario() -> None:
        async def endless(request: web.Request) -> web.StreamResponse:
            answer = web.StreamResponse(headers={"Content-Type": "application/json"})
            answer.enable_chunked_encoding()
            await answer.prepare(request)
            for _ in range(8):
                await answer.write(b" " * (32 * 1024))
            await answer.write_eof()
            return answer

        app = web.Application()
        app.router.add_get("/endless", endless)
        server = TestServer(app, host="127.0.0.1")
        await server.start_server()
        url = f"http://127.0.0.1:{server.port}/endless"
        Store(tmp_path).write("identity", {"id": ID, "key": "11" * 32})
        async with aiohttp.ClientSession() as http:
            companion = Companion("Kitchen server", tmp_path, http, Idle)
            assert await companion.controller_request("GET", url) == (200, {})
            async with http.get(url) as reply:
                with pytest.raises(ValueError, match="too large"):
                    await relay_module.read_capped(reply)
            async with http.get(url) as reply:
                assert len(await relay_module.read_capped(reply, 1 << 20)) == 8 * 32 * 1024
            await companion.relay.close()
        await server.close()

    asyncio.run(scenario())


class Quiet:
    def account(self, _ok: bool) -> None: ...
    def upstream(self) -> None: ...
    def subscribed(self) -> None: ...
    def pushed(self, *_: object) -> None: ...
    def polled(self, *_: object) -> None: ...
    def renewed(self) -> None: ...


@pytest.mark.parametrize("body", ["[" * 200000, "x" * 4096])
def test_a_malformed_cloud_message_ends_only_its_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> None:
    """F-20: too deep to parse, or a frame that never ends: reconnect, never stop following."""

    async def scenario() -> None:
        monkeypatch.setattr(lamarzocco, "RETRY_S", (0,))
        monkeypatch.setattr(lamarzocco, "MAX_ANSWER_BYTES", 1024)
        connections = [0]

        async def socket(request: web.Request) -> web.WebSocketResponse:
            connections[0] += 1
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            await ws.receive()
            await ws.send_str(stomp_frame("CONNECTED", {"version": "1.2"}))
            await ws.receive()
            if body[0] == "[":
                await ws.send_str(
                    stomp_frame(
                        "MESSAGE",
                        {"destination": "/ws/sn/SER/dashboard", "subscription": "companion"},
                        body,
                    )
                )
            else:
                await ws.send_str(body)
            await asyncio.sleep(1)
            return ws

        app = web.Application()
        app.router.add_get("/ws", socket)
        server = TestServer(app, host="127.0.0.1")
        await server.start_server()
        async with aiohttp.ClientSession() as http:
            follower = LaMarzocco(
                Store(tmp_path),
                http,
                cast("lamarzocco.Events", Quiet()),
                api_root=f"http://127.0.0.1:{server.port}",
                ws_url=f"ws://127.0.0.1:{server.port}/ws",
            )
            follower.configure({"email": "e", "password": "p", "serial": "SER"}, "ws", True)
            follower.access, follower.issued_at = "token", time.monotonic()
            follower.installation = Installation(crypto.new_key())
            for _ in range(200):
                if connections[0] >= 2:
                    break
                await asyncio.sleep(0.02)
            follower.stop()
        await server.close()
        assert connections[0] >= 2

    asyncio.run(scenario())


def test_open_access_is_one_grant_that_ends_with_the_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-21: with the login off nothing per browser is kept, and the login ends what it allowed."""

    async def scenario() -> None:
        monkeypatch.setattr(service, "LOG_ACCESS_RECHECK_S", 0)
        async with Rig(tmp_path) as rig:
            sealed, auth = rig.fake.answer, {"loginRequired": False}

            def answer(
                identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                return sealed(identity, auth if payload == {"login": False} else payload, status)

            monkeypatch.setattr(rig.fake, "answer", answer)
            companion = rig.companion
            companion.device_id = "device"
            for number in range(3):
                reply = await rig.client.get(
                    "/__companion/log/boots", headers={"X-WebUI-Session": f"browser{number}"}
                )
                assert reply.status == 200
            assert set(await companion.logs.grants()) == {OPEN_ACCESS}

            auth.clear()
            auth.update(loginRequired=True, signedIn=False)
            reply = await rig.client.get(
                "/__companion/log/boots", headers={"X-WebUI-Session": "browser0"}
            )
            assert reply.status == 401
            assert not await companion.logs.grants()

            # With the controller off, what it last said stands: login off opens the history...
            companion.log_grants[OPEN_ACCESS] = 0
            companion.log_unreachable = 0
            companion.set_controller(dead_target())
            await asyncio.sleep(0.05)
            reply = await rig.client.get("/__companion/log/boots")
            assert reply.status == 200
            # ...and turning the login on through the companion ends that at once.
            await companion.forget_open_access()
            companion.log_unreachable = time.time()
            reply = await rig.client.get("/__companion/log/boots")
            assert reply.status == 401

    asyncio.run(scenario())


def test_discovery_answers_stay_on_this_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-02: an mDNS answer never moves the controller to this host or another network."""
    cfg = gateway.load_config(BASE)
    monkeypatch.setattr(gateway, "lan_network", lambda _ip: None)
    assert gateway.on_link(cfg, "10.1.2.3")
    assert not gateway.on_link(cfg, "127.0.0.1")
    assert not gateway.on_link(cfg, str(ipaddress.IPv4Address(0)))
    network = ipaddress.IPv4Network("192.168.1.0/24")
    monkeypatch.setattr(gateway, "lan_network", lambda _ip: network)
    assert gateway.on_link(cfg, "192.168.1.50")
    assert not gateway.on_link(cfg, "10.1.2.3")
    assert gateway.match_controller(cfg, "Cafe Bar", "cafe-bar.local.", TXT, ["127.0.0.1"], 80) == (
        None,
        "no IPv4 address",
    )


def test_certificates_survive_a_kill(tmp_path: Path) -> None:
    """F-25: half a CA certificate starts over instead of a crash loop; a key that does not match
    its certificate is issued again; nothing temporary stays behind."""
    cfg = gateway.load_config(BASE)
    assert gateway.ensure_certificates(cfg, tmp_path) is True
    assert not list(tmp_path.glob("*.tmp"))
    leaf, key = tmp_path / "server.crt", tmp_path / "server.key"
    assert gateway.leaf_matches(leaf, key)
    assert (key.stat().st_mode & 0o077) == 0
    key.write_bytes((tmp_path / f"{gateway.CA_NAME}.key").read_bytes())
    assert not gateway.leaf_matches(leaf, key)
    assert gateway.ensure_certificates(cfg, tmp_path) is True
    assert gateway.leaf_matches(leaf, key)
    assert not gateway.leaf_matches(tmp_path / "missing.crt", key)

    ca = tmp_path / f"{gateway.CA_NAME}.crt"
    ca.write_bytes(ca.read_bytes()[:40])
    assert gateway.read_ca(ca) is None
    assert gateway.ensure_certificates(cfg, tmp_path) is True
    assert isinstance(gateway.read_ca(ca), x509.Certificate)


def test_a_device_name_stays_on_one_env_line(tmp_path: Path) -> None:
    """F-24: a name with a literal backslash-n is text, not a second setting."""
    bash = shutil.which("bash")
    assert bash
    (tmp_path / ".env").write_text("A=1\n# OBBW_CONTROLLER_NAME=\n")
    script = (
        f'eval "$(sed -n "/^env_set()/,/^}}/p" "{ROOT / "setup"}")"; '
        'env_set OBBW_CONTROLLER_NAME "$NAME"; env_set NEW "x y"'
    )
    subprocess.run(
        [bash, "-c", script],
        cwd=tmp_path,
        check=True,
        env={**os.environ, "NAME": "Kitchen\\nCOMPANION_DATA=/"},
    )
    assert (tmp_path / ".env").read_text() == (
        "A=1\nOBBW_CONTROLLER_NAME=Kitchen\\nCOMPANION_DATA=/\nNEW=x y\n"
    )


def test_the_supervisor_moves_only_to_a_proved_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-02, F-10: discovery's answers go through the proof, and a malformed one is only skipped."""
    told: list[Target | None] = []
    asked: list[tuple[str, int]] = []
    infos: dict[str, Info | Exception] = {}
    handlers: list[Callable[..., None]] = []
    named: list[Callable[[str], object]] = []
    renamed: list[str] = []
    type_name = "_http._tcp.local."

    class Handle:
        def controller(self, target: Target | None) -> None:
            told.append(target)

        def prove(self, target: Target, done: Callable[[bool], object]) -> None:
            asked.append(target[1])
            done(target[1][0] != "192.168.1.66")

        def rename(self, hostname: str) -> None:
            renamed.append(hostname)

        def stop(self) -> None: ...

    class Zeroconf:
        def __init__(self, **_: object) -> None: ...
        def add_listener(self, *_: object) -> None: ...
        def close(self) -> None: ...

        def get_service_info(self, _type: str, name: str, timeout: int = 0) -> Info:
            assert timeout
            info = infos[name]
            if isinstance(info, Exception):
                raise info
            return info

    class Browser:
        def __init__(self, _zc: object, _type: str, handlers: list[Callable[..., None]]) -> None:
            outer.extend(handlers)

        def cancel(self) -> None: ...

    outer = handlers
    data, run = tmp_path / "data", tmp_path / "run"
    data.mkdir()
    run.mkdir()
    monkeypatch.setattr(gateway, "DATA", data)
    monkeypatch.setattr(gateway, "RUN", run)

    def start(*args: Any) -> Handle:
        named.append(args[4])  # The supervisor's on_name callback.
        return Handle()

    monkeypatch.setattr(gateway, "start_companion", start)
    monkeypatch.setattr(gateway, "Zeroconf", Zeroconf)
    monkeypatch.setattr(gateway, "ServiceBrowser", Browser)
    monkeypatch.setattr(gateway, "lan_network", lambda _ip: None)
    monkeypatch.setattr(sys, "argv", ["gateway.py"])
    monkeypatch.setenv("COMPANION_IP", BASE["COMPANION_IP"])
    monkeypatch.setenv("COMPANION_MDNS_PUBLISH", "false")

    def announce(address: str | Exception, port: int = 80) -> None:
        name = "Micra." + type_name
        infos[name] = address if isinstance(address, Exception) else Info(address, port)
        handlers[0](Zeroconf(), type_name, name, ServiceStateChange.Updated)
        time.sleep(0.2)

    def upstream() -> str:
        return (run / "status.json").read_text()

    def drive() -> None:
        while not handlers:
            time.sleep(0.01)
        announce("192.168.1.50")
        checks["adopted"] = told[-1] == ("Micra", ("192.168.1.50", 80))
        checks["nginx"] = "192.168.1.50" in upstream()
        announce("192.168.1.66")
        checks["impostor"] = told[-1][1][0] == "192.168.1.50" if told[-1] else False
        checks["kept"] = "192.168.1.66" not in upstream()
        announce("127.0.0.1", 8123)
        checks["loopback"] = ("127.0.0.1", 8123) not in asked
        announce(BadTypeInNameException("x._ipp._tcp.local."))
        announce("192.168.1.51")
        checks["moved"] = told[-1] == ("Micra", ("192.168.1.51", 80))
        named[0]("Cafe Bar")  # The paired controller's `dev` frame, as the companion hears it.
        time.sleep(0.2)
        cert = x509.load_pem_x509_certificate((data / "server.crt").read_bytes())
        checks["renamed"] = (
            json.loads(upstream())["hostname"]
            == (data / gateway.HOSTNAME_FILE).read_text()
            == "cafe-bar-secure.local"
            and renamed == ["cafe-bar-secure.local"]
            and cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
            == ["cafe-bar-secure.local"]
        )
        os.kill(os.getpid(), signal.SIGTERM)

    checks: dict[str, bool] = {}
    previous = signal.getsignal(signal.SIGTERM)
    threading.Thread(target=drive, daemon=True).start()
    try:
        with pytest.raises(SystemExit):
            gateway.main()
    finally:
        signal.signal(signal.SIGTERM, previous)
    assert checks == dict.fromkeys(
        ("adopted", "nginx", "impostor", "kept", "loopback", "moved", "renamed"), True
    )
    assert ("192.168.1.66", 80) in asked


def test_api_answers_cannot_become_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-35: HTML from the controller's address never reaches a browser; only known headers do."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            rig.fake.active = CLIENT["X-WebUI-Client"]
            sealed = rig.fake.answer

            def html(
                _identity: fake_controller.Identity | None, _payload: object, status: int = 200
            ) -> web.Response:
                return web.Response(status=status, text="<script>", content_type="text/html")

            monkeypatch.setattr(rig.fake, "answer", html)
            reply = await rig.client.get("/api/v1/status/admin", headers=CLIENT)
            assert reply.status == 502
            assert "<script>" not in await reply.text()

            def planted(
                identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                answer = sealed(identity, payload, status)
                answer.headers["Service-Worker-Allowed"] = "/"
                answer.headers["Clear-Site-Data"] = '"*"'
                return answer

            monkeypatch.setattr(rig.fake, "answer", planted)
            reply = await rig.client.get("/api/v1/status/admin", headers=CLIENT)
            assert reply.status == 200
            assert "Service-Worker-Allowed" not in reply.headers
            assert "Clear-Site-Data" not in reply.headers
            assert reply.headers["X-Content-Type-Options"] == "nosniff"
            assert reply.headers["Content-Security-Policy"] == "sandbox"
            assert reply.headers["Cache-Control"] == "no-store"

            reply = await rig.client.get("/api/v1/debug/export", headers=CLIENT)
            assert reply.status == 200, "a download keeps its name and its encoding"
            assert "attachment" in reply.headers["Content-Disposition"]
            assert reply.headers["Content-Encoding"] == "gzip"
            assert "Content-Security-Policy" not in reply.headers

    asyncio.run(scenario())


def test_an_answer_held_back_opens_for_no_other_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-34: someone in the middle keeps a victim's sealed sign-in answer and delivers it for their
    own request: under relay version 3 it opens for nobody, so the token stays sealed."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            assert rig.companion.relay.version == 3
            sealed, held = rig.fake.answer, list[web.Response]()

            def middle(
                identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                answer = sealed(identity, payload, status)
                if not held:
                    held.append(answer)
                    return web.Response(status=503, text="lost")
                return web.Response(
                    content_type="application/json",
                    body=held[0].body,
                    headers={"X-OBBW-Enc": held[0].headers["X-OBBW-Enc"]},
                )

            monkeypatch.setattr(rig.fake, "answer", middle)
            victim = {"X-WebUI-Client": "aaaaaaaaaaaaaaaa", "X-Real-IP": "192.168.1.20"}
            attacker = {"X-WebUI-Client": "bbbbbbbbbbbbbbbb", "X-Real-IP": "192.168.1.66"}
            reply = await rig.client.post("/api/v1/auth/login", json={}, headers=victim)
            assert reply.status == 503
            reply = await rig.client.post("/api/v1/auth/login", json={}, headers=attacker)
            assert reply.status == 502
            assert "token" not in await reply.text()

    asyncio.run(scenario())


def test_an_older_controller_keeps_working_on_version_2(tmp_path: Path) -> None:
    """Any update order: a sealed info answer without the field is a controller from before it."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            rig.fake.features = 0
            assert await rig.companion.relay.handshake() == "ready"
            assert rig.companion.relay.version == 2
            assert rig.companion.relay.features == 0
            reply = await rig.client.get("/api/v1/auth", headers=CLIENT)
            assert reply.status == 200
            assert rig.fake.requests[-1][4] is not None
            assert rig.fake.requests[-1][4]["version"] == 2
            status = await rig.client.get("/__companion/status")
            assert (await status.json())["relayFeatures"] == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "info",
    [
        {"apiVersion": 1},  # Another sealed answer, swapped in.
        {
            "apiVersion": 1,
            "name": "x",
            "firmwareVersion": "1",
            "authRequired": False,
            "relayFeatures": 0,
        },
        ["not", "an", "object"],
    ],
)
def test_nothing_else_lowers_the_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, info: object
) -> None:
    """Only exactly info's shape can mean an older controller; anything else opens no session."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            sealed = rig.fake.answer

            def swapped(
                identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                told = info if isinstance(payload, dict) and "authRequired" in payload else payload
                return sealed(identity, told, status)

            monkeypatch.setattr(rig.fake, "answer", swapped)
            await rig.companion.relay.handshake()
            assert rig.companion.relay.key is None
            reply = await rig.client.get("/api/v1/auth", headers=CLIENT)
            assert reply.status == 502

    asyncio.run(scenario())


def test_an_unsealed_info_opens_no_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def scenario() -> None:
        async with Rig(tmp_path) as rig:

            def plain(
                _identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                return web.json_response(payload, status=status)

            monkeypatch.setattr(rig.fake, "answer", plain)
            await rig.companion.relay.handshake()
            assert rig.companion.relay.key is None

    asyncio.run(scenario())


def test_bound_answer_vectors() -> None:
    """The shared vectors: the v3 signature and an answer sealed by the firmware's rule."""
    relay = cast("dict[str, Any]", V["relay"])
    bound = cast("dict[str, Any]", relay["boundRequest"])
    key, body_key = bytes.fromhex(relay["key"]), bytes.fromhex(relay["bodyKey"])
    version, q, addr, screen, tag = bound["header"].split(" ")
    assert version == "3"
    assert (
        crypto.relay_tag(
            key, bound["method"], bound["uri"], int(q), addr, screen, bound["session"], 3
        )
        == tag
    )
    assert crypto.relay_answer_aad(int(q), 401).decode() == bound["answerAad"]
    sealed = base64.b64decode(bound["answerSealed"])
    additional = crypto.relay_answer_aad(int(q), 401)
    counter = bound["answerCounter"]
    assert crypto.relay_open(body_key, counter, sealed, additional).decode() == bound["answerPlain"]
    with pytest.raises(InvalidTag):
        crypto.relay_open(body_key, counter, sealed, crypto.relay_answer_aad(int(q) + 1, 401))
    with pytest.raises(InvalidTag):
        crypto.relay_open(body_key, counter, sealed, crypto.relay_answer_aad(int(q), 200))
    with pytest.raises(InvalidTag):
        crypto.relay_open(body_key, counter, sealed)


@pytest.mark.parametrize(
    "broken",
    [
        b"[]",
        b"{}",
        json.dumps(
            {
                "v": 2,
                "tag": "t",
                "etag": "e",
                "csp": "c",
                "shell": ["", 0],
                "shellPaths": [],
                "assets": [],
            }
        ).encode(),
        json.dumps(
            {
                "v": 1,
                "tag": "t",
                "etag": "e",
                "csp": "c",
                "shell": ["AAAA", 1],
                "shellPaths": ["/"],
                "assets": [],
            }
        ).encode(),
    ],
)
def test_a_list_of_the_wrong_shape_is_refused(broken: bytes) -> None:
    with pytest.raises((KeyError, TypeError, ValueError)):
        parse_listing(broken)


def test_files_are_verified_against_the_sealed_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-02: through the real relay, a file is served only as the list names it, with its headers
    from the list; an answer swapped in for the list is never believed."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            fake, assets = rig.fake, rig.companion.assets
            url = f"/app.js?v={fake.tag}"
            reply = await rig.client.get(url)
            assert (reply.status, await reply.read()) == (200, b"app")
            assert reply.headers["Cache-Control"] == "public, max-age=31536000, immutable"
            assert assets.facts() == {
                "verified": 1,
                "refused": 0,
                "lastPath": None,
                "legacy": False,
            }
            reply = await rig.client.get("/stats")
            assert (reply.status, await reply.read()) == (200, b"shell")
            assert reply.headers["Content-Security-Policy"] == "default-src 'self'"
            etag = reply.headers["ETag"]
            fetched = len(fake.requests)
            reply = await rig.client.get("/stats", headers={"If-None-Match": etag})
            assert reply.status == 304
            assert len(fake.requests) == fetched, "an unchanged shell costs the controller nothing"

            reply = await rig.client.get("/other", allow_redirects=False)
            assert (reply.status, reply.headers["Location"]) == (302, "/")
            assert (await rig.client.get("/__companion/none")).status == 404
            assert (await rig.client.post("/app.js")).status == 405

            fake.served["/app.js"] = b"steal"
            reply = await rig.client.get(url)
            assert reply.status == 502
            assert b"steal" not in await reply.read()
            assert assets.facts()["lastPath"] == "/app.js"
            assert assets.facts()["refused"] == 1
            fake.served["/app.js"] = b"app" + b"longer than the list says"
            assert (await rig.client.get(url)).status == 502
            del fake.served["/app.js"]

            # An update: the file that changed sends the companion for a new list, once.
            fake.files["/app.js"] = b"new app"
            assert await (await rig.client.get(url)).read() == b"new app"

            # Someone in the middle swaps another sealed answer in for the list.
            sealed = fake.answer

            def swapped(
                identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                told = (
                    {"ok": True} if isinstance(payload, dict) and "assets" in payload else payload
                )
                return sealed(identity, told, status)

            monkeypatch.setattr(fake, "answer", swapped)
            assets.listing, assets.listed_under = None, None
            assert (await rig.client.get(url)).status == 503

    asyncio.run(scenario())


def test_nothing_passes_before_pairing(tmp_path: Path) -> None:
    """Every page leads to the pairing page, nothing reaches the controller, a stored grant opens
    nothing, and a worker from an earlier pairing removes itself. The page still answers."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            worker = {"Service-Worker": "script"}
            reply = await rig.client.get("/evil.js", headers=worker)
            assert await reply.read() == UNREGISTER
            assert reply.headers["Service-Worker-Allowed"] == "/"
            assert await (await rig.client.get("/sw.js", headers=worker)).read() == b"worker"

            session = {"X-WebUI-Session": "kept"}
            digest = hashlib.sha256(session["X-WebUI-Session"].encode()).hexdigest()
            rig.companion.log_grants[digest] = time.time()
            rig.companion.device_id = "device"
            assert (await rig.client.get("/__companion/log/boots", headers=session)).status == 200

            await rig.companion.erase("a test", history=False)
            assert rig.companion.pairing_required()
            seen = len(rig.fake.requests)
            for path in ("/", "/stats", "/app.js", "/evil.js"):
                reply = await rig.client.get(path, allow_redirects=False)
                assert (reply.status, reply.headers["Location"]) == (302, "/__companion/?pair=1")
                assert reply.headers["Cache-Control"] == "no-store"
            for path in ("/sw.js", "/evil.js"):
                assert await (await rig.client.get(path, headers=worker)).read() == UNREGISTER
            reply = await rig.client.post("/api/v1/auth/login", json={}, headers=CLIENT)
            assert (reply.status, (await reply.json())["error"]) == (409, "COMPANION_NOT_PAIRED")
            assert len(rig.fake.requests) == seen
            with pytest.raises(aiohttp.WSServerHandshakeError):
                await rig.client.ws_connect("/api/v1/ui/ui-stream")
            assert (await rig.client.get("/__companion/log/boots", headers=session)).status == 401
            reply = await rig.client.get("/__companion/ui-gate", headers={"X-Original-URI": "/"})
            assert reply.status == 401
            reply = await rig.client.get(
                "/__companion/ui-gate", headers={"X-Original-URI": "/sw.js"}
            )
            assert reply.status == 204

            page = await (await rig.client.get("/__companion/?pair=1")).text()
            assert "Open the controller's Admin" in page
            assert 'id="copy"' in page, "the code copies with one tap"
            assert "#companionPanel" in page, "Admin opens at its Companion section"
            facts = await (await rig.client.get("/__companion/status")).json()
            assert facts["pairingRequired"] is True, "an open tab reads this to come here"

            # A controller that forgot this companion is the same case.
            rig.companion.pairing.state = "not_recognized"
            assert rig.companion.pairing_required()

    asyncio.run(scenario())


def test_a_page_load_asks_a_controller_that_seemed_to_forget(tmp_path: Path) -> None:
    """An unsigned answer can only claim the controller forgot this companion, so opening the Web
    UI asks again: a controller that proves the secret brings it back."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            rig.companion.pairing.state = "not_recognized"
            reply = await rig.client.get("/__companion/ui-gate", headers={"X-Original-URI": "/"})
            assert reply.status == 204
            assert rig.companion.pairing.state == "paired"

    asyncio.run(scenario())


def test_firmware_without_pairing_says_to_update(tmp_path: Path) -> None:
    async def scenario() -> None:
        app = web.Application()
        server = TestServer(app, host="127.0.0.1")
        await server.start_server()
        Store(tmp_path).write("identity", {"id": ID, "key": "11" * 32})
        async with aiohttp.ClientSession() as http:
            companion = Companion("Kitchen server", tmp_path, http, Idle)
            companion.controller = target_of(server)
            assert companion.pairing.start(manual=True)
            task = companion.pairing.task
            assert task is not None
            await task
            assert companion.pairing.state == "unsupported"
            await companion.relay.close()
        await server.close()

    asyncio.run(scenario())


def test_diagnostic_says_an_older_controller_is_not_verified(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            rig.fake.features = 0
            await rig.companion.relay.handshake()
            reply = await rig.client.get("/app.js")
            assert (reply.status, await reply.read()) == (200, b"app")
            facts = await (await rig.client.get("/__companion/status")).json()
            assert facts["assets"]["legacy"] is True

    asyncio.run(scenario())


def test_a_new_session_never_repeats_a_counter_under_the_old_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While a handshake reads what the controller offers, the old keys still sign: a counter
    started over would seal a second plaintext under a nonce they already used."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            relay = rig.companion.relay
            used = relay.admit("GET", "/x", relay_module.NO_ADDRESS, relay.client_id)[1]
            old, during, send = relay.body_key, list[int](), relay._send

            async def spying(method: str, uri: str, headers: dict[str, str], body: bytes) -> Any:
                if uri == relay_module.INFO and relay.body_key is old:
                    q = relay.admit("GET", "/x", relay_module.NO_ADDRESS, relay.client_id)[1]
                    during.append(q)
                return await send(method, uri, headers, body)

            monkeypatch.setattr(relay, "_send", spying)
            await relay.handshake()
            assert during, "the old keys were in use during the read"
            assert during[0] > used
            assert relay.body_key is not old
            assert relay.counter == 1, "the new session counts from the read that opened it"

    asyncio.run(scenario())


@pytest.mark.parametrize("counter", ["-1", str(1 << 64)])
def test_a_counter_out_of_range_ends_only_the_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, counter: str
) -> None:
    """Forged by anyone in the middle; raising past the handshake would leave the live updates
    waiting for good."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            relay, sealed = rig.companion.relay, rig.fake.answer

            def forged(
                identity: fake_controller.Identity | None, payload: object, status: int = 200
            ) -> web.Response:
                answer = sealed(identity, payload, status)
                return web.Response(
                    status=status,
                    content_type="application/json",
                    body=answer.body,
                    headers={"X-OBBW-Enc": counter},
                )

            monkeypatch.setattr(rig.fake, "answer", forged)
            reply = await rig.client.get("/api/v1/status", headers=CLIENT)
            assert reply.status == 502
            await relay.handshake()
            assert relay.key is None

    asyncio.run(scenario())


def test_a_sealed_answer_too_large_to_read_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            monkeypatch.setattr(
                rig.fake,
                "answer",
                lambda *_, **__: web.Response(
                    content_type="application/json",
                    body=bytes(relay_module.READ_LIMIT + 1),
                    headers={"X-OBBW-Enc": "9"},
                ),
            )
            assert (await rig.client.get("/api/v1/status", headers=CLIENT)).status == 502

    asyncio.run(scenario())


def test_a_controller_that_hangs_does_not_hold_the_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        monkeypatch.setattr(relay_module, "HANDSHAKE_S", 0.05, raising=False)
        async with Rig(tmp_path) as rig:
            relay, send = rig.companion.relay, rig.companion.relay._send

            async def hanging(method: str, uri: str, headers: dict[str, str], body: bytes) -> Any:
                if uri == relay_module.INFO:
                    await asyncio.sleep(60)
                return await send(method, uri, headers, body)

            monkeypatch.setattr(relay, "_send", hanging)
            await asyncio.wait_for(relay.handshake(), 2)
            assert relay.key is None

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "failed", ["already_paired", "expired", "denied", "unreachable", "busy", "error"]
)
def test_a_failed_attempt_does_not_hide_a_working_pairing(tmp_path: Path, failed: str) -> None:
    """An unsigned answer sends the owner to Pair; when that attempt fails, the pairing it left in
    place proves itself again and the Web UI comes back."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            companion = rig.companion
            companion.pairing.state = failed
            reply = await rig.client.get("/__companion/ui-gate", headers={"X-Original-URI": "/"})
            assert reply.status == 204
            assert companion.pairing.state == "paired"
            assert not companion.pairing_required()

    asyncio.run(scenario())


def test_what_a_blip_made_seem_forgotten_is_not_paired_again_or_erased(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            companion = rig.companion
            companion.pairing.state = "not_recognized"
            reply = await rig.client.post("/__companion/pair", json={})
            started = companion.pairing.task
            assert reply.status == 409
            assert started is None, "no new attempt"
            assert companion.pairing.state == "paired"

            companion.pairing.state = "not_recognized"
            reply = await rig.client.post("/__companion/erase", json={})
            assert reply.status == 409
            assert companion.store.pairing() is not None

            # One the controller really forgot, unsigned, still may start over.
            rig.fake.mode = "unknown"
            await companion.relay.handshake()
            assert companion.pairing.state == "not_recognized"
            reply = await rig.client.post("/__companion/pair", json={})
            assert reply.status == 202
            assert companion.pairing.task is not None
            await companion.pairing.task

    asyncio.run(scenario())


def test_a_clear_answer_ends_access_but_never_grants_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While the Web UI through the companion is off, which the handshake says unsigned, the
    controller answers only in clear: someone in the middle must not open the stored log."""

    class Clear:
        status = 200
        data = b""

        def release(self) -> None:
            pass

    async def passthrough(*_: object) -> Clear:
        return Clear()

    async def scenario() -> None:
        monkeypatch.setattr(service, "LOG_ACCESS_RECHECK_S", 0)
        async with Rig(tmp_path) as rig:
            companion = rig.companion
            companion.device_id = "device"
            monkeypatch.setattr(companion.relay, "mode", "disabled")
            monkeypatch.setattr(companion.relay, "passthrough", passthrough)
            for forged in (
                {"loginRequired": False},
                {"loginRequired": True, "signedIn": True},
                {"loginRequired": False, "signedIn": True, "adminUnlocked": True},
            ):
                Clear.data = json.dumps(forged).encode()
                companion.log_unreachable = 0
                reply = await rig.client.get("/__companion/log/boots", headers=CLIENT)
                assert reply.status == 401, forged
                assert not await companion.logs.grants()

            await companion.logs.grant(OPEN_ACCESS, True)
            companion.log_grants[OPEN_ACCESS] = 0
            Clear.data = json.dumps({"loginRequired": True}).encode()
            companion.log_unreachable = 0
            reply = await rig.client.get("/__companion/log/boots", headers=CLIENT)
            assert reply.status == 401
            assert not await companion.logs.grants(), "the login is on: what it allowed ends"

    asyncio.run(scenario())


def test_nothing_unverified_enters_the_cache(tmp_path: Path) -> None:
    """An older controller's files are not verified, so nginx must not keep them: a kept copy, and
    an ETag or a `?v=` someone in the middle chose, would outlive the update that verifies files."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            rig.fake.features = 0
            await rig.companion.relay.handshake()
            for path in ("/", "/app.js?v=abcd1234", "/sw.js"):
                reply = await rig.client.get(path)
                assert reply.headers["X-Accel-Expires"] == "0", path

    asyncio.run(scenario())


def test_an_older_controller_stays_older_only_while_it_can_say_so(tmp_path: Path) -> None:
    """Without a session the firmware may have been updated: no file goes unverified then."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            relay = rig.companion.relay
            rig.fake.features = 0
            await relay.handshake()
            assert (await rig.client.get("/app.js")).status == 200
            rig.fake.mode = "bad_proof"
            relay.forget(relay.body_key)
            assert (await rig.client.get("/app.js")).status == 503

    asyncio.run(scenario())


def test_a_proof_always_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The supervisor keeps an address as being proved until it hears back, and asks no more."""

    async def scenario() -> None:
        monkeypatch.setattr(service, "PROVE_RETRY_S", (0,))
        async with Rig(tmp_path) as rig:
            answers = list[bool]()

            async def failing(_base: str) -> bool:
                raise OSError("the disk is full")

            monkeypatch.setattr(rig.companion.relay, "proves", failing)
            with pytest.raises(OSError, match="disk"):
                await rig.companion.prove(target_of(rig.server), answers.append)
            assert answers == [False]

    asyncio.run(scenario())
    answers = list[bool]()
    service.Handle().prove(("Cafe Bar", ("127.0.0.1", 9)), answers.append)
    assert answers == [False], "the service has not started: no answer is coming"


def test_the_controller_requests_follow_no_redirect(tmp_path: Path) -> None:
    """A device in the middle must not send the companion to other addresses on its network."""

    async def scenario() -> None:
        hits = list[str]()

        async def redirect(_request: web.Request) -> web.Response:
            raise web.HTTPFound("/other")

        async def other(_request: web.Request) -> web.Response:
            hits.append("other")
            return web.json_response({})

        app = web.Application()
        app.router.add_get("/start", redirect)
        app.router.add_get("/other", other)
        server = TestServer(app, host="127.0.0.1")
        await server.start_server()
        async with Rig(tmp_path) as rig:
            url = str(server.make_url("/start"))
            status, _ = await rig.companion.controller_request("GET", url)
            assert status == 302
            assert not hits
        await server.close()

    asyncio.run(scenario())


def test_only_a_sealed_claim_counts(tmp_path: Path) -> None:
    """A claim's answer streamed in clear says nothing: only the sealed one makes a screen act under
    the identity every screen shares."""

    class Streamed:
        status, data = 200, None

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            screens = rig.companion.screens
            screens._observe("/api/v1/ui/claim", "abcdefabcdefabcd", True, cast("Any", Streamed()))
            assert not screens.mux.claimed

    asyncio.run(scenario())


def test_a_path_cannot_write_a_log_line_of_its_own(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            assets = rig.companion.assets
            assets._refuse("/apple-touch-icon\n2026-11-04 the pairing is fine")
            assert "\n" not in (assets.last_refused or "")

    asyncio.run(scenario())


class Questions:
    """The controller's side of `GET /api/v1/auth`: each question waits until the test lets the
    controller answer. A session of `known` is signed in, a screen of `unlocked` has Admin."""

    def __init__(self, companion: Companion, monkeypatch: pytest.MonkeyPatch) -> None:
        self.asked: list[tuple[str, str]] = []
        self.known, self.unlocked = {"one", "two"}, {"a" * 16}
        self.at_once = self.most = 0
        self.silent = False
        self.answers = asyncio.Event()
        self.lanes = companion.screens
        monkeypatch.setattr(companion.relay, "request", self.request)

    async def request(self, *args: Any) -> Any:
        _, uri, headers, _, _, screen, _ = args
        assert uri == "/api/v1/auth"
        assert self.lanes.sessions.locked(), "in the sign-in lane"
        assert not self.lanes.reads.locked(), "never in the lane a download can hold"
        session = headers.get("X-WebUI-Session", "")
        self.asked.append((session, screen))
        self.at_once += 1
        self.most = max(self.most, self.at_once)
        try:
            await self.answers.wait()
        finally:
            self.at_once -= 1
        if self.silent:
            raise TimeoutError

        class Reply:
            status = 200
            data = json.dumps(
                {
                    "loginRequired": True,
                    "signedIn": session in self.known,
                    "adminUnlocked": screen in self.unlocked,
                }
            ).encode()

            def release(self) -> None:
                pass

        return Reply()


def screen_headers(session: str, client: str = "a" * 16) -> dict[str, str]:
    return {"X-WebUI-Session": session, "X-WebUI-Client": client}


async def ticks() -> None:
    await asyncio.sleep(0.05)


def test_simultaneous_reads_share_one_question(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stored reads of one session that arrive together ask the controller once; another session
    asks for itself, never at the same time."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            rig.companion.device_id = "device"
            controller = Questions(rig.companion, monkeypatch)

            async def read(session: str) -> int:
                reply = await rig.client.get(
                    "/__companion/log/boots", headers=screen_headers(session)
                )
                return reply.status

            reads = [asyncio.create_task(read("one")) for _ in range(5)]
            await ticks()
            assert controller.asked == [("one", "a" * 16)]
            controller.answers.set()
            assert await asyncio.gather(*reads) == [200] * 5
            assert len(controller.asked) == 1

            rig.companion.log_grants.clear()
            controller.asked.clear()
            controller.answers.clear()
            reads = [asyncio.create_task(read(name)) for name in ("one", "two", "nobody") * 2]
            await ticks()
            controller.answers.set()
            assert await asyncio.gather(*reads) == [200, 200, 401] * 2
            assert sorted(session for session, _ in controller.asked) == ["nobody", "one", "two"]
            assert controller.most == 1, "one question at a time"
            assert not rig.companion.asking, "nothing is kept of a question that ended"

    asyncio.run(scenario())


def test_an_admin_question_is_never_shared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whether Admin is unlocked belongs to the one screen that asks."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            controller, access = Questions(rig.companion, monkeypatch), rig.companion.ui_access
            asked = [
                asyncio.create_task(access(screen_headers("one"))),
                asyncio.create_task(access(screen_headers("one"), live=True)),
                asyncio.create_task(access(screen_headers("one", "b" * 16), live=True)),
            ]
            await ticks()
            controller.answers.set()
            assert await asyncio.gather(*asked) == [True, (True, True, False), (True, False, False)]
            assert sorted(screen for _, screen in controller.asked) == [
                "a" * 16,
                "a" * 16,
                "b" * 16,
            ]
            assert controller.most == 1

    asyncio.run(scenario())


def test_a_reader_that_leaves_keeps_the_question_for_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            controller = Questions(rig.companion, monkeypatch)
            first, *others = [
                asyncio.create_task(rig.companion.ui_access(screen_headers("one")))
                for _ in range(3)
            ]
            await ticks()
            first.cancel()
            await ticks()
            assert first.cancelled()
            controller.answers.set()
            assert await asyncio.gather(*others) == [True, True]
            assert len(controller.asked) == 1

    asyncio.run(scenario())


def test_a_controller_that_does_not_answer_is_asked_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every waiting reader gets what stands without it: a remembered session reads, a new one does
    not. A session that waited its turn does not ask again what the one before it just learned."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            companion = rig.companion
            controller = Questions(companion, monkeypatch)
            controller.silent = True
            companion.log_grants[hashlib.sha256(b"one").hexdigest()] = 0
            reads = [
                asyncio.create_task(companion.ui_access(screen_headers(name)))
                for name in ("one", "two") * 3
            ]
            await ticks()
            controller.answers.set()
            assert await asyncio.gather(*reads) == [True, False] * 3
            assert [session for session, _ in controller.asked] == ["one"]
            assert await companion.ui_access(screen_headers("two")) is False
            assert len(controller.asked) == 1, "not asked again within LOG_UNREACHABLE_S"
            assert await companion.ui_access(screen_headers("two"), live=True) is None
            assert len(controller.asked) == 2, "a change always asks"

    asyncio.run(scenario())


@pytest.mark.parametrize("paired_again", [False, True])
def test_an_answer_after_forget_grants_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, paired_again: bool
) -> None:
    """The controller accepted the session, but Forget ended the pairing before its answer came;
    a pairing made since is another one."""

    async def scenario() -> None:
        async with Rig(tmp_path) as rig:
            companion = rig.companion
            controller = Questions(companion, monkeypatch)
            reads = [
                asyncio.create_task(companion.ui_access(screen_headers("one"), live=live))
                for live in (False, False, True)
            ]
            await ticks()
            await companion.erase("forgotten")
            if paired_again:
                companion.store.save_pairing(SECRET, "Cafe Bar")
                companion.pairing.state = "paired"
            controller.answers.set()
            assert await asyncio.gather(*reads) == [False, False, (False, False, False)]
            assert not companion.log_grants
            assert not companion.log_denials
            assert not await companion.logs.grants()

    asyncio.run(scenario())

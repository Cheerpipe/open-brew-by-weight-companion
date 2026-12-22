# Open Brew by Weight Companion

Use [Open Brew by Weight](https://github.com/Cheerpipe/Open-Brew-by-Weight) on all
your screens at once, and keep every shot you pull.

The companion is an optional helper that runs on a computer at home. Your
controller works without it.

- **Every screen stays live.** Watch the same shot on your phone, your tablet and
  your computer.
- **Your whole shot history.** The controller keeps your newest 1,000 shots. The
  companion keeps them all, and you can look at them even with the
  controller off.
- **A secure address.** Open the Web UI over HTTPS and install it as an app on
  your phone.
- **Notifications.** See a shot's time and yield when it ends, even with the app
  closed.
- **Help with La Marzocco and Mahlkönig.** The companion can handle both
  connections for the controller. The grinder part hasn't been tested with a real
  one yet.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Cheerpipe/ha-open-brew-by-weight/main/docs/images/dashboard/stats-dark.png">
  <img src="https://raw.githubusercontent.com/Cheerpipe/ha-open-brew-by-weight/main/docs/images/dashboard/stats-light.png" alt="A Home Assistant dashboard that charts shot time, consistency and accuracy next to the last shot">
</picture>

_The companion also feeds your whole history to the
[Home Assistant integration](https://github.com/Cheerpipe/ha-open-brew-by-weight)._

## What you need

- A controller with [Open Brew by Weight](https://github.com/Cheerpipe/Open-Brew-by-Weight),
  on your Wi-Fi.
- A **Linux** computer that's always on, such as a NAS, a Raspberry Pi or a home
  server, on the same network. Docker Desktop on a Mac or Windows PC won't work for
  daily use.
- **Docker**, **Docker Compose** and **Git** on that computer.

If that computer already uses ports 80 and 443, for example for Home Assistant, the
companion also needs a free IP address. The setup suggests one.

## Install it

1. On the server, run:

   ```bash
   cd ~ && git clone https://github.com/Cheerpipe/open-brew-by-weight-companion.git && cd open-brew-by-weight-companion && ./setup
   ```

   The setup finds your controller and starts the companion. It asks only for what
   it can't work out.

2. On each phone, tablet or computer, open
   **`http://openbrewbyweight-secure.local`** and follow the steps. You'll install a
   certificate once per device, and the device may show a warning about it.
3. Open **`https://openbrewbyweight-secure.local`**. It shows a six-digit code.
4. Choose **Open the controller's Admin**, unlock it with the controller password, type the code in
   **Admin → Companion** and choose **Approve**.

The Web UI opens. If you renamed your controller, the address follows its name: a
controller called `Cafe Bar` gives `https://cafe-bar-secure.local`.

**Keep the `data` folder.** If you delete it, you lose every shot saved there and
have to set up the companion and all your devices again.

### Update it

```bash
cd ~/open-brew-by-weight-companion && git pull && ./setup --yes
```

Your settings, your shots and your devices stay as they are.

### Stop it

```bash
cd ~/open-brew-by-weight-companion && docker compose down
```

This keeps your settings and data. `docker compose up -d` starts it again.

## Learn more

| I want to…                             | Read                                           |
| -------------------------------------- | ---------------------------------------------- |
| See what each part does                | [Using the companion](docs/guide.md)           |
| Set up a phone or computer             | [Device setup](docs/device-setup.md)           |
| Fix a problem                          | [Troubleshooting](docs/troubleshooting.md)     |
| Change a setting                       | [Configuration](docs/configuration.md)         |
| Know what it stores and who can see it | [What it stores](docs/guide.md#what-it-stores) |
| Know how it works inside               | [How it works](docs/how-it-works.md)           |

## Development

The image is Alpine 3.24, pinned by digest, with nginx and Python from
Alpine's packages; `aiohttp`, `zeroconf`, `cryptography`, `segno` and their
dependencies come from PyPI at the versions and hashes `uv.lock` records
(`requirements/runtime.txt`). Where PyPI has no build for the server (32-bit
ARM), the image compiles them from their verified sources the first time. `gateway/gateway.py` is the supervisor (discovery, certificates,
nginx) and starts the companion service in `companion/` (pairing, the Web UI
relay for every screen, the controller link and the La Marzocco client); see
[how it works](docs/how-it-works.md). The link and relay protocols are defined in
the firmware's `docs/COMPANION_LINK.md`; `tests/fixtures` holds a copy of its
shared test vectors.

`./scripts/dev` classifies a change by risk and runs its gate: linters,
formatters, a strict type check, a security scan and the tests, with nothing
silenced. Prepare the pinned tools and the images once (this needs
[uv](https://docs.astral.sh/uv/), Node.js and Docker), then validate:

```bash
uv sync --frozen && npm ci && ./scripts/dev image
```

```bash
./scripts/dev validate
```

Every test runs with pytest, offline, inside the test image: against a real
nginx, a fake controller (`tests/fake_controller.py` for the relay and the
screens), a fake La Marzocco cloud and, for `./setup`, a fake Docker.
`./scripts/dev test unit` runs them all with coverage, and takes pytest
arguments to run some. See the [validation policy](VALIDATION.md), the
[script reference](docs/SCRIPTS.md) and [static analysis](docs/STATIC_ANALYSIS.md).

To try the companion on Docker Desktop (Mac or Windows), where it cannot
have its own LAN address, publish its ports and point it at the controller:

```bash
docker run -d --name openbrewbyweight-companion -p 8080:80 -p 8443:443 -v "$PWD/data:/data" \
  -e OBBW_CONTROLLER_URL=http://<controller ip> -e COMPANION_MDNS_PUBLISH=false \
  -e COMPANION_NAME="Test companion" openbrewbyweight-companion:local
```

Then open `http://localhost:8080/__companion/`.

To build only the image, without starting it:

```bash
docker build -t openbrewbyweight-companion:local .
```

## Credits

Thanks to **[Skamba](https://github.com/Skamba)**, author of
[gbs-anywhere](https://github.com/Skamba/gbs-anywhere), and
**[zpmdd](https://github.com/zpmdd)**, author of
[gbs-anywhere-esp32](https://github.com/zpmdd/gbs-anywhere-esp32). Thank you for
the knowledge and the research on Mahlkönig Grind-by-Sync that you made public.
No code was copied from either project.

## License

[GNU Affero General Public License v3.0](LICENSE), like Open Brew by Weight.

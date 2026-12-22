# Configuration

`./setup` writes every setting in the `.env` file for you. To change one, run
`./setup` again, or edit `.env` and run:

```bash
docker compose up -d
```

Leave a value empty to use its default. The settings from when this was called the
HTTPS gateway, such as `GATEWAY_IP` and `HTTP_PORT`, still work. `./setup` renames
them for you.

| Setting                                        | Default            | What it does                                                                                                                                                                                    |
| ---------------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `COMPANION_IP`                                 | set by `./setup`   | The companion's address: its own, or the server's when it shares it.                                                                                                                            |
| `LAN_INTERFACE`                                | set by `./setup`   | The server's network interface, for example `eth0`.                                                                                                                                             |
| `LAN_SUBNET`                                   | set by `./setup`   | Your network range, for example `192.168.1.0/24`.                                                                                                                                               |
| `LAN_ROUTER`                                   | set by `./setup`   | Your router's address.                                                                                                                                                                          |
| `LAN_DRIVER`                                   | `macvlan`          | `ipvlan` when the server itself is on Wi-Fi.                                                                                                                                                    |
| `COMPOSE_FILE`                                 | `compose.yaml`     | How the companion joins the network: add `compose.host.yaml` to share the server's address, or `compose.existing-network.yaml` to join `LAN_NETWORK`.                                           |
| `LAN_NETWORK`                                  | empty              | A macvlan or ipvlan network that already exists on the server, to join instead of creating one; see [examples](../examples/README.md#a-lan-network-that-already-exists).                        |
| `COMPANION_NAME`                               | this server's name | The name the companion shows on its pages.                                                                                                                                                      |
| `COMPANION_TZ`                                 | `UTC`              | Timezone of the companion's log lines (for example `America/Santiago`), so they line up with the controller's log.                                                                              |
| `COMPANION_HOSTNAME`                           | empty              | Empty: the controller's name followed by `-secure`, which follows the controller when you rename it. Set a name to keep one that never changes. A new name means setting up every device again. |
| `COMPANION_MDNS_PUBLISH`                       | `true`             | Turn off if your own DNS already points the name at the companion.                                                                                                                              |
| `COMPANION_HTTP_PORT` / `COMPANION_HTTPS_PORT` | `80` / `443`       | Ports for the setup page and the secure Web UI.                                                                                                                                                 |
| `OBBW_CONTROLLER_URL`                          | empty              | Empty finds the controller by itself. `http://<ip>` or `http://<name>.local` uses that one controller only.                                                                                     |
| `OBBW_CONTROLLER_NAME`                         | empty              | With more than one controller, the controller name to use, as shown in the Web UI.                                                                                                              |
| `COMPANION_DATA`                               | `./data`           | Folder that keeps the companion's certificate authority, pairing, keys and the controller's log history. Keep it on the server's own disk.                                                      |
| `COMPANION_LOG_RETENTION_DAYS`                 | `30`               | How long the controller's diagnostic log history is kept.                                                                                                                                       |
| `COMPANION_LOG_RETENTION_MB`                   | `50`               | Size budget for the stored diagnostic log; the oldest events go first.                                                                                                                          |

The [examples](../examples/README.md) cover setups you do by hand: a server on
Wi-Fi, a fixed controller address, several controllers, your own DNS, and sharing
the server's address.

## What `./setup` does

1. If ports 80 and 443 are free, the companion shares the server's address. If
   not, it suggests a free address for you to confirm. If another container, such
   as AdGuard Home or Pi-hole, already has a network on your LAN, the companion
   joins it.
2. It builds the image and starts the companion.
3. It looks for the controller. If it can't find it by name within 20 seconds, it
   checks every address on your home network once. If it finds several, it asks
   which one to use. If it finds none, it asks for the address, which you can see
   in the Web UI under **Admin → Network**.
4. It checks that the Web UI opens through the companion, then shows the address
   and a QR code to set up your devices.

Run it again at any time to check the companion or change its settings.
`./setup --yes` accepts every suggestion.

You can also skip it. Copy `.env.example` to `.env`, fill it in and run:

```bash
docker compose up -d --build
```

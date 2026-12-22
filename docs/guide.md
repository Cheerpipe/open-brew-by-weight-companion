# Using the companion

What each part of the companion does, and what to know before you rely on it.
To install it, start with the [README](../README.md).

## Pair it with the controller

You do this once, and it takes about a minute.

1. Open **`https://openbrewbyweight-secure.local`**. Before pairing, it shows the
   companion's page with a six-digit code. If this device doesn't have the
   certificate yet, use
   **`http://openbrewbyweight-secure.local/__companion/`**.
2. Choose **Open the controller's Admin** and unlock it.
3. In **Admin → Companion**, type the code and choose **Approve**.

The companion's page then opens the Web UI.

The controller's own page isn't encrypted, so pair on a network you trust. Any
device on your network can approve the request. The code makes sure you're
approving this companion and not another device.

- **The request expired:** press **Pair with the controller** and approve the new
  one.
- **Stop a companion from asking:** choose **Ignore** in Admin. **Stop ignoring**
  lets it ask again.
- **Unpair it:** choose **Forget** in Admin. The companion deletes everything it
  received from the controller, including your shot archive and the log. Export
  them first if you want to keep them.

After a factory reset, the controller no longer knows the companion. The
companion stops using your La Marzocco account but keeps it until you choose
**Pair again** or **Erase this pairing** on its page. Your shots and the log stay
either way, and come back when you pair the same controller again.

## Use several screens at once

The controller shows its live Web UI on one device at a time. Through the
companion, every device stays live, and a shot shows on all of them as it
happens.

- Each screen keeps its own page, filters and scroll position.
- Only one screen at a time can have Admin unlocked. Unlocking it on another
  screen locks the first one.
- Commands from different screens run one at a time, in the order you gave them.
- You can still open the controller's own address without interrupting the
  others. With older firmware, the companion's screens show **Reload** instead.

To use only the controller's own address, turn off **Web UI through the
companion** in **Admin → Companion**.

## Keep every shot

The controller keeps your newest 1,000 shots and 1,000 activations. With **Shot
archive in the companion** on, which is the default, the companion keeps them all,
with their curves and traces.

- **Shots and History** show old and new records in one list. Older shots have a
  grey number, because numbers start again after a factory reset.
- **Stats** can cover 500 shots or all of them. Until the companion has your
  newest shot, they show the controller's own figures and say so.
- **Shots made while the companion was off** are copied when it's back, as long as
  the controller still has them. If some were lost, the companion says how many.
- **Ratings and deletions** apply to both copies. **Clear shot history** in Admin
  also deletes the companion's copy, older shots included.
- **A factory reset** doesn't delete the archive.
- **Export everything**, on the companion's page, downloads it all as one JSON
  file.

### See your shots away from home

The app you open through the companion keeps a copy of the archive on your phone
or computer. When it can't reach the controller, choose **View shots offline**.
You can look, filter and export, but rating and deleting wait for the controller.

Each device deletes its copy if you turn the shot archive off. With the Web UI
password on, only devices that stay signed in keep one.

### In Home Assistant

The Stats cards of the
[Home Assistant integration](https://github.com/Cheerpipe/ha-open-brew-by-weight)
use the same archive, so they can chart your last 500 or 1,000 shots. There's
nothing to set up.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Cheerpipe/ha-open-brew-by-weight/main/docs/images/dashboard/stats-dark.png">
  <img src="https://raw.githubusercontent.com/Cheerpipe/ha-open-brew-by-weight/main/docs/images/dashboard/stats-light.png" alt="A Home Assistant dashboard with the shot time, shot consistency and cut accuracy cards next to the last shot's weight and flow">
</picture>

## Let it handle La Marzocco's cloud

On a Linea Micra, turn on **La Marzocco through the companion** in
**Admin → Companion**. The controller sends its La Marzocco account to the
companion, encrypted, so there's nothing to type.

- Your machine works the same. The controller has less to do, which leaves its
  radio free for your scale.
- If the companion stops, the controller connects to the cloud again. If a shot is
  running, it waits until it ends.
- If the cloud or your internet is down, the companion can't reach the machine
  either. A controller with recent firmware then uses Bluetooth.
- Your La Marzocco account shows one more installation, as when you install the
  app on a new phone.
- Turning this off, or disconnecting the account in the Web UI, deletes the
  account from the companion.
- It needs **Show power state** on. With it off, the controller keeps its own
  connection.

## Get a notification when a shot ends

Install the app from the companion's address, then turn notifications on in
**Settings → This device**. You'll see the shot's time, yield and result even with
the app closed.

## Import shots into Beanconqueror

Turn on Beanconqueror in **Settings → Coffee apps** and **Beanconqueror through the
companion** in Admin. You can then import shots with the machine off. The address
is `http://openbrewbyweight-secure.local/beanconqueror`, and the Settings page
shows the steps.

That address has no password, so anyone on your network can read your shots.

## Connect a Mahlkönig grinder

With **Mahlkönig through the companion** on, the companion checks an E65W, E65T,
E80W or E80T every 2 seconds. The controller alone checks every 15 to 25 seconds
and can miss a shot pulled soon after grinding. An E64 WS connects to the
companion's address instead of the controller's.

This hasn't been tested with a real grinder yet.

## Look back at the controller's log

The controller loses its oldest log lines when it restarts or gets busy. With
**Diagnostic log through the companion** on, which is the default, the companion
keeps them for 30 days or about 50 MB.

- In **Diagnostic**, scroll up to see older lines, or use **Go to** to jump to a
  date. **Export** downloads all of it or a range of dates.
- The companion's page shows the same log, even with the controller off.
- Lines that couldn't be copied are marked as a gap.
- **Delete the log history** needs Admin unlocked and the controller on.

You can [change how much it keeps](configuration.md).

## What it stores

Everything is in the `data` folder on your server.

| File                                  | What it is                                                                                        |
| ------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `openbrewbyweight-ca.*`, `server.*`   | The certificate authority your devices trust and the companion's certificate.                     |
| `controller.json`                     | The last controller it found.                                                                     |
| `secrets/identity.json`               | The companion's id and its pairing key.                                                           |
| `secrets/pairing.json`                | The secret it shares with the controller.                                                         |
| `secrets/credentials.json`            | Your La Marzocco email, password and machine serial, only while La Marzocco is on.                |
| `secrets/lamarzocco.json`             | The key of the companion's La Marzocco installation, kept until you unpair it.                    |
| `companion.db`, `companion.db.backup` | Your shot archive and the controller's log, with a complete copy made every day for your backups. |
| `log/`                                | The companion's own log.                                                                          |

- **Don't delete this folder.** You'd lose the archive, and you'd have to pair again
  and set up every device again.
- **Keep it on the server's own disk.** The database can be damaged on a network
  share.
- **To back it up,** copy the whole folder. You can do it while the companion runs.

## Who can see your data

- **On the internet:** the companion connects only to La Marzocco, while you have
  that on, and to the notification service of each device that asked for
  notifications (Apple, Google, Mozilla or Microsoft). Notifications are encrypted,
  so that service can't read them.
- **On your network:** anyone can open the companion's page and see its state and
  the pairing code while a request is open. It never shows account details.
- **Your shots and the log** open only over HTTPS, for a browser that can open the
  Web UI. If you turned on the Web UI password, that browser has to be signed in
  through the companion. After you change that password, a signed-in browser can
  keep reading until five minutes after the controller is back.
- **On the server:** only an administrator can read the `secrets` folder and the
  keys. Your La Marzocco password crosses your network encrypted.
- **The companion's log** never shows passwords, tokens, keys or pairing codes.

## When something changes

- **A new controller name** changes the companion's address too. A new name or a
  new IP address means setting up every device again, so give the companion a
  fixed address in your router. You won't have to pair again.
- **The name and the IP address are two separate sites** for your browser. The
  installed app, the sign-in and the notifications belong to the one you used, so
  choose one and stay with it.
- **The server may not be able to open the companion itself** when the companion
  has its own address. Your other devices can.
- **Android needs version 12 or newer** to open `.local` names.
- **The certificate works only for the companion's name and IP address,** so
  trusting it doesn't affect any other website.

[How it works](how-it-works.md) explains the network traffic, the certificates and
the protocols.

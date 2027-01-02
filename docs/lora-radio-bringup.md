# Bringing up a LoRa radio link

This guide takes an RNode-class LoRa radio from unflashed hardware to carrying
station traffic over the air. Radio is one of the offline transports Railroad
Network can fall back to when the internet is unavailable.

The transport layer is carrier-agnostic: the station moves the same signed records
and paces them the same way whether they travel over TCP or over a radio. Moving
from a TCP link to a real radio is therefore a **firmware and configuration
change, not a code change** — nothing in the transport or the delay-tolerant sync
engine changes.

The steps below involve physical hardware — flashing firmware and testing over the
air — so they are run by hand. This guide is the checklist for that work.

## Prerequisites

Install Reticulum, which provides the `rnodeconf`, `rnstatus`, `rnpath`, and
`rnprobe` tools used throughout. The station supervises `rnsd` with a version
check and refuses to manage an unpinned build (any `1.5.x` is accepted). From a
checkout of this repository, as the user that runs the station:

```sh
scripts/reticulum/install.sh
export PATH="$HOME/.local/share/rrn-reticulum/bin:$PATH"   # in each shell that uses the tools
rnsd --version    # confirm it reports 1.5.x
```

The script installs only the files listed with their hashes in
[`scripts/reticulum/requirements.txt`](../scripts/reticulum/requirements.txt),
into a virtual environment under `~/.local/share/rrn-reticulum`, and prints the
paths for the station config. It needs Python 3.11 to 3.15 on 64-bit Linux
(Raspberry Pi OS 64-bit included) or a Mac with Apple silicon, and refuses
elsewhere. On Debian-based systems Python's `venv` module may need
`sudo apt install python3-venv` first.

## 1. Will this board work?

Reticulum talks to LoRa through its `RNodeInterface`, which drives a board running
**RNode firmware** over USB serial. A usable device must:

1. carry a **Semtech LoRa transceiver** — SX1276/78 (SX127x) or SX1262/68
   (SX126x); newer handhelds are usually SX1262;
2. be on the RNode firmware
   [supported-boards list](https://github.com/markqvist/RNode_Firmware) — commonly
   **ESP32** boards (LilyGO T-Beam/T3, Heltec LoRa32) and **nRF52840** boards
   (RAK4631-class);
3. match your **regional LoRa band** — 868 MHz (EU) or 915 MHz (US) — agreed on
   both ends of the link.

**Check the board list (about five minutes, no code).** The command below writes
nothing until you answer its device question, so you can stop there:

```sh
rnodeconf --autoinstall
```

`rnodeconf` does not identify an unflashed board. It probes for RNode firmware,
and if the device is not already provisioned it asks you **what kind of device it
is**. Read the model off the board or its listing and pick that entry. The
choices are the boards `rnodeconf` can flash, plus homebrew builds; if yours is
not among them, do not pick a similar one. A device currently running Meshtastic
is a good sign that it is a LoRa board; a supported one can be reflashed to RNode
firmware (the two firmwares are mutually exclusive — you are converting the
device, not dual-booting it).

You need **two** radios to test an over-the-air hop: one on the station and one on a
peer. A single radio only proves the station-to-radio USB path, not a link.

> **Handheld all-in-one radios (e.g. ThinkNode M1):** confirm the LoRa chip and MCU
> from the spec sheet before committing to a fleet. `rnodeconf` 1.5.2 does not
> list the ThinkNode M1. For a board it does not list, test with a listed one
> instead (a LilyGO T-Beam or RAK4631 is a safe reference).

## 2. Flash and verify the radio

```sh
# 1. Flash RNode firmware (interactive; pick your board when prompted).
rnodeconf --autoinstall

# 2. Inspect the flashed device — shows firmware, EEPROM, and frequency range.
rnodeconf -i /dev/ttyACM0     # nRF52840 boards are usually ACM;
                              # many ESP32 boards are /dev/ttyUSB0.
                              # Run `ls /dev/tty*` before and after plugging in.

# 3. After provisioning the radio parameters (next section):
rnstatus                      # should list the RNode interface, up.
```

## 3. Configure the radio interface

Configure the radio in the **station** config — the station templates the matching
Reticulum interface for you. `config.toml` already has `[sidecar]` and `[lora]`
sections: change or add the lines below inside them, and add `[lora.rnode]` after
the `[lora]` lines. A second `[sidecar]` or `[lora]` section stops the station
from starting.

```toml
[sidecar]
enabled = true
# The path install.sh printed. The default, "rnsd", is searched for on the
# station process's PATH, which a service manager does not extend for you.
rnsd_path = "/var/lib/railroad/.local/share/rrn-reticulum/venv/bin/rnsd"

[lora]
# Use an ABSOLUTE path — the station resolves it against its working directory,
# which is "/" under systemd and other service managers.
adapter_script = "/opt/railroad/station/scripts/reticulum/lxmf_adapter.py"
# The Python install.sh printed: it has rns and lxmf. The default is "python3".
adapter_python = "/var/lib/railroad/.local/share/rrn-reticulum/venv/bin/python"
# Leave raw_bytes_per_sec out: the station works its pace out from the radio
# settings below (see "How fast the station sends").

[lora.rnode]
# Serial port of the radio (see `ls /dev/tty*`); nRF52 boards are usually ACM,
# many ESP32 boards are USB.
port = "/dev/ttyACM0"
# frequency_hz and tx_power_dbm have NO defaults — you MUST choose values that are
# legal for your region (see "Frequency and power" below) and identical on every
# node on this LoRa network.
frequency_hz = 867200000     # EU-868 example; US-915 e.g. 915000000
tx_power_dbm = 7             # start low; stay within your region's EIRP cap
# Optional radio parameters (defaults shown); must also match on every node:
# bandwidth_hz = 125000       # 125 kHz is the robust default
# spreading_factor = 8        # 7..12 — higher = more range, less throughput
# coding_rate = 5             # the x in 4/x
```

On first run the station writes `<data_dir>/reticulum/config` with a matching
`[[RNode LoRa Interface]]` stanza and **never overwrites your edits** afterward. If
`[lora.rnode]` is absent, that generated config instead carries a *commented*
example and a pointer back to this guide — the station never transmits on a
frequency or power nobody chose. (You may also hand-edit the generated Reticulum
config directly; the station leaves an operator's edits alone.)

> **If the station already ran once** (e.g. you brought the sidecar up over TCP
> first), that generated config is now on disk and will **not** be regenerated when
> you add `[lora.rnode]` — so no radio appears. Either delete
> `<data_dir>/reticulum/config` (the station rewrites it on the next start) or add
> the `[[RNode LoRa Interface]]` stanza to it by hand. A setup made with an
> earlier version may also still limit the radio: remove any `airtime_limit_*`
> and `announce_cap` lines from that file, and `raw_bytes_per_sec` and
> `duty_cycle_percent` from `config.toml`, unless you mean to keep a limit.

### Frequency and power

Choosing a frequency and transmit power that are legal where you operate is your
responsibility, and it varies by country. **Antenna gain counts toward the
radiated-power cap.** Confirm these starting points with your national regulator.

| Region | Band / example centre | Radiated power cap |
|---|---|---|
| EU (EU-868) | 863–870 MHz; e.g. 867.2 MHz | 14 dBm ERP (25 mW) typical |
| US (US-915) | 902–928 MHz; e.g. 915 MHz | 30 dBm conducted, with dwell-time rules |
| Generic ISM | follow your national plan | follow your national plan |

Sources to check (the table summarizes them and can lag rule changes):

- Reticulum RNode interface docs, parameters and per-region notes:
  <https://reticulum.network/manual/interfaces.html>
- RNode firmware region/band references:
  <https://github.com/markqvist/RNode_Firmware>
- EU: ETSI EN 300 220 (SRD, 25–1000 MHz) and your national administration.
- US: FCC Part 15.247 (902–928 MHz) and the LoRa Alliance regional parameters.

The station limits no airtime by default. If you have to follow a local transmit
rule, set `[lora] duty_cycle_percent` (for example `1.0` where the limit is 1 %,
as on the common EU 868 MHz sub-bands).

The station then slows its pace to that share of time on air and writes the
radio's own limits (`airtime_limit_long`, `airtime_limit_short`, `announce_cap`)
into a Reticulum config it generates. It never rewrites an existing one: after
setting or changing the duty cycle, delete `<data_dir>/reticulum/config` or edit
those lines under `[[RNode LoRa Interface]]` yourself.

### How fast the station sends

The radio holds what it has not yet sent in a queue of about 6 kB and drops what
does not fit, without telling anyone. The station therefore paces the frames it
hands to Reticulum, money first. By default the pace is half of what the channel
carries with the replies counted, worked out from `spreading_factor`,
`bandwidth_hz` and `coding_rate`: a radio cannot hear while it sends, and this
leaves room for the replies and for another busy station. Your own
`[lora] raw_bytes_per_sec` replaces it.

These are formula values, printed by `python3 scripts/radio-airtime.py`, for
125 kHz and coding rate 4/5. They stay formula values until the field test (§5)
measures them. Frame sizes were measured between two `rnsd` over local TCP held
to the radio's packet size.

| Setting | Raw bit rate | One 480-byte frame and its answers | Default pace, frame bytes a second | A 2 kB message at that pace |
|---|---|---|---|---|
| SF7 | 5.5 kbit/s | 1.9 s on air | 129 | 15 s |
| SF8 (default) | 3.1 kbit/s | 3.2 s on air | 74 | 27 s |
| SF9 | 1.8 kbit/s | 5.8 s on air | 42 | 48 s |
| SF10 | 1.0 kbit/s | 10.6 s on air | 23 | 89 s |
| SF12 | 0.3 kbit/s | 42.2 s on air | 6 | 6 min |

A higher spreading factor carries further and makes every message take longer.
At the default pace two stations in range that both have a backlog fill the
channel; each further busy station slows all of them. In a simulation of one
shared channel, without collisions, with ten 1.7 kB bundles to send from each
station and their receipts to return, at SF8: one station was done in 5 minutes,
two in 8, and three in 19. At SF12 a single such bundle and its receipt took 6
minutes.

### What the radio sends besides payments

A station announces itself when it starts, once more 20 seconds later, and then
every ten minutes, give or take one, so that others can learn how to reach it. It
also repeats announcements that reach it, each up to twice: from a neighbour in
radio range, from a station further off through another's repeat, or over a TCP
link. Reticulum holds those repeats to 2 % of the radio's bit rate, so the rest
of the channel stays free for payments. A station with a radio and `[sidecar]
tcp_peers` or `tcp_listen` repeats onto the radio what it hears over TCP, under
the same cap. Share of an hour spent on announcements, by how many other stations
are heard, once the first hour is over:

| Spreading factor | None | 1 | 3 | 10 | 100 |
|---|---|---|---|---|---|
| SF7 | 0.06 % | 0.09 % | 0.13 % | 0.28 % | 2.20 % |
| SF8 (default) | 0.11 % | 0.15 % | 0.22 % | 0.48 % | 2.35 % |
| SF9 | 0.20 % | 0.26 % | 0.40 % | 0.86 % | 2.45 % |
| SF10 | 0.36 % | 0.48 % | 0.72 % | 1.57 % | 2.65 % |
| SF12 | 1.45 % | 1.93 % | 2.90 % | 4.19 % | 4.19 % |

## 4. Two-node link test (over the air)

1. Flash **both** radios identically (same frequency, bandwidth, and spreading
   factor).
2. Bring up Reticulum and the station on each node (or one station and one bare
   Reticulum peer).
3. On node A: `rnstatus` shows the RNode interface up; `rnpath` finds a path to
   B. It asks B for one, so it need not wait for B's next announcement.
4. Send a probe: `rnprobe lxmf.delivery <B-destination-hash>` — expect a reply with
   RSSI and SNR.
5. Then the real check: submit a small record batch on A and confirm it is ingested
   on B and its delivery receipt returns to A — the same
   receive → ingest → receipt path the automated tests exercise over a simulated
   link, now over real air.

### Reading the station's own status surfaces

Alongside the Reticulum tools, the station reports its own view:

- `rrn status` — the daemon's health, including the connectivity block: whether the
  sidecar is running, whether the station currently believes it has a path out,
  and whether the radio adapter is running or `restarting` (with the reason).
- `rrn dtn status` — every tracked outbound push: peer, sheet id,
  state (`pending` / `answered, not checked` / `abandoned`) and attempt count. This
  is where you watch a delivery you pushed cross the radio and an answer come back.
  The answer is sealed to the member who wrote the delivery; `rrn dtn answers
  --out <dir>` writes it out for them.

### The scripted acceptance run

`scripts/field-test-lora.sh` automates the software half: it drives a signed
bundle across the radio and confirms the delivery receipt returns. It does **not**
spawn a station or a radio — start a station on each machine yourself (per §3),
then point the script at the running one with `--data-dir`.

```sh
# From the repo root, on each machine. The script drives this checkout's release
# `rrn`, or else the installed one, takes `rnstatus` from PATH, and reads the
# station's radio identity with a Python that has RNS: set both to what
# install.sh put in place. On a Linux station that runs as the service, run it in
# the station shell (`sudo -iu railroad`) from that account's clone, which has
# nothing to build.
cargo build --release --bin station --bin rrn   # skip on a service station
export PATH="$HOME/.local/share/rrn-reticulum/bin:$PATH"
export RRN_ADAPTER_PYTHON="$HOME/.local/share/rrn-reticulum/venv/bin/python"

# Rehearse the stages with no hardware (also the CI smoke test):
scripts/field-test-lora.sh --dry-run

# On the receiver machine — prints its LXMF destination hex, then waits:
scripts/field-test-lora.sh --role receiver --data-dir /path/to/station-data

# On the sender machine — push a sealed delivery to the receiver's destination hex:
scripts/field-test-lora.sh --role sender --data-dir /path/to/station-data \
    --peer <receiver-destination-hex> --bundle ./delivery-<id>.sealed
```

Run the **receiver** first: its Stage 2 prints this station's LXMF destination hex
(derived from `<data_dir>/reticulum/adapter.identity`, the value the adapter
announces on the air). Copy that hex to the sender's `--peer`. The sender then
pushes the delivery (`rrn dtn push`) and polls `rrn dtn status` until the push shows
**answered**; the receiver waits for the delivery to arrive and ingest (the station
returns its answer automatically). Timeouts
are minute-scale because radio is slow.

> Passing an `rrn1…` address to `--peer` instead of the hex only works once the
> peer's transport binding has reached this station inside an ingested delivery;
> across two fresh stations, use the destination hex the receiver prints.

> **Two machines, not one host.** Two `rnsd` instances cannot share one host's
> Reticulum control ports, so run one station on each of two machines — the `sender`
> and `receiver` roles above. (A same-host rehearsal would need each station given
> distinct `shared_instance_port` / `instance_control_port` by hand; the real field
> run avoids that entirely.)

> **Scope — what crosses the radio here.** This run verifies the DTN
> delivery-push + receipt path: a signed record travels A → B over LoRa and its
> receipt returns. The member-side outbox export a full payment round-trip needs
> now exists — `rrn wallet` (ADR-0028). The sending member runs
> `rrn wallet pay … --carrier slow` (the two-week expiry survives a slow carrier)
> and `rrn wallet export bundle --out .`, which seals to the receiving station,
> and the sender station pushes the resulting `delivery-<id>.sealed` with `rrn
> dtn push --peer <hex> --bundle delivery-<id>.sealed`. The receiving member confirms with their own `rrn wallet`.
>
> **Carrying the receipt back.** The answer that comes back is sealed to the
> member who wrote the delivery (ADR-0047). The sender's station cannot read it, so
> `rrn dtn status` says only that an answer came, and has not checked it.
> `rrn dtn answers --out <dir>` writes the answers as sheets for their members,
> who apply them with `rrn wallet receipts apply`. A member can also get the
> receipt from the writer: `rrn wallet sync` on its LAN, or a courier carrying
> `rrn paper export-receipts` output. Settlement is observed on the writer
> (`rrn balance`). The human field sign-off is still what remains.

### Troubleshooting

- **No serial port / permission denied.** On Linux your user must be in the serial
  group (`dialout` on Debian/Ubuntu, `uucp` on Arch): `sudo usermod -aG dialout
  $USER`, then log out and back in. Confirm the device with `ls -l /dev/ttyACM* /dev/ttyUSB*`.
  The Linux service runs as `railroad`, which needs the group too:
  `sudo usermod -aG dialout railroad`, then `sudo systemctl restart rrn-station`.
- **`rnodeconf`/`rnstatus` not found.** Run `scripts/reticulum/install.sh` and put
  its `bin` directory on your `PATH` (see Prerequisites).
- **No carrier / no path to B.** Both radios must share frequency, bandwidth, and
  spreading factor exactly; confirm with `rnstatus` on each. Give `rnpath` a
  minute: Reticulum does not send the same path request again within 45 seconds.
- **Wrong band on the board.** Re-check with `rnodeconf -i <port>`; the frequency
  range it shows must contain your configured frequency. The range is the
  hardware's, not your region's legal band.
- **The station runs but no radio interface appears.** Confirm `[lora.rnode]` is set
  (not just `[lora]`) and that `[sidecar] enabled = true`; the station only
  templates the RNode stanza when `[lora.rnode]` is present. If the station had
  already run before you added `[lora.rnode]`, its Reticulum config was written
  without a radio and is never regenerated — delete `<data_dir>/reticulum/config`
  (or add the stanza by hand) and restart.

## 5. Field acceptance checklist

Run this yourself with the hardware in hand and **record the results in the PR or
tracking issue** (this is the human sign-off; the software half is already
CI-verified via `field-test-lora.sh --dry-run`). **Pass** = every stage of
`scripts/field-test-lora.sh` green over radio — the signed bundle delivered A → B
and its receipt returned — with no manual intervention. (This is a bundle and
its receipt, not a payment settled over radio; see the scope note in §4.)

- [ ] `rnodeconf -i` confirms RNode firmware on both units, with a frequency range that
      contains the configured frequency.
- [ ] `rnstatus` shows the RNode interface up on both.
- [ ] `rnpath` resolves a path between A and B over LoRa (not TCP).
- [ ] `rnprobe` returns RSSI/SNR at the intended separation (on the bench, then in
      the field).
- [ ] `scripts/field-test-lora.sh` runs green over the radio at (a) bench range and
      (b) real range ≥ 1 km if feasible; record RSSI/SNR (from `rnstatus`),
      wall-clock sync latency, and any retransmit counts.
- [ ] A real signed record batch crosses from A to B over LoRa, byte-identical, and
      its answer returns (`rrn dtn status` shows it answered).
- [ ] Measure **airtime per frame**. With both stations running and idle, note the
      1-hour `Airtime` in the sender's `rnstatus`, push one bundle, wait for the
      receipt and read it again. Each 1 % of difference is 36 seconds on air.
      Subtract the change over an equally long idle spell, and divide by the
      frames the bundle took: its size over 404, rounded up, since a 480-byte
      frame carries 404 bytes of the bundle. Compare with
      [the formula values](#how-fast-the-station-sends), whose column counts the
      receiver's answers too: read its `Airtime` the same way and add it.
- [ ] If the two radios together spend more than a tenth over the formula on a
      frame, set `[lora] raw_bytes_per_sec` to 240 divided by those seconds.
      Confirm money-bearing traffic is paced ahead of bulk.
- [ ] Measure **how much two stations can send in an hour side by side**. With
      both in range, have each push fresh bundles to the other as fast as they are
      delivered, for an hour. Record the bundles delivered each way, each
      station's 1-hour `Airtime` and `Ch. Load` from `rnstatus`, and any push that
      did not end `answered`.
- [ ] Soak test: a multi-hour run at field distance with periodic record batches,
      confirming no money-bearing record is lost (couriers and paper remain the
      fallback if the link drops).

## What this does not cover

Multi-hop mesh behavior at scale, antenna and RF tuning, regulatory compliance
sign-off, and a live community exercise are field and operational work beyond this
checklist. If your all-in-one handheld is not an RNode target, this guide still
applies verbatim to a known-good RNode (LilyGO T-Beam, RAK4631); only the flashing
step differs.

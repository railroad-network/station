# Bringing up a LoRa radio link

This guide takes an RNode-class LoRa radio from unflashed hardware to carrying
station traffic over the air. Radio is one of the offline transports Railroad
Network can fall back to when the internet is unavailable.

The transport layer is carrier-agnostic: the station moves the same signed records
and paces them to the same airtime budget whether they travel over TCP or over a
radio. Moving from a TCP link to a real radio is therefore a **firmware and
configuration change, not a code change** — nothing in the transport or the
delay-tolerant sync engine changes.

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

**Definitive check (about five minutes, no code):**

```sh
rnodeconf --autoinstall
```

`rnodeconf` detects the connected board and offers firmware **only if it is
supported** — that is the authoritative yes/no. A device currently running
Meshtastic is a good sign that it is a LoRa board; a supported one can be reflashed
to RNode firmware (the two firmwares are mutually exclusive — you are converting the
device, not dual-booting it).

You need **two** radios to test an over-the-air hop: one on the station and one on a
peer. A single radio only proves the station-to-radio USB path, not a link.

> **Handheld all-in-one radios (e.g. ThinkNode M1):** confirm the LoRa chip and MCU
> from the spec sheet, or from `rnodeconf`'s detection, before committing to a
> fleet. If `--autoinstall` does not recognize the board, it is not an RNode target,
> and you should test with a known-good RNode instead (a LilyGO T-Beam or RAK4631 is
> a safe reference).

## 2. Flash and verify the radio

```sh
# 1. Flash RNode firmware (interactive; pick your board when prompted).
rnodeconf --autoinstall

# 2. Inspect the flashed device — confirms firmware, EEPROM, and region.
rnodeconf -i /dev/ttyACM0     # nRF52840 boards are usually ACM;
                              # many ESP32 boards are /dev/ttyUSB0.
                              # Run `ls /dev/tty*` before and after plugging in.

# 3. After provisioning the radio parameters (next section):
rnstatus                      # should list the RNode interface, up.
```

## 3. Configure the radio interface

Configure the radio in the **station** config — the station templates the matching
Reticulum interface for you. Set `[lora.rnode]` in `config.toml`:

```toml
[sidecar]
enabled = true
# The path install.sh printed. The default, "rnsd", is searched for on the
# station process's PATH, which a service manager does not extend for you.
rnsd_path = "/home/railroad/.local/share/rrn-reticulum/venv/bin/rnsd"

[lora]
# Use an ABSOLUTE path — the station resolves it against its working directory,
# which is "/" under systemd and other service managers.
adapter_script = "/opt/railroad/station/scripts/reticulum/lxmf_adapter.py"
# The Python install.sh printed: it has rns and lxmf. The default is "python3".
adapter_python = "/home/railroad/.local/share/rrn-reticulum/venv/bin/python"
# raw_bytes_per_sec / duty_cycle_percent: see the airtime-budget presets below;
# re-tune with what you measure in step 5.

[lora.rnode]
# Serial port of the radio (see `ls /dev/tty*`); nRF52 boards are usually ACM,
# many ESP32 boards are USB.
port = "/dev/ttyACM0"
# frequency_hz and tx_power_dbm have NO defaults — you MUST choose values that are
# legal for your region (see the compliance table below) and identical on every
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

The generated stanza also sets the radio's own airtime limits,
`airtime_limit_long` (taken from `[lora] duty_cycle_percent`) and
`airtime_limit_short = 33`, and `announce_cap`, half the duty cycle and at most
2, which keeps repeats of other stations' announcements from using up the
limit. **The station never rewrites an existing Reticulum config.** If yours has
no such lines, or you change `duty_cycle_percent` later, edit them under
`[[RNode LoRa Interface]]` yourself:

```
    airtime_limit_long = 1
    airtime_limit_short = 33
    announce_cap = 0.5
```

> **If the station already ran once** (e.g. you brought the sidecar up over TCP
> first), that generated config is now on disk and will **not** be regenerated when
> you add `[lora.rnode]` — so no radio appears. Either delete
> `<data_dir>/reticulum/config` (the station rewrites it on the next start) or add
> the `[[RNode LoRa Interface]]` stanza to it by hand, with its airtime limit
> and `announce_cap` lines.

### Regional spectrum compliance — read before you transmit

**Choosing a frequency, duty cycle, and power that are legal where you operate is
your responsibility, and it varies by country.** LoRa runs in license-free ISM
bands, but the band edges, duty-cycle limits, and radiated-power caps differ by
region, and **antenna gain counts toward the radiated-power cap**. Use this table
as a starting point and confirm against your national regulator before keying up.
This guide is not legal advice.

| Region | Band / example centre | Duty cycle | Radiated power cap | `duty_cycle_percent` |
|---|---|---|---|---|
| EU (EU-868) | 863–870 MHz; e.g. 867.2 MHz | 1% on most sub-bands (some 0.1%/10%) | 14 dBm ERP (25 mW) typical | `1.0` (or `0.1`) |
| US (US-915) | 902–928 MHz; e.g. 915 MHz | No fixed duty cycle; FHSS/dwell-time rules | 30 dBm conducted (EIRP higher w/ FHSS) | `10.0` (no duty limit; pace conservatively) |
| Generic ISM | follow your national plan | follow your national plan | follow your national plan | conservative: `1.0` |

Sources to check for current, authoritative limits (the numbers above summarize and
can lag rule changes):

- Reticulum RNode interface docs — parameters and per-region notes:
  <https://reticulum.network/manual/interfaces.html>
- RNode firmware region/band references:
  <https://github.com/markqvist/RNode_Firmware>
- EU: ETSI EN 300 220 (SRD, 25–1000 MHz) and your national administration.
- US: FCC Part 15.247 (902–928 MHz) and the LoRa Alliance regional parameters.

> ADR-0017 flagged spectrum compliance as the long pole of radio bring-up. When in
> doubt, transmit at the lowest power that carries the link and the most
> conservative duty cycle — the station will simply pace traffic more slowly.

### Airtime-budget presets

At 125 kHz and coding rate 4/5, SF8 is about 3.1 kbit/s on air, and a 1 % duty
cycle lets a station transmit for 36 seconds in an hour. Two things hold it to
that:

- **The station paces** the frames it hands to Reticulum at
  `[lora] raw_bytes_per_sec × duty_cycle_percent / 100`, money first. It counts
  only those frames, not Reticulum's announcements, link set-up or proofs.
- **The radio limits** everything it transmits to `duty_cycle_percent`
  ([at the limit](#at-the-limit)).

| Region | `raw_bytes_per_sec` | `duty_cycle_percent` | Frame bytes the station hands over | Notes |
|---|---|---|---|---|
| EU-868 (1% sub-band) | `250` | `1.0` | ~2.5 B/s | The default. |
| EU-868 (0.1% sub-band) | `250` | `0.1` | ~0.25 B/s | Does not work at the radio settings above: announcements alone use more than 0.1 % at SF8, and at SF7 once a neighbour is in range. |
| US-915 (dwell-limited) | `250` | `10.0` | ~25 B/s | No hard duty cycle; keep headroom for dwell rules. |
| Other spreading factor or bandwidth | measure | as region | measure | Measure on your radios (§5). |

### How much the radio transmits

These are formula values, printed by `python3 scripts/radio-airtime.py`. They
stay formula values until the field test (§5) measures them.

A station announces itself when it starts, once more 20 seconds later, and then
every ten minutes, give or take one. It also repeats announcements that reach
it, each up to twice: from a neighbour in radio range, from a station further
off through another's repeat, or over a TCP link. Reticulum takes six from each
station in that station's first hour and then about one an hour, so repeats are
heaviest just after stations start. `announce_cap` holds repeats to half the
duty cycle, as a share of the radio's bit rate. The rest wait, and are dropped
after three hours, so distant stations can be learned late or not at all. An
idle station sends nothing else. At a 1 % limit and 125 kHz, its share of an
hour, by how many other stations it hears announcements from:

In the first hour after they all start:

| Spreading factor | None | 1 | 3 | 10 | 100 |
|---|---|---|---|---|---|
| SF7 | 0.09 % | 0.21 % | 0.47 % | 0.65 % | 0.65 % |
| SF8 (default) | 0.15 % | 0.37 % | 0.71 % | 0.71 % | 0.71 % |
| SF9 | 0.26 % | 0.66 % | 0.83 % | 0.83 % | 0.83 % |
| SF10 | 0.48 % | 1.05 % | 1.05 % | 1.05 % | 1.05 % |
| SF12 | 1.93 % | 2.62 % | 2.62 % | 2.62 % | 2.62 % |

From then on:

| Spreading factor | None | 1 | 3 | 10 | 100 |
|---|---|---|---|---|---|
| SF7 | 0.06 % | 0.09 % | 0.13 % | 0.28 % | 0.63 % |
| SF8 (default) | 0.11 % | 0.15 % | 0.22 % | 0.48 % | 0.67 % |
| SF9 | 0.20 % | 0.26 % | 0.40 % | 0.76 % | 0.76 % |
| SF10 | 0.36 % | 0.48 % | 0.72 % | 0.93 % | 0.93 % |
| SF12 | 1.45 % | 1.93 % | 2.13 % | 2.13 % | 2.13 % |

So SF12 does not fit a 1 % sub-band even alone, and SF10 passes it in the first
hour and then leaves little for sending. A station with a radio and
`[sidecar] tcp_peers` or `tcp_listen` repeats onto the radio what it hears over
TCP, up to the same cap.

Sending costs far more. With one neighbour, and as much to send as the default
budget allows:

| Spreading factor | Airtime to send one 480-byte frame | Asked of the radio in an hour | Frame bytes that fit in 1 % |
|---|---|---|---|
| SF7 | 1.5 s | 0.88 % | 2.9 B/s |
| SF8 (default) | 2.7 s | 1.53 % | 1.5 B/s |
| SF9 | 4.7 s | 2.73 % | 0.7 B/s |

At SF8, then, a busy station is held at 1 % by the radio's limit, not by its own
pacing. To stay clear of the limit, set `raw_bytes_per_sec` to the frame bytes
one second on air carries (about 180 at SF8), less the share of the limit that
announcements take: about `150` with one neighbour. The frame costs come from packet sizes measured
between two `rnsd` over local TCP; a radio link may divide them differently.

### At the limit

This is what the software does, read from the source of Reticulum 1.5.2's
`RNodeInterface` and RNode firmware 1.86. Nobody has watched a radio do it yet.

- Reticulum hands both limits to the radio when it configures it. Nothing checks
  that the radio applied them.
- ESP32 and nRF52 boards count their own airtime over the last 15 seconds and the
  last hour. At either limit they stop starting transmissions, and go on
  receiving. Older AVR boards do not count and enforce nothing.
- Frames handed over meanwhile wait in the radio's queue, about 6 kB. Once it is
  full the radio discards what follows, without telling Reticulum.
- When the limit clears, the radio sends the whole queue in one go, so an hour
  can end over the limit by about one queue: some 17 seconds at SF8.
- On ESP32 boards the counts start from zero whenever the radio is restarted,
  which restarting the station does.

What you see: the station does not say that the radio is holding back. A push
stays `queued` while its attempts climb, and shows `abandoned` after seven days.
`rnstatus` shows an `Airtime` line, over 15 seconds and over 1 hour, at or near
the limit. Some boards also show it on their display or status light.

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
- `rrn dtn status` — every tracked outbound push: peer, record count, state
  (`queued` / `delivered` / `abandoned`), attempt count, and the correlated
  delivery receipt's outcome. This is where you watch a record you pushed cross the
  radio and its receipt come back.

### The scripted acceptance run

`scripts/field-test-lora.sh` automates the software half: it drives a signed
bundle across the radio and confirms the delivery receipt returns. It does **not**
spawn a station or a radio — start a station on each machine yourself (per §3),
then point the script at the running one with `--data-dir`.

```sh
# From the repo root, on each machine. The script drives the release `rrn`, takes
# `rnstatus` from PATH, and reads the station's radio identity with a Python that
# has RNS: set both to what install.sh put in place.
cargo build --release --bin station --bin rrn
export PATH="$HOME/.local/share/rrn-reticulum/bin:$PATH"
export RRN_ADAPTER_PYTHON="$HOME/.local/share/rrn-reticulum/venv/bin/python"

# Rehearse the stages with no hardware (also the CI smoke test):
scripts/field-test-lora.sh --dry-run

# On the receiver machine — prints its LXMF destination hex, then waits:
scripts/field-test-lora.sh --role receiver --data-dir /path/to/station-data

# On the sender machine — push a bundle to the receiver's destination hex:
scripts/field-test-lora.sh --role sender --data-dir /path/to/station-data \
    --peer <receiver-destination-hex> --bundle ./payload.bundle
```

Run the **receiver** first: its Stage 2 prints this station's LXMF destination hex
(derived from `<data_dir>/reticulum/adapter.identity`, the value the adapter
announces on the air). Copy that hex to the sender's `--peer`. The sender then
pushes the bundle (`rrn dtn push`) and polls `rrn dtn status` until the push shows
**delivered** with a correlated receipt; the receiver waits for the bundle to
arrive and ingest (the station returns its signed receipt automatically). Timeouts
are minute-scale because radio is slow.

> Passing an `rrn1…` address to `--peer` instead of the hex only works once the
> peer's transport binding has reached this station inside an ingested bundle;
> across two fresh stations, use the destination hex the receiver prints.

> **Two machines, not one host.** Two `rnsd` instances cannot share one host's
> Reticulum control ports, so run one station on each of two machines — the `sender`
> and `receiver` roles above. (A same-host rehearsal would need each station given
> distinct `shared_instance_port` / `instance_control_port` by hand; the real field
> run avoids that entirely.)

> **Scope — what crosses the radio here.** This run verifies the DTN
> bundle-push + receipt path: a signed record travels A → B over LoRa and its
> receipt returns. The member-side outbox export a full payment round-trip needs
> now exists — `rrn wallet` (ADR-0028). The sending member runs
> `rrn wallet pay … --carrier slow` (the two-week expiry survives a slow carrier)
> and `rrn wallet export bundle --out .`, and the sender station pushes the
> resulting `payload.bundle` with `rrn dtn push --peer <hex> --bundle
> payload.bundle`. The receiving member confirms with their own `rrn wallet`.
>
> **Carrying the receipt back.** `rrn dtn status` on the sender shows only a
> one-line `receipt_summary` for a delivered push, not the receipt bytes, so the
> member does *not* apply a receipt from `dtn status`. The receiving member gets
> its station-signed receipt the normal way — `rrn wallet sync` when it can reach
> the writer's LAN, or a courier carrying `rrn paper export-receipts` output from
> the writer, applied with `rrn wallet receipts apply`. Settlement is observed on
> the writer (`rrn balance`). The human field sign-off is still what remains.

### Troubleshooting

- **No serial port / permission denied.** On Linux your user must be in the serial
  group (`dialout` on Debian/Ubuntu, `uucp` on Arch): `sudo usermod -aG dialout
  $USER`, then log out and back in. Confirm the device with `ls -l /dev/ttyACM* /dev/ttyUSB*`.
- **`rnodeconf`/`rnstatus` not found.** Run `scripts/reticulum/install.sh` and put
  its `bin` directory on your `PATH` (see Prerequisites).
- **No carrier / no path to B.** Both radios must share frequency, bandwidth, and
  spreading factor exactly; confirm with `rnstatus` on each. Give `rnpath` a
  minute: Reticulum does not send the same path request again within 45 seconds.
- **Wrong region on the flashed board.** Re-check with `rnodeconf -i <port>`; the
  EEPROM region must match your configured frequency.
- **The station runs but no radio interface appears.** Confirm `[lora.rnode]` is set
  (not just `[lora]`) and that `[sidecar] enabled = true`; the station only
  templates the RNode stanza when `[lora.rnode]` is present. If the station had
  already run before you added `[lora.rnode]`, its Reticulum config was written
  without a radio and is never regenerated — delete `<data_dir>/reticulum/config`
  (or add the stanza by hand, with the lines in §3) and restart.

## 5. Field acceptance checklist

Run this yourself with the hardware in hand and **record the results in the PR or
tracking issue** (this is the human sign-off; the software half is already
CI-verified via `field-test-lora.sh --dry-run`). **Pass** = every stage of
`scripts/field-test-lora.sh` green over radio — the signed bundle delivered A → B
and its receipt returned — with no manual intervention. (This is a bundle and
its receipt, not a payment settled over radio; see the scope note in §4.)

- [ ] `rnodeconf -i` confirms RNode firmware and the correct region on both units.
- [ ] `rnstatus` shows the RNode interface up on both.
- [ ] `rnpath` resolves a path between A and B over LoRa (not TCP).
- [ ] `rnprobe` returns RSSI/SNR at the intended separation (on the bench, then in
      the field).
- [ ] `scripts/field-test-lora.sh` runs green over the radio at (a) bench range and
      (b) real range ≥ 1 km if feasible; record RSSI/SNR (from `rnstatus`),
      wall-clock sync latency, and any retransmit counts.
- [ ] A real signed record batch crosses from A to B over LoRa, byte-identical, and
      its receipt returns (`rrn dtn status` shows it delivered).
- [ ] Check **the radio took the limit**. With the station stopped, run
      `rnsd --config <data_dir>/reticulum -vv` and look for `Radio reporting
      long-term airtime limit is`. Record it, then stop `rnsd`. This shows the
      radio received the limit, not that it enforces it: older AVR boards print
      the line too.
- [ ] Measure **airtime per frame**. With both stations running and idle, note the
      1-hour `Airtime` in the sender's `rnstatus`, push one bundle, wait for the
      receipt and read it again. Each 1 % of difference is 36 seconds on air.
      Subtract the change over an equally long idle spell, and divide by the
      frames the bundle took: its size over 404, rounded up, since a 480-byte
      frame carries 404 bytes of the bundle. Compare with
      [the formula values](#how-much-the-radio-transmits).
- [ ] Set `raw_bytes_per_sec` from it: 480 divided by the seconds on air for one
      frame, less the share of the limit that announcements take. Re-run and
      confirm money-bearing traffic is paced ahead of bulk.
- [ ] Find out **what the radio does at its limit**. Set
      `airtime_limit_long = 0.1` in both Reticulum configs, restart, and push
      bundles until `Airtime` reaches it. Record whether the radio stops
      transmitting, whether held frames go out later, how far past 0.1 % the
      hour ends, whether the push ends `delivered`, and anything `rnsd` logs
      (`RRN_LOG=debug`). Put your own limit back afterwards.
- [ ] Soak test: a multi-hour run at field distance with periodic record batches,
      confirming no money-bearing record is lost (couriers and paper remain the
      fallback if the link drops).

## What this does not cover

Multi-hop mesh behavior at scale, antenna and RF tuning, regulatory compliance
sign-off, and a live community exercise are field and operational work beyond this
checklist. If your all-in-one handheld is not an RNode target, this guide still
applies verbatim to a known-good RNode (LilyGO T-Beam, RAK4631); only the flashing
step differs.

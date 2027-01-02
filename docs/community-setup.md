# Setting up a Railroad Network community

*The steward's runbook*

This guide walks one person — the **station steward** — through standing up a
Railroad Network community from nothing: a small always-on computer running the
`station` daemon, and a handful of Android phones running the mobile app,
paired to it. It assumes you are comfortable typing commands into a terminal
but not that you are a programmer. Every command you need is written out in
full.

By the end you will have:

1. A running station that holds your community's shared ledger.
2. Your members' phones paired to it, each holding its own identity key.
3. A ratified founding Charter, so governance and disputes work from day one.
4. Encrypted backups and a social key-recovery net, so no single lost laptop,
   forgotten passphrase, or stolen phone can destroy the community's history.
5. A plan for the day the network goes away — certificates, couriers, paper,
   radio, and a rehearsed outage drill (Part 6).

Read the whole thing once before you start. Part 4 (backups and recovery) is
not optional homework for later — do it the same day you found the community.

---

## Before you start: honest warnings

- **This is research-stage software.** The cryptography has not been
  independently audited. Do not use it to hold, transfer, or represent
  anything of real value. Run a pilot with play stakes, not livelihoods.
- **One station, one network.** There is no federation between communities
  yet, and no relaying over the internet. Your community is one station plus
  the phones that can reach it — in practice, everyone on the same Wi‑Fi /
  LAN. Members sync when their phone can reach the station; that's by design
  for now.
- **The phone traffic is plain HTTP, on purpose.** Every message is
  individually encrypted and signed end-to-end ("sealed envelopes",
  ADR‑0008), so the transport doesn't need TLS. The security ceremony that
  matters is the in-person pairing code comparison — take it seriously.
- **Android only, sideloaded.** There is no app-store distribution. Members
  install a signed APK you give them (see the mobile repo's
  [`SIDELOAD.md`](https://github.com/railroad-network/mobile/blob/main/SIDELOAD.md)).
- **You can read every member's payments.** Tell them before they join; §2.5
  says what members can see of each other.
- **The phone app is online-only for signing.** A payment, confirmation, vote,
  or dispute from the app needs the station reachable; the app refuses and the
  member retries later. The offline outbox, headroom certificates, and paper
  export that Part 6 describes ship today in the **command-line wallet**
  (`rrn wallet`, §2.4), not yet as screens in the app. Wherever this runbook
  says a member "signs offline", read it as a laptop member or the paper path
  until the app catches up.

## What you need

| Thing | Details |
| --- | --- |
| A station machine | Any always-on Linux or macOS box: a Raspberry Pi 4/5 with a 64-bit OS (4 GB+ RAM), a spare laptop, a mini-PC. It must stay powered and on the network, and must not sleep (below). |
| A network | A Wi‑Fi network all members' phones can join. The station needs a stable reachable address on it — give it a DHCP reservation or static IP in your router if you can. |
| Phones | Android, arm64 (roughly anything from 2017 on). iPhones can only run development builds today. |
| Laptops (optional) | A member with a computer and no phone can use the built-in `rrn wallet` instead (§2.4) — same self-custody key, driven from the command line, works offline. |
| The software | The `station` binary is built from source (10–30 minutes, once). The phone app is a single `app-release.apk` file. |
| Two safe places | For the passphrase and backups: e.g. a fireproof folder at home plus a sealed envelope with a trusted member. You'll thank yourself in Part 4. |

**The station must not sleep.** While it sleeps, members cannot reach it, the
nightly backup does not run, and the time to contest a payment still runs on. A
laptop sleeps when its lid is shut unless you tell it not to.

On Linux with systemd:

```sh
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
sudo mkdir -p /etc/systemd/logind.conf.d
printf '[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\n' |
  sudo tee /etc/systemd/logind.conf.d/lid.conf
sudo reboot
```

On macOS, run `sudo pmset -a sleep 0` and leave the lid open: a MacBook with its
lid shut sleeps all the same.

**If your power is unreliable**, your community can agree to give everyone longer
to contest a payment
([ADR-0011](adr/0011-oracle-tier-model-phase-1.md), clarification). The community
decides first: by a statute where one can be voted, and otherwise by the founders
together before members start trading. Then tell everyone the new times. Only
then does the operator set them, in seconds, and restart the station.
`config.toml` (§1.3) already has a `[settlement]` section: change the two numbers
in it, and do not add a second section, which stops the station from starting.
Set them longer than the defaults, never shorter, and Tier 1 no longer than Tier
2. If either rule is broken the station runs all the same, and warns when it
starts.

```toml
[settlement]
tier1_window_seconds = 259200   # 3 days instead of 24 hours
tier2_window_seconds = 432000   # 5 days instead of 48 hours
```

The new windows hold for every member. A change also reaches payments that are
already waiting: that helps whoever may contest, and makes whoever is paid wait
longer.

---

## Part 1 — Stand up the station

### 1.1 Build the software

On Debian, Ubuntu or Raspberry Pi OS, first install the tools the build needs:

```sh
sudo apt-get update && sudo apt-get install -y build-essential curl git rsync
```

Install the Rust toolchain (from [rustup.rs](https://rustup.rs)):

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"    # so this shell finds cargo
```

Then fetch and build the station:

```sh
git clone https://github.com/railroad-network/station.git
cd station
cargo build --release -p rrn-station -p rrn-cli
```

This produces two programs:

- `target/release/station` — the **daemon**: holds the wallet and ledger,
  talks to the phones. This is the thing that runs forever.
- `target/release/rrn` — the **CLI client**: your admin tool. It talks to the
  running daemon over a local socket; it only works while the daemon is up.

Install them. The commands below assume you did.

**On Linux** with systemd (Raspberry Pi OS, Debian, Ubuntu):

```sh
sudo deploy/linux/install.sh
```

[`deploy/linux/install.sh`](../deploy/linux/install.sh) copies both programs to
`/usr/local/bin`, creates the account `railroad` that the station runs as, and
installs the service and the nightly backup timer that §1.4 starts. It starts
nothing by itself. Now open a
shell as that account:

```sh
sudo -iu railroad
```

**On Linux, type every `station` and `rrn` command in this guide in that
shell**, except `rrn wallet`, which is a member's own and runs on their
computer. The station's files belong to `railroad`, so the same command in your
own shell does not find them. Commands that use `sudo`, `git` or `cargo` go in
your own shell (`exit` returns to it).

`railroad` cannot read your home folder. From your own shell, hand it a file or
take one back like this:

```sh
sudo install -o railroad -g railroad -m 600 <file> /var/lib/railroad/   # in
sudo install -o "$USER" -m 600 /var/lib/railroad/<file> .               # out
```

To let a command write straight to a FAT or exFAT USB stick, mount the stick for
it: `sudo mkdir -p /mnt/stick && sudo mount -o uid=railroad /dev/<partition> /mnt/stick`.

**On macOS:**

```sh
sudo install -m 755 target/release/station target/release/rrn /usr/local/bin/
```

### 1.2 Initialize the station

```sh
station init
```

You will be prompted (twice) for a **wallet passphrase**. Stop and choose this
carefully:

- It protects the station's identity key and, later, encrypts every backup.
- You will type it each time the station starts and each time you take a
  backup.
- **Write it down, on paper, in two places.** A passphrase that exists only
  in one person's head has already been lost twice in this project's own
  history. Part 4.2 builds a safety net for a lost passphrase, but the net
  only exists if you set it up.

`init` creates the data directory — `~/.railroad/station` by default, which in
the Linux station shell is `/var/lib/railroad/.railroad/station` (use
`--data-dir` everywhere if you want it elsewhere) — and prints your station's
address: a long string starting `rrn1…`. That address *is* the station's
identity. Inside the directory:

| File | What it is |
| --- | --- |
| `wallet.rrnwallet` | The station's identity key, encrypted under your passphrase. Irreplaceable. |
| `station.db` (+ `-wal`, `-shm`) | The community ledger: every transaction, vouch, vote, and dispute. Irreplaceable. |
| `paired_mobiles.json` | Which phones are paired. Losing it means re-pairing everyone (annoying, not fatal). |
| `config.toml` | Settings (next section). |
| `station.sock`, `marketplace_index/` | Runtime scratch; rebuilt automatically. Never back these up. |

### 1.3 Configuration

`config.toml` in the data directory. The defaults are right for a
single-community pilot; the section you may want to touch is `[mobile]`:

```toml
[network]
listen = "127.0.0.1:7400"    # station-to-station port: loopback-only is correct today
role = "writer"              # this station owns the community's log (the default)

[mobile]
listen = "0.0.0.0:7500"      # where phones connect; 7500 is what the app expects
advertise = true             # announce the station on the LAN (mDNS) so phones find it by name
# name = "Railroad Station — Maple Street"   # optional friendly name shown on phones;
                                             # omitted = a stable name derived from the address

[timers]
sweep_interval_secs = 30

[settlement]
tier1_window_seconds = 86400    # 24 hours to contest a payment
tier2_window_seconds = 172800   # 48 hours for a Tier-2 amount

# How much one member can make the station store (ADR-0054). These are the
# defaults: 4 MiB at once, and 1 MiB back each day.
# [limits]
# member_write_burst_bytes = 4194304
# member_write_bytes_per_day = 1048576
```

Your community's station is a **writer** — it owns the log, and there is exactly
one per community. A writer never pulls from other stations, so it has no
`[peers]`; if you add a peer list to a writer it refuses to start (with a message
telling you to remove the peers or set `role = "replica"`). You do not need
`[peers]` at all for a single station.

Two practical notes:

- **Firewall:** if the machine runs one, allow inbound TCP **7500** from your
  LAN. Port 7400 should stay unreachable from other machines — except from
  your configured replicas (below).
- **`advertise = true`** is what makes the station appear automatically in
  the app's "Join your community" list. Leave it on unless your network
  blocks mDNS/Bonjour — in that case members type the station's IP and port
  by hand (the app has an "Add by address" option for exactly this).

**Running a read-replica (optional).** You can run a second station as a
read-only *replica*: a warm second copy of the writer's records, useful for a live
off-site backup or an audit workstation. A replica pulls the writer's log and
re-derives from it, but **admits nothing** — every attempt to write to it (a
payment, a vouch, a courier bundle) is refused with a "this station is a
read-replica" message, so it can never accidentally fork the community. Do not
host one with a member who trades: they can read every record, and so can try
wordings of a dispute until the jury suits them (Part 5, "A disputed payment").
On the
**writer**, bind the station-to-station port to the LAN address the replica will
dial (the loopback default only serves the same machine) **and** list the
replica's IP address under `replicas` — the writer serves its chain only to
loopback and the addresses listed there, and refuses everyone else. `station
init` already wrote the `[network]` and `[peers]` sections on both machines, so
change the lines in them rather than adding a second section:

```toml
[network]
listen = "192.168.1.10:7400"   # the writer's LAN address
role = "writer"
replicas = ["192.168.1.20"]    # each replica's IP address (exact, no port, no ranges)
```

Then point the replica at the writer and set its role:

```toml
[peers]
list = ["192.168.1.10:7400"]   # the writer's station-to-station address

[network]
listen = "127.0.0.1:7401"
role = "replica"
```

A replica receives **every record on the log** — who vouched for whom, payment
memos, dispute statements, marketplace inquiry threads. The writer recognizes a
replica only by its IP address, so keep the firewall on port 7400 as well: allow
the replica's address only. The connection is not encrypted: for a replica off
your LAN, connect the two machines through a VPN or an SSH tunnel rather than
opening the port to the internet. For an SSH tunnel, keep the writer's `listen`
at the loopback default and tunnel to `127.0.0.1:7400` on the writer — the
replica then arrives from loopback and needs no `replicas` entry. Over a VPN,
list the replica's VPN address. Upgrade the writer and its replicas
together: one left behind may be unable to copy the chain. A replica that finds
its writer records a newer ledger format stops copying it and says so at the top
of `rrn status`: update the replica.

**Upgrading from a release that kept one record per content.** Delete each
replica's log and let it pull again from the start: stop the replica, remove
`station.db`, `station.db-wal` and `station.db-shm` from its data directory, and
start it. Never do this on the writer. An older replica could keep a copy of a
record, signed by someone else, in place of the genuine one. Pulling again over
the old log adds the genuine record at the end, out of order. The replica still
starts, but that log may no longer load under the community's key, which is what
it is kept for.

`station peers list` prints the role, the addresses the chain is served to, and
the peers of whichever station you run it
against, and `rrn status` shows the role at the top. A replica is **not** a
failover standby — if the writer is lost, you recover it from the encrypted
backup (§4.1), not by promoting a replica; writer succession is a later-phase
feature. A replica's log is not an exact copy of the writer's: it keeps one of
each record, in the order it received them, so its chain can differ from the
writer's, and nothing compares the two. Because the writer signs its own
settlement and governance records, a replica reads its own balance/governance
views as empty (it cannot re-derive records signed by a different station's key)
— use the replica for audit and as a spare set of records, and the writer for
balances. A replica counts no sales for the same reason, so its marketplace
listings show the stock the provider last stated, not the units left, and one
that has sold out on the writer still reads as on offer.

### 1.4 Run it

```sh
station run
```

It prompts for the passphrase (typed invisibly) and then serves until
stopped. That's the whole job: keep this process running.

`station run` checks the whole ledger's hash chain at every start and refuses
to serve one that does not verify.

It also stops at start, naming the address, if it cannot open `[network] listen`
or `[mobile] listen`. Usually another program already holds the port: free it, or
set another one in `config.toml` (a member who adds the station by address then
types the new port). Two stations on one machine need different values for both.
If you set `listen` to one LAN address, the machine must already have that
address when the station starts.

**Handling the passphrase in scripts.** `station run` also reads the
passphrase from a file named by `RRN_PASSPHRASE_FILE` (it must be mode 0600;
one trailing newline is ignored), or from the `RRN_PASSPHRASE` environment
variable. Never write the
passphrase literally on a command line or in a script — it ends up in shell
history and process listings. If you automate startup, fetch it from the OS
secret store at the moment of use, e.g. on macOS:

```sh
# one-time: store it (prompts you; nothing lands in history)
security add-generic-password -a "$USER" -s rrn-station-passphrase -w

# every start:
RRN_PASSPHRASE=$(security find-generic-password -s rrn-station-passphrase -w) station run
```

**Surviving reboots (Linux/Pi), plaintext profile.** The service that the
Linux install put in place,
[`deploy/linux/rrn-station.service`](../deploy/linux/rrn-station.service), runs
`station run` as `railroad` and reads the passphrase from
`/etc/railroad/passphrase`. Stop a `station run` you started by hand, leave the
station shell (`exit`), then store the passphrase and start the service:

```sh
sudo sh -c 'umask 077; systemd-ask-password "Station passphrase:" > /etc/railroad/passphrase'
sudo chown railroad /etc/railroad/passphrase
sudo systemctl enable --now rrn-station rrn-backup.timer
systemctl status rrn-station      # should say "active (running)"
```

If it does not, `sudo journalctl -u rrn-station -n 20` says why; after fixing
it, `sudo systemctl reset-failed rrn-station && sudo systemctl restart rrn-station`.

`station restore`, `station recovery restore` and `station encrypt-in-place` are
refused while the station runs: `sudo systemctl stop rrn-station` first, and
`sudo systemctl start rrn-station` afterwards. If the passphrase changed, store
it again with the first two commands above before you start it.

The timer backs the station up every night. Name the second place for its
copies now (§4.1).

That file holds the passphrase on disk, readable by root and by `railroad`,
whose process holds the opened key anyway — an accepted pilot-grade trade-off so
the station comes back by itself after a power cut. If that's not acceptable to
your community, skip this and start it by hand after each reboot
(`sudo -iu railroad station run`). Under the encrypted profile (§4.4) the
passphrase must not live on this disk — see there.

`Restart=on-failure` also matters while the station is up: if the station hits
an internal error it stops on purpose (exit status 70) instead of carrying on
half-working, and the restart brings it back from its log with nothing lost. A
station you start by hand needs to be restarted by hand in that case too.

**Keep its clock right.** The station times every wait by its own clock, and
refuses a phone that is more than five minutes away from it. A machine on the
internet keeps itself right. A Raspberry Pi 4 has no battery clock: after a power
cut with no internet it starts from about the time it last saved, slow by as long
as it was off. Fit a battery clock board, or after every such cut set the time
yourself before members use it, in UTC, from a watch or a phone you trust:

```sh
date -u                               # what the station thinks
sudo date -u -s "2027-01-31 18:05"    # the true time
```

Never set it ahead. A record written while the clock is fast keeps that date:
later payments start their wait only then, and a vote or jury ruling due before
then is closed. `rrn status` opens with a warning while the clock is behind the
newest record.

**Check it's alive** (on the station machine; on Linux, `sudo -iu railroad`
again):

```sh
rrn whoami        # prints the station's rrn1… address
rrn history       # the ledger log (empty at first — that's fine)
```

---

## Part 2 — Get the members on

### 2.1 Install the app

Each member installs the `app-release.apk` you distribute. The full
walkthrough — including the maintainer side of building and signing that APK —
is the mobile repo's
[`SIDELOAD.md`](https://github.com/railroad-network/mobile/blob/main/SIDELOAD.md).
The member half in one breath: get the file onto the phone, open it, allow
"install unknown apps" for the app you opened it from, tap Install.

### 2.2 Create a wallet

On first launch the app walks the member through creating their identity: a
passphrase, optional biometric unlock, and a generated `rrn1…` address of
their own. **The key never leaves the phone** — the station cannot spend,
vote, or speak for a member.

The app will nudge each member to set up **social recovery** ("Protect your
account" on the Home screen): their wallet key is split into shards held by
friends, so a lost phone isn't a lost identity. Encourage everyone to do this
in the first week, once there are a few members to hand shards to.

### 2.3 Pair each phone with the station

Pairing is a short in-person ceremony between the member and you. It's the
step that proves to the phone it's talking to the real station, and to the
station that this phone is welcome — the code comparison below is the actual
security boundary, so do it face to face, reading the code aloud.

> **Note (2027-01-01): no version of the app has been published yet.** The steps
> below are for the current app, with its 10-character code (`XXXXX-XXXXX`).
> Until you have a signed app to hand out, a new member pairs with the
> command-line wallet (§2.4, `rrn wallet pair`), which uses the same code. An app
> built before 2026-12-28 cannot pair: it shows "pairing protocol v1 is retired;
> update the app". Its 8-character code could be forged (security review finding
> RRN-A-023). One that is already paired stops working: the station refuses its
> requests as `unsupported envelope version`.

**On the phone:** after creating the wallet, the member taps **Join your
community** (or later: Settings → Station pairing). The station appears in
the list by name — or they tap *Add by address* and type the station's IP and
port 7500. They unlock their wallet; the phone then shows a **10-character
code** (`XXXXX-XXXXX`), new for every pairing attempt.

**On the station:**

```sh
station pair-mobile
```

lists the pending requests, newest first, each with its 10-character code and
the phone's `rrn1…` address. It shows the newest 50; a phone that is not listed
can still be confirmed with its address and code.

**Together:** compare the code on the phone's screen with the one the station
printed. If — and only if — they match, type the code **as the phone shows it**
(case and hyphen don't matter):

```sh
station pair-mobile <the-phone's-rrn1-address> --code <the-code-on-the-phone>
```

The station checks the code you typed against its own and refuses a mismatch,
so a request planted by someone else under another address cannot be confirmed
by mistake.

and the member confirms on their phone. Done: the phone now syncs with the
station, receives push updates, and can transact.

Confirming the pair also **enrolls** the member on the community's log
(ADR-0038). Only an enrolled member can go into debt, down to the community's
debt floor; a key nobody enrolled can spend only what it holds. That is what
stops someone minting credit by generating fresh keys and walking away from
them. Your in-person code comparison is the enrollment ceremony, so it is worth
the care.

If that key's enrollment was ended before (retired, or revoked), the station
says how and when and asks before enrolling it again, in the pending list, at
`pair-mobile` and at `station enroll`; `--yes` answers for a script. **Say no
unless you know why it ended and that nobody else holds the key.** Enrolling it
again lets every copy back in. A member can always start a new key instead.

If the codes *don't* match, refuse: something on the network answered in the
station's place. Find out what before pairing anyone.

Housekeeping commands you'll use over the community's life:

```sh
station list-mobiles                    # who is paired
station unpair <rrn1-addr>              # disconnect a phone
station enroll --list                   # who is enrolled and established, and whose
                                        # vouch anchors each
station enroll <rrn1-addr> --retire-key   # a real person's finished key
station enroll <rrn1-addr> --revoke-fake  # not a real, separate person
```

Unpairing removes a phone from the channel but **leaves the member enrolled**;
ending an enrollment is a separate, deliberate step, and **you unpair first**:
until you do, whoever holds the phone is the member and can vouch in their name.

There are two endings, and you have to say which:

| | `--retire-key` | `--revoke-fake` |
|---|---|---|
| Use it for | A lost phone that cannot be recovered, a stolen one someone else can open (§4.3), someone who left, someone who died | A fake, or a second key for one person |
| The key | Spends only what it holds, vouches for nobody, joins no electorate or jury pool drawn afterwards, and has nothing on offer | The same |
| The people it vouched for | **Keep their place** | Lose it, unless someone else's vouch holds them |
| The people who vouched for it | Lose nothing | Lose standing |

Both show what would change and then ask: the vouches the key gave in the last
30 days, who would stop being established or be held to the newcomer limit
again, how many established members remain, whether the founders would hold the
vote again, and which open proposals the key can still vote on. `--yes` skips
the question, for scripts. Read the list of vouches: one that was not the
member's own stands after a retirement.

**An ending also takes the key off the market.** Its listings leave browse and
search, and nobody can start an inquiry or a regular service with it, say yes to
one, or publish under it. Enrolling the key again brings back every listing that
has not closed or expired meanwhile. Nothing is cancelled: a payment already
accepted settles, a running service goes on being charged until somebody ends
it, and **the key can still be paid and can still accept a payment that is
waiting for it**.

Before it asks, the command names the listings, the members with a payment to
the key still waiting, and the other side of each running service. The station
tells none of them, so note the names and tell them yourself.

`--revoke-fake` is your statement, on the community's log, that the key is not
a real, separate person. Use it only when that is what you mean.

**`--revoke-fake` costs everyone who vouched for the key** (ADR-0051). Each
loses what one upheld dispute costs, 0.5 of attestation accuracy, and what those
vouches earned. A vouch that had not started to count costs the same. The
command lists them and marks who stops being established.

- **Do not end a fake just before a vote opens** unless it cannot wait. In a
  young community one ending can take the vote from several members and
  founders, usually for a week or two, and a vote opened meanwhile goes on
  without them. Waiting has its price too: a vote that opens first counts the
  fake.
- **A member cannot have themselves declared a fake.** Somebody who wants to
  leave, or says they should not have joined, is retired. Their asking is no
  evidence, and their vouchers would pay for it.
- **If you were wrong, enroll the same key again** (`station enroll <addr>`).
  The cost ends. The vouches the revocation voided do not come back, so people
  need to vouch again.
- **Tell the members it charges**, and why. Nothing else tells them.
- **This is a large power in one pair of hands.** The log shows the key, that it
  was ended as a fake, and when. It holds no reason and no evidence. Members
  have no appeal in the app: they can ask you, and you can enroll the key again.
  Agree with your organizers how you decide a key is a fake before you need to.

**What an ending does not take away.** Either way:

- a vote already open keeps its voters, so the key can still vote on it, and a
  ballot already cast still counts;
- a dispute already open keeps the jury order drawn when it opened, so the key
  can still be called;
- an emergency in force keeps the voters it started with, so the key can vote on
  every emergency proposal opened before the emergency ends, until that
  proposal's vote closes;
- while the founders hold the vote (fewer than 3 established members), a founder
  named in the charter keeps their seat, new proposals included. Treat a stolen
  founder phone as urgent and tell the others;
- the member keeps what they hold, and certificates already issued to them are
  still honored.

A vouch the key gave that has **not started to count** is the exception: after
either ending it does not start (a retired key's would if you enrolled that key
again). The command says how many there are. Have somebody else vouch for those
people.

**Running contracts.** An ending ends no contract, but it lets the other side
of each one leave at once with no fee. Tell them: see *Contracts with someone
you removed* in Part 5.

**If you revoke a fake while a vote is open**, tell your organizers at once:
which proposals the command listed, when they close, and that the fake's ballot
counts whether it is already in or arrives before the vote closes. Organizers:

1. Ask every member who can vote to vote before it closes.
2. If a proposal passes only because of the fakes, reverse it with a new
   ordinary proposal; the fakes are not among its voters. Not an emergency
   measure under an emergency they are in. For a charter amendment, wait until
   the amendment is in force before you propose the reversal: one proposed
   earlier can pass and never take effect. No amendment can be proposed during
   an emergency.
3. While an emergency is in force the fakes can vote on every measure opened
   under it, and ending it early does not close the votes already open. Weigh
   that before proposing anything under it. A new declaration does not include
   them, but it governs new measures only once the earlier emergency has ended.

Look at `station enroll --list` from time to time. Several new established
members all anchored by one person is worth a question.

### 2.4 Members without a smartphone — the CLI wallet

A member with a computer and no Android phone can still hold their own key and
transact, using the built-in `rrn wallet` (ADR-0028). It is the same identity
model as the phone — the member's key never leaves their machine — driven from
the command line, and it works offline (sign now, carry on paper or a USB stick
later).

**They learn the station's address from you, in person.** The wallet *pins*
that address, and every station-signed thing it later accepts (receipts,
certificates, the pairing reply) is checked against the pin. That in-person
hand-off is the security boundary here, exactly as the code comparison is for a
phone — so read the station's `rrn1…` address to them, don't email it.

```sh
# on the member's laptop. The wallet asks for its passphrase when it needs it
# (hidden, never in shell history); choose at least 8 characters.
rrn wallet init  --station rrn1<your-station-address>   # prints their new rrn1… address
rrn wallet pair  --url 192.168.4.1:7500                 # shows a 10-char code
```

A script can read it without echo first — `read -rs RRN_WALLET_PASSPHRASE`
(bash/zsh), then `export` it — never type it into a command line or a file.

**Confirm the pair as in §2.3:** compare the code the wallet prints with what
`station pair-mobile` lists, then
`station pair-mobile <their-rrn1-address> --code <the-code-the-wallet-printed>`.
As with a phone, confirming the pair enrolls them.
The member then runs `rrn wallet sync` to pull their nonce, balance, and any
receipts. To pay offline they `rrn wallet pay …` and `rrn wallet export qr
--out <dir>` (or `rrn wallet export bundle --out <dir>` for one raw file a
radio can carry). Both are sealed to the station the wallet names, so whoever
carries them cannot read them, and both are named for the sheet's id
(`delivery-<id>.…`). A courier carries the sheets to you, you `rrn paper ingest`
them, and the member applies the returned receipts with `rrn wallet receipts
apply`. Each receipt is sealed to its member (ADR-0047), so this asks for their
passphrase. `rrn wallet status` lists each sheet, by the id its pages print, that
still has a record waiting and whose carried answer has not been applied. An
answer that came by `sync` or `submit` names no sheet, so such a sheet stays
listed until its records are finished. Online, `rrn wallet
submit` does the whole round trip. A record the
station refuses *for now* (a confirmation that arrived before its payment) stays
pending and is retried on the next submit; `rrn wallet show --pending` says why.
A refused ordinary payment is closed instead; a certificate payment (the
payer's, or the copy its receiver carries) or the confirmation of a payment
request stays pending. See the note on refused
payments in §6.2.
`rrn wallet pay` warns when an earlier payment to the same member has no
confirmation it knows of, naming the amount, memo and date, and signs all the
same: buying twice from one person is normal. A member who uses more than one
copy of their key runs `sync` first, and it still cannot show a payment signed on
a copy that never reached the station.
If a confirmation can never succeed — say the member confirmed a payment whose
sender lost their laptop before sending it —
`rrn wallet abandon <hash>` stops carrying it.
`rrn wallet confirm` shows who pays whom before it signs; a payment *request* —
you pay — needs `--accept-debit`. It signs only a proposal it has checked: by id
against the station's copy when online, or straight from the payer's carried
voucher or payment note with `--from <file>` when not. It does not read a whole
bundle, which holds every pending payment of its author. The payer writes the
paper for one payment while it is still pending:

```sh
rrn wallet note <tx_id> --out note.txt            # a payment without --cert
rrn wallet confirm --from note.txt --unbacked     # the receiver's side
rrn wallet voucher <tx_id> --out voucher.txt      # a --cert payment (§6.1)
```

A **payment note** is not a voucher and not money. No certificate backs it, so
the receiver is paid only if the payer also delivers the payment and has the
credit (§6.1).
A certificate payment confirmed from its voucher travels with the confirmation,
so it reaches the station even if the payer never delivers it (§6.1).
That is not a revocation: a copy already carried can still be admitted.

To refuse a payment or a request, say no to it:

```sh
rrn wallet decline <tx_id>                        # or: decline --from note.txt
rrn wallet submit                                 # or export, and have it carried
```

It shows who pays whom and asks before it signs. Nothing is paid, the other
member sees it in `sync` and `transactions`, and it cannot be undone. A member
takes back a request of their own with `rrn wallet take-back <tx_id>`. A payment
cannot be taken back by the member who made it. The phone app cannot say no yet.

Before upgrading a station whose log already holds a certificate return or an
unconfirmed certificate-backed payment, check that each such certificate has
passed its expiry plus the delivery grace (`[credit]
cert_delivery_grace_seconds`, 14 days by default) and the clock-skew
tolerance, or start on a fresh log. An older version released a returned
certificate at once and stopped counting an unconfirmed payment past its own
expiry; the upgraded station holds both again, which can leave that member past
the debt floor (ADR-0040). When you upgrade the station, have laptop members upgrade `rrn wallet` too: a station can
answer with a refusal reason an older wallet does not know (such as `tx-closed`),
and an older wallet then rejects the whole receipt until it is upgraded.
Before upgrading to a version that keeps certificate-backed payments out of the
nonce sequence (ADR-0041), either start on a fresh log, or:
1. Have every member deliver their outbox.
2. Have members sign no payment until every earlier ordinary payment has expired:
   14 days covers the wallet's defaults, and anyone who set a longer
   `--expires-in` needs longer. Upgrading sooner can let a courier's old copy of
   a refused payment through, after the member has already paid again.
3. Upgrade the station and the laptop wallets together, and have each laptop
   member run `rrn wallet sync`.

Do not downgrade `rrn wallet` once a member has returned a certificate with
this version: an older wallet does not know the returned mark, lets the member
spend against the certificate, and a spend past what the return declared is
recorded as equivocation against them.
Upgrade the station before the wallets: a restored or moved wallet re-anchors
only on an answer that names the writer, which an older station does not give.
An older station also still records two records at one outbox position as
equivocation, which a newer wallet no longer steers around (ADR-0052).
A wallet home that has already signed is treated as restored the first time
the upgraded `rrn wallet` opens it, so the member reaches the writer once and
runs `rrn wallet sync` before signing again (a paper-only member included), and
any certificate it held can then only be returned. If that `sync` says the
writer has no record of the key and the home has nothing left to deliver
(every record it signed was abandoned before it arrived), and nothing signed
with the key elsewhere is still being carried, the member runs
`rrn wallet sync --start-new-chain`, which continues the chain above the
positions the home already used. A member
who loses the laptop rebuilds their key from their recovery circle with
`rrn wallet recover` (§4.3).

**Two things the member must understand.** First, **back up with
`rrn wallet backup <folder>`**, into a new or empty folder, not just the key
file — the outbox, its cursors and any refused payment still on record live
beside the key, and a backup of the key alone loses them. The backup is already
marked restored: a wallet restored from it signs nothing until
`rrn wallet sync` reaches the writer. To restore, copy that folder to the wallet home's path (`~/.railroad/wallet` by default), or
point `--home` at it. Second, **full-disk encryption is their responsibility**: the wallet
encrypts its key file, but the decrypted key is in memory while a command runs.
**After any restore, sync before signing.** Whenever a member restores a
backup, however they restore it, they reach the writer and run
`rrn wallet sync` before they sign anything, and run it again if the wallet
asks. This works on every filesystem: if the station has seen newer records
from this key than the restored chain holds, the wallet finds itself behind the
station, stops, and re-anchors on the station's head at the next `sync`, so a
restore can take two. Restore only once everything the old copy signed has
reached the station: records it signed that are still being carried on paper,
radio or SMS are invisible to the station and to the wallet, so a bill paid
again can be paid twice.

**If a wallet is used from two copies.** It is no offence: each record is judged
on its own, whichever copy signed it (ADR-0052). `rrn wallet sync` says so when
it finds that another copy has signed, by an entry in the outbox chain that
this wallet did not sign, or a payment number it did not use, such as a payment
from the member's phone. For an entry it asks for a second `sync` before it
signs again, and certificates held there can then only be returned. It lists
the payments still queued. From then on `rrn wallet abandon <hash>` stops
sending an ordinary one, for when the other copy has already paid that bill. A
copy already handed to a courier can still arrive, so until it is settled the
wallet signs that receiver only a payment that excludes it. `abandon` also
names any payments queued after it that can be refused for it.

What to tell members:

- **Use your wallet on one device.** Two copies can have payments refused, can
  cost a laptop the use of its certificates, and can pay one bill twice. A
  certificate used from both copies can still cost your standing (§6.1).
- **A member who wants offline credit keeps the wallet on the laptop**, not on
  the phone: only the laptop can spend a certificate.
- **If the wallet says another copy has signed and it was not you**, someone
  else has your key. Tell your operator now, who ends it (§4.3). The station
  does not freeze it for you.
- **The warning can be missing.** It does not find every other copy, and a
  member who only uses paper never gets it.

The wallet also notices a restore by itself. For each key, it records the
latest outbox position on this machine outside every wallet home, in a small
*guard* folder (`~/.local/state/rrn/wallet-guard` on Linux,
`~/Library/Application Support/rrn/wallet-guard` on macOS). A home restored,
copied or rolled back no longer matches that record, a home copied or moved to
another folder or machine is caught as well, and the wallet refuses to sign
until that `sync`. Keep the guard folder out of backups: a guard restored
together with the home could not catch that restore. On macOS the wallet sets
Time Machine's sticky exclusion attribute on it (the one `tmutil addexclusion`
sets). The wallet also puts a `CACHEDIR.TAG` file in it. borg and
restic skip a folder holding that file only when run with `--exclude-caches`,
and GNU `tar` likewise. Turn that option on, or exclude the guard folder by
name in any other backup tool (`$XDG_STATE_HOME/rrn/wallet-guard` when
`XDG_STATE_HOME` is set on Linux). Losing it costs one `sync`. Only one
`rrn wallet` command runs at a time for each key on a machine. Two gaps remain,
and the sync before signing is what covers them. A whole-machine snapshot rolled
back with the guard in it goes unnoticed. Records an older copy signed that are
still being carried on paper, radio or SMS are invisible to the station and the
wallet, which is why you restore only once everything has arrived. Certificates do not carry over a restore: the backup's record of
what was spent against them may be out of date, so return them
(`rrn wallet cert return`) and request new ones. Such a return declares the
whole cap spent, so its headroom stays reserved until the certificate's
admissibility boundary (its expiry plus the delivery grace and the clock-skew
tolerance) rather than coming
back at once. The wallet enforces this after a restore it notices. A key that has only ever been used on a phone starts its
laptop chain with `rrn wallet sync --start-new-chain`.

**Members who never pair** — someone who only ever transacts on paper, or only
over radio — still need enrolling before they can go into debt. Do the same
in-person check you would for pairing (they show you their `rrn1…` address,
from their wallet, face to face), then:

```sh
station enroll <their-rrn1-address>
```

Until then they can receive, and spend what they have received, but not go
below zero.

**If the address is wrong, or the community moves to a new station,** the member
does not need a new wallet. `rrn wallet station` shows the address and whether a
pairing, certificate or receipt has proved it. `rrn wallet station
rrn1<the-right-address>` changes it: it shows both, lists the payments the old
one may have admitted, and asks. The outbox is kept and `rrn wallet export` works
at once; the member pairs again and runs `rrn wallet sync` before signing. Read
the new address to them in person, as the first time: whoever holds its key
answers as their station. Certificates the old station issued are not spent at
the new one.

### 2.5 What members can see of each other — tell them

Tell each member this before they join.

- **A balance and a payment history are private between members.** The station
  answers each paired member about their own money only.
- **A stock count is not private.** Every member can see how many units a goods
  listing has left, so they can see when one sells.
- **A disputed payment is seen by the people in it.** The two sides see the
  payment and what each said. So does a member called to judge it, from the call
  until the case closes, and on an appeal so do the members who can vote, while
  the vote is open. Once it has closed, only the two sides can read it. Nobody
  else is told it exists. A juror sees only their own
  ruling until the jury has ruled; after that the count is shown, and no member
  is told who ruled which way.
- **That someone went past an offline certificate is not private.** Every member
  can see who is accused, on what basis and where the case stands. The proof is
  enough of the payments made on the certificate to show it, with their notes,
  and the certificate's return where that is what they went against. It is shown
  only to the accused, the members those payments were to and the jurors. Two
  copies of one wallet that sign different records at the same place in its
  outbox open no case (ADR-0052).
- **A record on its way to the station is sealed to the station.** Paper, a
  file, a text message and the radio carry it so that only the station opens it.
  A voucher, a payment note, a certificate card and a recovery piece are **not**
  sealed, so whoever holds one can read it (Part 5, §6.3).
- **Standing is public.** Every member can see another's band, their score
  rounded down to a half point, and every listing with its price.
- **Whoever runs the station can read everything:** every balance, payment and
  note, and how every juror voted. So can anyone who hosts a read-replica (§1.3), and anyone who can open a
  backup (§4.1) or copy the station's database. Choose who that is with care,
  and name them to your members.

---

## Part 3 — Found the community

A community exists once its **Charter** is ratified: the founding document
naming the community, its principles, its guaranteed rights, and its
founders. Until then, phones can pair and look around, but governance and
disputes have nothing to stand on. Found the community as soon as the
founders' phones are paired.

**Why founders matter beyond ceremony:** membership standing is earned
through trade and vouches with other enrolled members, at most one credited
event per week in each kind, so nobody is established in under 49 days
(ADR‑0038). Standing also needs a chain of vouches back to a founder: the
founders the Charter names are the community's **roots of trust**, and each
must first earn standing like everyone else before their vouch can anchor
anyone. To avoid a dead zone where nobody can vote or sit on a dispute jury,
the network runs a **bootstrap grace** (ADR‑0015): while the community has
fewer than three established members, the electorate is the founders plus
whoever is established. Your founders *are* the functioning government of the
early community — for at least those first 49 days — and the app shows a
banner while this grace is active.

**Name five founders, each with their own phone.** A founder signs the Charter
on their phone (`rrn wallet` cannot sign one). A proposal is published only
when three eligible members besides its author co-sign it, or all the others
where fewer than four are eligible. While the founders hold the vote, a founder
keeps their seat and counts towards that number even when their key is lost for
good, and no command takes the seat away. So where the Charter names three, one
lost key leaves one person to co-sign where two are needed, and where it names
four, two where three are needed. Such a community can publish no proposal
until other members become established, which takes at least 49 days. Five
survive one lost key, not two. The station's own address, if you add it
(below), is one of those names, and co-signs only when the operator does it at
the station: then five people and the station survive two lost keys, and four
and the station only one. Name five people all the same, so that one lost phone
does not leave you leaning on the operator. Have each founder set up their
recovery circle at once (§2.2), so that a lost phone need not mean a lost key.

**Vouch early.** A vouch from someone who has no standing yet waits, and
starts by itself once they are vouched for and reach 2.0 (ADR‑0050), so nobody
has to vouch twice. Ask founders and members to vouch for the people they know
as soon as those people are paired: a vouch given before pairing never counts.
Tell them to vouch only for someone they know to be a real, separate person: a
key you later end as a fake costs everyone who vouched for it (section 2.3).
Nobody can open the door until a founder reaches 2.0, and standing comes from
being paid as well as from paying, so **founders need to be paid most weeks,
not only to pay**. `rrn wallet vouch` says whether a vouch counts yet; the
phone app does not.

**Choose the community's name with care: it can never be changed.** It is the
`--community-id` below, members see it in place of "Your community", and no
amendment alters it. It may be at most 64 bytes, and may not be empty, hold a
line break or other control character, or be `rrn-phase0`, which stands for a
community with no name; `rrn` refuses one that breaks this before anyone signs. A mistake can be corrected only while the Charter is still pending
(`--replace`, below).

Vouches and listings carry the name. Before the Charter is adopted they carry a
fixed placeholder, and those already on the station stay good afterwards. From
then on the station takes a new one only under the community's name. The phone
app and `rrn wallet` ask the station for it as they sign; anything that signs
another name, such as an older wallet, is told to sync and sign again, and needs
updating if that does not help.

### Option A — solo bootstrap (station is the only founder; trials only)

One command, no ceremony:

```sh
rrn governance charter-init \
  --community-id maple-street-commons \
  --principle "Mutual aid before profit" \
  --principle "Decisions in the open" \
  --right "Any member may contest a transaction"
```

Quick, but it makes the station wallet — i.e. you, the steward — the sole
founder, and therefore the whole grace-period electorate. **A solo-bootstrap
community never leaves grace** (ADR‑0038 §12): the station's own identity is
never a root of trust, never anchored and never established, so with no other
founder nobody can ever be anchored, and you remain the only voter and the
only juror indefinitely. Use it for a technical trial only, never for a real
community — use Option B.

### Option B — the founding ceremony (recommended)

Founders keep their keys on their own phones and sign the Charter there —
nobody's key ever leaves their device. Pair every founder's phone first
(Part 2.3), then open the ceremony from the station:

```sh
rrn governance charter-begin \
  --community-id maple-street-commons \
  --principle "Mutual aid before profit" \
  --principle "Decisions in the open" \
  --right "Any member may contest a transaction" \
  --founder <station-rrn1-address> \
  --founder <alice-phone-rrn1-address> \
  --founder <bob-phone-rrn1-address> \
  --founder <carol-phone-rrn1-address> \
  --founder <dan-phone-rrn1-address> \
  --founder <erin-phone-rrn1-address>
```

(Founder addresses: each member can read theirs off their app; paired phones
also show up in `station list-mobiles`. Including the station's own address
makes it co-sign immediately — leave it out for an all-phones founding. The
station keeps its grace seat if you include it, but it is never a root of
trust, so it does not count toward the people who can anchor new members.
Include it only if the operator should be able to propose from the station;
whoever runs it then holds a founder's seat while grace lasts.)

Each phone-holding founder then opens the app: **Community → Governance**
shows a *"Sign the founding charter"* nudge. They review the Charter — it
must say exactly what was declared above — and tap **Sign**.

The Charter publishes automatically once **75% of the declared founders**
(rounded up) have signed. Watch progress from the station:

```sh
rrn governance charter-status    # who has signed, threshold, body
rrn governance charter           # the effective Charter, once ratified
```

When it flips to published, the phones' Governance screens show
**Ratified** — your community exists.

**Starting over before it is ratified.** For a typo, a wrong founder address or
a founder who declines, run the whole `charter-begin` command again with the
corrected values and `--replace`. It drops the pending Charter, prints who had
signed it, and begins again. No signature carries over, so tell every founder to
close the app's Charter screen, open it again, read the text and sign. If the
app says the charter changed, they tap **Read the new version**. A founder
station signs the new `body_hex`. The app does not show when a text was written,
so a founder whose words did not change sees the same page and is asked to sign
it again.

Once the Charter is ratified, `--replace` is refused: a Charter changes only by
amendment.

**Starting a proposal.** A member who can vote starts a rule in the app, either
a statute or an administrative rule, and members co-sign and vote there. A
measure under an emergency is proposed in the app too (6.5). `rrn wallet` can
vote, and cannot start or co-sign one. The operator can propose at the station
with `rrn governance propose`, while the station's own wallet is a voter, which
means the Charter names it as a founder and fewer than three members are
established. No tool writes a Charter amendment. Where one is on the station, the
app lists what it changes above the author's words, and members co-sign and vote
on it there. It offers neither when it cannot make that list, when the amendment
can never take effect, or when the Charter it replaces is no longer the one in
force. For disputes, see *A disputed payment* in Part 5.

---

## Part 4 — Protect the community (do this now)

The station directory holds the only copy of your community's history and
the key that is its identity. Three failure modes will eventually visit any
long-running community: the machine dies, the passphrase is lost, or both at
once. Each has a prepared exit — but only if you prepare it **before** the
failure. Both preparations together take about fifteen minutes.

### 4.1 Backups

```sh
station backup
```

Safe to run while the station is serving (the ledger is snapshotted
consistently, no downtime). It verifies your passphrase, then writes a single
**encrypted** archive, `station-backup-<timestamp>.rrnbak`, bundling the
wallet, the ledger, the paired-phones list, and the config. Use `--out` to
choose the destination.

Because the archive is encrypted, it is safe to copy anywhere convenient —
a USB stick in a drawer, another machine, a cloud drive. What it is *not*
safe to do is keep the only copy on the station machine itself.

#### The nightly backup (Linux)

The timer from §1.4 runs `station backup` at 02:30 every night, while the station
serves, into `/var/lib/railroad/backups`. There is one file for each day of the
month, such as `station-backup-1a2b3c4d-day-07.rrnbak`, where `1a2b3c4d` names
the machine, so two machines can share a second place. Nothing is deleted: a
file is replaced a month later, and only by a newer complete one. Each is about
the size of the ledger, so keep room for 31. A machine that was off at 02:30
backs up when it next starts, and a run that fails is tried again every hour
until one succeeds. A restart of the machine ends those tries, so look at
`rrn status` after one. The script it runs is
[`deploy/linux/backup.sh`](../deploy/linux/backup.sh). (If you set the service up
before the timer existed: `sudo systemctl enable --now rrn-backup.timer`.)

A backup that stays on the station machine is lost with it, and nothing is sent
anywhere until you **name a second place**. Use one of these. Each adds a line to
`/etc/railroad/backup.conf`, and of two lines with the same name the last one
counts.

*A drive mounted on this machine*, such as a USB stick formatted FAT or exFAT.
These lines mount it for `railroad`, now and after every reboot:

```sh
lsblk -f                        # find the stick's UUID
sudo umount /dev/<partition>    # if the desktop opened it; "not mounted" is fine
echo 'UUID=<uuid> /mnt/stick auto uid=railroad,nofail 0 0' | sudo tee -a /etc/fstab
sudo mkdir -p /mnt/stick && sudo systemctl daemon-reload && sudo mount -a
echo 'RRN_BACKUP_COPY_TO=/mnt/stick' | sudo tee -a /etc/railroad/backup.conf
```

*Another machine you reach over SSH*, with `rsync` installed on it. The timer
cannot type anything, so the key it logs in with has no passphrase:

```sh
sudo -u railroad -H ssh-keygen -t ed25519 -N ''        # press Enter at the file name
sudo -u railroad -H ssh-copy-id <user>@<host>          # check the fingerprint; asks for that account's password
sudo -u railroad -H ssh <user>@<host> mkdir -p rrn-backups
echo 'RRN_BACKUP_COPY_TO=<user>@<host>:rrn-backups' | sudo tee -a /etc/railroad/backup.conf
```

Then run it once and look:

```sh
sudo systemctl restart rrn-backup   # runs now, even while a retry is waiting
sudo -iu railroad rrn status     # last nightly backup: 0 h ago, copied to …
```

**When it fails**, `sudo journalctl -u rrn-backup -n 20` says why, and `rrn
status` goes on showing the age of the last backup that finished, marked
`OVERDUE` after 36 hours. Nothing tells you unless you look, so look at `rrn
status` every week.

**What protects the copy.** The archive is encrypted under the station passphrase
(and to the station key, for key recovery, §4.2), so the second place needs no
encryption of its own. The passphrase is its only protection there: whoever holds
a copy can try passphrases against it for as long as they like. Choose a long one
and never keep it beside the copies. The SSH key on the station can also change
or delete what is in that account, so use an account that holds nothing else, and
now and then take a copy somewhere the station cannot reach.

**To restore from a nightly copy**, take the newest one (`ls -t` lists newest
first), hand it to `railroad` (§1.1), and restore it as below. Then do the review
that follows every restore, `station restore-review`: the station holds members
out until you confirm it.

Restore checks that the archive was signed by this station's key and verifies
every ledger entry before it replaces anything; a forged or damaged archive
is refused and no file is replaced. Stop the station before you restore. Only
one station process may use a data directory at a time, so `station restore`,
`station recovery restore`, `station encrypt-in-place` and a second `station
run` are all refused while the station runs. The operating system releases
the lock on `station.lock` when the process ends, after a crash or a power
cut too, so never delete the file. A command run with `sudo` leaves files
that the station cannot open: give the whole directory back to the user it
runs as (`sudo chown -R <user> <data-dir>`). The directory must be on a disk
that supports file locks. On one that does not, these commands stop with an
error that names the lock file. If a restore is cut short (a power loss,
say), the station refuses to start until you run the same restore again with
`--force`.

A pilot-grade routine:

- **On Linux, the nightly backup** above, with a second place named.
- **Without it, weekly by hand**: run `station backup`, copy the archive off the
  machine, and keep the last three or four.
- **Before any software upgrade**, run `station backup` too.
- **Once, early on: rehearse the restore** into a scratch directory so you
  know it works and you know the passphrase does too:

  ```sh
  station restore station-backup-<timestamp>.rrnbak --data-dir /tmp/restore-drill
  rm -rf /tmp/restore-drill
  ```

To actually restore after losing a machine: install the station software on
the new machine (Part 1.1), then

```sh
station restore <archive>
```

Restore refuses to overwrite an existing station unless you add `--force`.
It restores everything, pairings included. The ledger resumes from the
snapshot: anything transacted after your last backup is gone, which is why the Linux
install backs up every night. Elsewhere, back up by hand at least weekly.

**Review who can act before members connect.** A backup also forgets every key
you unpaired, retired or revoked after it was taken. Those keys are paired and
enrolled again, and a thief's copy would sync and pay. So a restored station
refuses phones, radio, SMS and carried deliveries until you confirm. A phone
reads this as a busy station: it keeps its pairing and tries again.

The restore prints the time of the newest record in the backup and every key
that is paired or enrolled, with its role and when it was last seen. If the
restore replaced station files that were still readable (`--force` over the old
data directory), it marks the keys those files had shut out. It cannot mark
anything on a new machine, so write down each unpairing and ending somewhere the
station machine does not hold.

Start the station first (`sudo systemctl start rrn-station`, or `station run`
by hand), then in the station's shell:

```sh
station restore-review             # the list again, at any time
station unpair <addr>              # for each key you had shut out
station enroll <addr> --retire-key # or --revoke-fake
station restore-review --confirm   # let members in
```

A key with no mark may still be one you shut out. A member who paired after the
backup pairs again, and is let in once you confirm.

**While the station waits for you, nothing moves.** No payment settles, no
dispute closes and no service is charged. From the moment you confirm, every
payment still waiting gets its whole window again, 24 hours or 48 for a Tier-2
amount, to settle and to be disputed. Service charges wait 24 hours, and no
provider can end a service until then. The command prints the time it counts
from, which is this machine's clock: if it warns that the clock is behind, set
the clock before you confirm.

**Tell every member that you restored**, when you confirm and the date of the
backup:

- Anything done after that date is gone, and has to be done again.
- A payment or request answered after that date waits again. Answer it again:
  yes, no or take-back.
- A dispute raised after that date is gone too, and the payment it froze waits
  again. Raise it again within the window.
- A service ended after that date is running again. End it again, best within
  24 hours, before anything is taken. It is still charged for every period up to
  the new ending, those after the first ending included: the provider pays
  those back.

A dispute that was already in the backup keeps its own time limits. The review
lists the ones whose time has run out, which close as soon as you confirm. Note
them and tell those members: if the outcome is wrong, the two can agree a
payment back. An emergency measure still expires on its date, and a vote whose
time ran out is counted on the ballots in the backup.

### 4.2 Key recovery — the lost-passphrase net

A backup you can't decrypt is a paperweight, and the archive is (rightly)
encrypted under the passphrase. So the station also supports **social key
recovery** (ADR‑0016): the station's key is split into shards sealed to
trusted members' phones. A threshold of them, cooperating in person, can
reconstruct the key — which also unlocks any backup archive, passphrase or
no passphrase.

**Arm it** as soon as you have a few paired members you trust:

```sh
station recovery setup \
  --threshold 3 \
  --holder <alice-rrn1-address> \
  --holder <bob-rrn1-address> \
  --holder <carol-rrn1-address> \
  --holder <dan-rrn1-address> \
  --holder <erin-rrn1-address>
```

Rules of thumb: **3-of-5** is the sweet spot for a small community — no
single holder (or pair of holders) can act alone, and losing one or two
doesn't sink you. Holders must be paired members; pick people unlikely to
leave together.

The command prints a **QR code per holder**. Each holder scans theirs, in
person, with the app: **Settings → Shards you hold → scan**. The phone
stores the shard; the holder needs to do nothing else, possibly for years.
If a holder leaves the community, **re-run `setup`** with a new roster.
(`station recovery status` shows the current roster;
`station recovery show-shard <addr>` re-displays one QR for redelivery.)

**Re-running `setup` does not void the old shards.** It splits the same key
again: old and new shards cannot be mixed, but a threshold of old ones still
rebuilds the station key. So after changing the roster:

- ask every former holder to forget their shard (**Settings → Shards you
  hold**);
- a holder who stays scans the new shard and confirms that it replaces the old
  one;
- if a threshold of former holders may have kept theirs and you cannot trust
  them, treat the station key as exposed. No command changes a station's key,
  so the only way off it is a new station with a new key and a new ledger.

**Use it** the day the passphrase is gone. On a Linux station with the
plaintext profile, look first in `/etc/railroad/passphrase` (`sudo cat`).
Otherwise gather a threshold of holders in one room. Stop the service before you
run either command, and afterwards store the new passphrase and start it (§1.4):

```sh
station recovery restore                        # passphrase lost, data dir intact
station recovery restore --from-backup <archive>  # machine AND passphrase lost
```

The command prints a **request QR**. Each holder opens **Settings → Shards
you hold → Help someone recover**, scans the request, checks that the
station address shown is really yours, unlocks with their own passphrase,
and their phone displays a **response QR**. Scan each response with any QR
reader and paste the resulting `rrnrecover-resp:…` lines into the waiting
command. (The responses are sealed to this recovery session — they're safe
to relay over chat if a holder can't attend, as long as you trust the
request QR reached them intact.) With enough responses in, you choose a
**new passphrase** and the station is yours again. Take a fresh backup
immediately — the old archives still answer only to the old key wrapping.

A wrong or outdated response does not stop the recovery, as long as a threshold
of good ones are in: the station says which response it did not use, which means
some holder's piece is out of date or wrong, so arm recovery again. So gather a holder or two more than the threshold.

`--from-backup` restores the ledger and pairings; the archived `config.toml` is
written beside as `config.toml.restored` for you to review — it is never adopted
automatically. Archives made before this release are unsigned and the
lost-passphrase path refuses them: take a fresh backup after upgrading.
A restore from a backup holds members out until you review who can act (4.1).

### 4.3 The disaster table

| What happened | What saves you | Prepared by |
| --- | --- | --- |
| Station machine dies | `station restore <archive>` on a new machine, then `station restore-review` | 4.1 backups |
| Passphrase lost, machine fine | `station recovery restore` (re-keys in place) | 4.2 recovery |
| Machine dies **and** passphrase lost | `station recovery restore --from-backup <archive>` | both |
| A member loses their phone | The member rebuilds their key from their circle: **Recover an existing identity** in the app, or `rrn wallet recover` on a laptop | each member, in-app |
| A member's phone or laptop is stolen | `station unpair <addr>` **first**. The member recovers and re-pairs only if nobody else can open the stolen wallet; otherwise, the next row | — |
| A member cannot get their key back, or someone else can open it | `station unpair <addr>`, then `station enroll <addr> --retire-key`; pair the new key | — |
| A member rebuilds a key you retired, with Commons still on it | `station pair-mobile <addr> --code <code> --money-only`, they pay their new key, then `station unpair <addr>` | each member's recovery circle or backup |

The first three rows protect the *community*. The other four protect a
*member* — which is why nudging everyone through in-app social recovery
setup (Part 2.2) is steward work too.

**Recovering a member.** A member who lost their phone rebuilds their key on a new
device with the same social-recovery circle that armed it — the reconstruction
runs entirely on the member's device and never touches the station (their key is
theirs alone). On a new phone: **Welcome → Recover an existing identity → From my
recovery circle**, then scan at least the threshold number of holder responses.
On a laptop: `rrn wallet recover --station rrn1<station> --address rrn1<theirs>`,
which prints a request QR and a 16-character **ceremony fingerprint**
(`XXXX-XXXX-XXXX-XXXX`) for the holders to confirm, then reads their pasted
responses. Either way the recovered wallet is
treated as restored — it refuses to sign until one `rrn wallet sync` (or the
app's first sync) re-anchors it. Every holder must confirm all four groups of the
fingerprint before contributing — in person, or, when the request was sent as a
message, by reading the code back over a voice call to a number they already
had; a code sent along with the request proves nothing. A recovery request is
exactly as trustworthy as the person showing it. A holder whose app shows a
shorter code must update the app before responding. See the member docs for the step-by-step.

**A stolen phone or laptop**, or a lost one somebody may have found. `station
unpair <addr>` **first, at once**. The thief holds a copy of the member's key,
and recovery rebuilds that same key. The station pairs by key, so once the
member pairs it again, the thief's copy is accepted again too. (After the key
is retired or revoked, pairing or enrolling it asks you first: say no for a key
somebody else can open.) Ask before
anyone recovers: **can someone else open the stolen wallet?** Treat it as yes
if they may know or guess the passphrase, if the app or wallet was open when it
was taken, or if you are not sure. With **Sync while the app is closed** on, a
phone also holds a copy of the key that needs no passphrase, so a thief able to
get past the phone's lock or break into it counts as yes.

- **No:** the member recovers the same key and pairs again, and keeps their
  address, balance and standing. From a laptop, first make sure everything the
  old one signed has reached the station: a payment still on paper or radio can
  be made again from the new laptop, and then paid twice (§2.4). The stolen
  copy stays a copy of their key: if they later learn it was opened, retire the
  key then.
- **Yes:** do not recover and pair that key again. Retire it and start a new
  one, as below.

**What a thief who has the key can still do.** Unpairing stops them syncing,
vouching, and ruling or voting on a dispute. Records the key signs can still
arrive by paper, bundle or radio. Until the enrollment ends, that lets them pay
down to the debt floor in the member's name, and propose, co-sign and vote.
After the key is retired they still have what it holds (including anything paid
to it later), any certificate already issued to it, and the votes and founder's
seat listed in section 2.3. They can also still confirm payments to it, and
contest or answer a dispute over its payments. Vouches made before you unpaired
stand after a retirement; read the list the command shows.

So tell members to stop paying the old address: the station still takes those
payments, and the thief can still accept the ones waiting. The command that ends
the key names who has one waiting and who has a running service with it. Anyone
paying it under a recurring contract may end it at once, with no notice and no
fee: see *Contracts with someone you removed* in Part 5. The old key's listings
leave the market, and the member writes them again under the new key. If the member held recovery
pieces for others (a member's key, the station key, the encrypted volume),
tell those owners to set their circles up again (§4.2): the member no longer
has the piece, and a thief who opens the wallet does.

**A member who cannot recover** (no circle, or not enough holders), **or whose
key someone else can open**, starts again with a new identity. Unpair the old
key, retire it with `station enroll <old-addr> --retire-key`, and pair (or
`station enroll`) the new one. Use `--retire-key`, not `--revoke-fake`: the
person is real, and the people they vouched for keep their place (section 2.3).
Any debt stays on the old key — the debt floor bounds it — and the new key
starts from zero, so an established member vouches for it again. A founder's new
key is not a founder's. The new key needs its own recovery circle.

**Commons left on a retired key.** What the old key held stays on it, and only
a holder of the key can move it. If the member later rebuilds it (from their
circle, an export or a backup), let them pay it to their new key without
enrolling the old one again, which would give every copy of it its credit and
its vouches back:

1. On their laptop, rebuild the old wallet in a folder of its own, beside the
   one that holds their new key:
   `rrn wallet --home <old-folder> recover --station <station-rrn1> --address <old-addr>`,
   or `rrn wallet --home <old-folder> init --station <station-rrn1> --restore <file>`.
   Then run `rrn wallet --home <old-folder> pair --url <host:port>`. Do not pass
   `--force`, which overwrites a wallet.
2. On the station: `station pair-mobile <old-addr> --code <code> --money-only`.
   It says what this allows and asks. The wallet prints this command without
   `--money-only`: add it.
3. `rrn wallet --home <old-folder> sync`. If it says the station has no record
   of this wallet's outbox (a key that was only ever used from a phone), run it
   again with `--start-new-chain`.
4. `rrn wallet --home <old-folder> pay <their-new-addr> <amount>`, then
   `rrn wallet --home <old-folder> submit`. They confirm it with the new key,
   and it settles as any payment does.

   Once the community is past bootstrap grace (section 2.3), a new key cannot
   confirm a payment of 5 Commons or more until it is established (ADR-0011).
   Pay in parts of 4.99 or less, and have them confirm each one.
5. On the station: `station unpair <old-addr>`.

**Check before step 2.** Do it only for the person the key belonged to, known to
you, in front of you, with the code on their own device. Having the key proves
nothing: a thief with a copy has it too, and would see the balance and payments
and take the money. If a thief may have a copy, do not wait, because the thief
can still pay it out by paper.

The paired device can see the key's balance and payments and send payments of
what it holds. It cannot accept a payment, vouch, vote, dispute, use the market,
spend a certificate or go below zero. `station list-mobiles` marks it
*money only*. It works for a retired key only, never for one revoked as a fake.
If the key held an offline spending certificate, the station holds the unspent
part of it back until it runs out, up to 21 days after it was issued by default.
A payment of that part is refused as `not-enrolled`. Wait and pay again; do not
enroll the key to get round it.

These steps are tested with the laptop wallet. From its code the phone app can
send a payment through such a pairing too, while its other screens show a
refusal; nobody has tried it on a phone.

### 4.4 Seizure resistance — the encrypted profile (optional, Linux)

By default a station stores its database in the clear: only the wallet's secret
key is encrypted. A powered-off station that is seized or imaged hands over the
whole community — every balance, memo, and who-vouched-for-whom. If your
community faces that threat, the **encrypted at-rest profile** (ADR-0024) turns a
powered-off node into an encrypted brick: the ledger, the wallet, and the radio
identity all live inside a LUKS2 container whose key is **held by members, not
stored on the machine**. No single person — and no seized machine — can open it.

**The trade is real, and you choose it knowingly.** Every power loss (a blackout,
an unplugged cable, a reboot) makes the station a locked brick until **K of your
N key-holders gather to run an unlock ceremony**. Where holders share a building
that is minutes; where they are dispersed it can be a scheduled meetup — days.
So:

- **A UPS is close to mandatory.** It turns brownouts and blips — the *common*
  cause of downtime — into non-events, and shuts the station down cleanly on low
  battery. Without one, ordinary power flicker means a ceremony.
- **This profile is Linux-only** (it uses the kernel's `dm-crypt`). macOS and
  other hosts run the plaintext profile.
- **There is no operator-passphrase shortcut.** A passphrase one person knows is
  exactly what coercion extracts — the member-held quorum exists to remove that
  single seizable human. If you want single-operator unlock, you want the
  plaintext profile; use it honestly.

**Before you turn it on — hardening the host** (do these first; the encryption is
only as good as the machine around it):

```sh
# Disable swap (or use encrypted swap) so VMK bytes / DB pages never page out:
sudo swapoff -a          # and remove swap from /etc/fstab
# Suppress core dumps so a crash can't spill plaintext to disk:
echo 'kernel.core_pattern=|/bin/false' | sudo tee /etc/sysctl.d/50-no-cores.conf
# Keep logs off any plaintext partition (journald to volatile storage is fine).
```

**Privileged helper commands.** `encrypt-in-place` and `unlock` drive the kernel's
`cryptsetup`/`losetup`/`mount`/`mkfs.ext4`/`chown` via `sudo -n` (the daemon itself
stays unprivileged). The Linux install (§1.1) runs the station as `railroad`, so
give that user a **scoped** sudoers rule for exactly those tools — do not grant
blanket sudo:

```
# /etc/sudoers.d/rrn-station  (visudo -f), for user "railroad":
railroad ALL=(root) NOPASSWD: /usr/sbin/cryptsetup, /usr/sbin/losetup, /bin/mount, \
    /bin/umount, /sbin/mkfs.ext4, /bin/chown
```

Be honest about the residual: granting `mount`/`chown`/`cryptsetup` to a user is
close to root-equivalent on that host. This is the trade for a code-driven,
testable key ceremony; a community that wants a smaller privileged surface can run
the ceremony as root interactively instead of via a service account.

**Turn it on — one-way migration.** Take a backup first, stop the service
(`sudo systemctl stop rrn-station rrn-backup.timer rrn-backup.service`),
then migrate. You need each key-holder's
`rrn1…` address (they read it from their wallet app), and every key-holder must
be present, with their phone, for the whole command:

```sh
station backup --out /media/<usb>/before-encrypt.rrnbak   # separate removable media — never the node's own card or disk
station encrypt-in-place \
    --holder rrn1<alice> --holder rrn1<bob> --holder rrn1<carol> \
    --holder rrn1<dave>  --holder rrn1<erin> \
    --threshold 3
#   → provisions the container, moves the wallet + ledger inside, splits the
#     Volume Master Key 3-of-5, prints a QR per holder to scan into their
#     wallet, prints the VMK address, and waits. Type the last 6 characters of
#     the VMK address once every holder has stored their QR. Only then does the
#     station switch to the encrypted profile. The volume is left unlocked so
#     you can `station run` right away.
```

`encrypt-in-place` asks for a **new** station passphrase: the old one may have
sat in `/etc/railroad/passphrase` on this disk, and it still opens every
archive made before the migration. Restoring a pre-migration archive brings
back the wallet sealed under the old passphrase, and every archive made after
that restore opens under the old passphrase again. Keep the pre-migration
archive only until your first post-migration backup restores in a drill, then
destroy it, along with `/var/lib/railroad/backups` and the nightly copies made
before the migration, at the second place too.

Have each holder scan their QR **in person**. Their phone stores it as an
ordinary recovery shard (it will read "a shard for `rrn1…`" — that is expected).
Do not type the address characters until every holder confirms the shard is
stored: from the switch on, those shards are the only way to unlock the station.
If a holder is missing or a scan fails, press Ctrl-D instead. The station stays
on the plaintext profile with its wallet and ledger unchanged, the half-built
container is removed, and the shares already printed become useless. (If a shell
or process still holds the volume open, the container stays; `station status`
then prints the teardown.) Rerun it when everyone is there.

Ctrl-D is the only clean way out. If the command stops before you confirm
(Ctrl-C, a crash, a power loss), the plaintext station is still intact, but the
half-built container stays beside it, mounted unless the machine restarted. `station status`, `station run`
and a rerun of `encrypt-in-place` then refuse until you run the teardown that
`station status` prints. While the prompt is waiting, `station status` in
another terminal prints the same refusal: do not tear anything down then.
Answer the prompt or press Ctrl-D.

**After migrating, destroy the old media.** `encrypt-in-place` securely erases the
plaintext files it moved, but secure erase is **unreliable on SD cards and other
wear-levelled flash** — the old blocks may survive remapping. For a real threat
model, physically destroy the card the station ran on before the migration.

**Where the passphrase lives.** Under this profile the station passphrase
opens the wallet and every backup, so it must never sit on the unencrypted
disk. Store it once, inside the volume, while the volume is unlocked:

```sh
sudo -u railroad sh -c 'umask 077; systemd-ask-password "Station passphrase:" > <state-dir>/station.passphrase'
```

Point the service at it with `sudo systemctl edit rrn-station`, adding these two
lines:

```ini
[Service]
Environment=RRN_PASSPHRASE_FILE=<state-dir>/station.passphrase
```

Then remove the old file if it exists: `sudo shred -u
/etc/railroad/passphrase`. The new file must belong to the `railroad` user,
which is why the command above runs as that user. Then `sudo systemctl start
rrn-station`. `station run` refuses a passphrase file outside the mounted
volume, and `station backup` refuses a destination on the boot directory's
filesystem or the root filesystem. You can also skip the service (`sudo
systemctl disable rrn-station`) and type the passphrase at `station run` after
each unlock.

**The nightly backup** needs the same two lines, with `sudo systemctl edit
rrn-backup`. Its local copies go on a separate drive, not in the volume, which
the ledger would have to share with them, and not on the root filesystem, which
`station backup` refuses: add `RRN_BACKUP_DIR=/mnt/stick/backups` as a line of
`/etc/railroad/backup.conf` (§4.1 mounts the stick). `RRN_BACKUP_COPY_TO` must
then name a different drive or another machine, or be removed. Then
`sudo systemctl start rrn-backup.timer`. It fails while the volume is locked.
The SSH key of §4.1 stays on the unencrypted disk, so whoever takes the machine
can read or delete the copies in that account.

**Every boot from now on — the unlock ceremony.** After any power loss the
station will not start until K holders help:

```sh
station status          # shows "state volume: LOCKED (not mounted)"
station unlock          # prints a request QR + a 16-character fingerprint (XXXX-XXXX-XXXX-XXXX)
#   Read all four groups aloud. Each holder confirms it matches on their end,
#   THEN scans the request in their wallet's "help recover" flow and reads you
#   back a response line. Paste K responses or more; the volume mounts.
#   A wrong response is named and left out, so one spare holder helps.
exit                    # leave the station shell, then start the service:
sudo systemctl reset-failed rrn-station && sudo systemctl start rrn-station
```

The fingerprint is the safety check: it stops anyone who stole a copy of the
machine from tricking your holders into unlocking it for them. It is the same
code each holder's app shows for the request it scanned. If the fingerprint a
holder sees does not match yours, all sixteen characters, **stop** — someone
else is running the ceremony. A holder whose app shows a shorter code must
update the app before responding.

**Rotating who holds keys.** When a relationship changes, re-split to a new set —
the volume must be unlocked first:

```sh
station vmk status                                   # current holders
station vmk refresh --holder … --holder … --threshold 3
```

A refresh gives every holder a brand-new shard and makes old and new shards
**un-mixable** — a leftover old shard is useless next to the new ones. It does
**not** change the underlying volume key, though, so a *full quorum of the former
holders*, acting together, could still reconstruct it. If you need to lock former
holders out completely (not just re-key who cooperates going forward), rotate the
key onto a **new** container. `encrypt-in-place` refuses a station that is
already encrypted, so a rotation is a fresh migration of a copy of the open
volume. Nothing is restored from a backup, so no member's time to contest a
payment starts again. Stop the station first, from your own shell:

```sh
sudo systemctl stop rrn-station rrn-backup.timer rrn-backup.service
```

Then, in the station shell, with the volume unlocked (`station status` says;
`station unlock` if it is not):

```sh
station backup --out /mnt/stick/rotate.rrnbak     # in case; removable media
mkdir -m 700 ~/fresh
find ~/.railroad/station/state -mindepth 1 -maxdepth 1 \( -name station.db -o -name station.db-wal -o -name station.db-shm -o -name station.db-journal -o -name wallet.rrnwallet -o -name paired_mobiles.json -o -name recovery.rrnrecovery -o -name reticulum -o -name 'restore_*.json' \) -exec cp -a -t ~/fresh {} +
station --data-dir ~/fresh encrypt-in-place \
    --holder … --holder … --holder … --holder … --holder … --threshold 3   # new holders
cp ~/.railroad/station/config.toml ~/fresh/       # the boot config
```

The `find` line copies only what `encrypt-in-place` moves inside: not the
passphrase file, and not the old holders' package.

These steps assume the default paths. If you set `state_dir`, use yours in the
`find` line. If you set `container_path`, remove that line from
`~/fresh/config.toml` after the `cp`, or the station opens the old container
with the new key; and delete the old container file yourself at the end, or the
former holders can still open it. If the new set needs a different number of
holders, change `threshold` under `[storage.encrypted]` in
`~/fresh/config.toml` to match.

If you stop before you have typed the address (Ctrl-D), remove the copy before
you start the station again, and later begin again from the top:

```sh
find ~/fresh -type f -exec shred -u {} +; rm -r ~/fresh
```

**Lock both volumes before you move anything: `sudo reboot`.** To move a data
directory while its volume is open can write the ledger to the disk unencrypted,
or leave a station that will not start. Then, in the station shell, put the new
directory where the old one was, and unlock it with the **new** holders:

```sh
mv ~/.railroad/station ~/station-old
mv ~/fresh ~/.railroad/station
station unlock
```

Store the new passphrase inside the new volume (*Where the passphrase lives*,
above), then `sudo systemctl start rrn-station rrn-backup.timer`. When the
station runs on the new container, delete the old one. Until then the former
holders can still open it.

```sh
rm -r ~/station-old
```

The copy wrote the ledger to this disk in the clear before it was encrypted, and
secure erase is unreliable on flash. For a real threat model, move to a new card
afterwards and **physically destroy the old one**, not while the station is on
it.

> **Backups under the encrypted profile** cover everything *inside* the container
> (ledger, wallet, pairings), but not the boot-dir `config.toml` (peers, listen
> address, tuning). Keep a copy of `config.toml` with your backups, or expect to
> re-enter that configuration when you restore onto fresh hardware. `station
> backup` refuses an `--out` path on the boot directory's filesystem or the
> root filesystem. It does not detect another partition of the same card or
> disk (for example the FAT `/boot/firmware` partition), or a btrfs subvolume,
> which has a device number of its own. Write archives to separate removable or
> off-node media.

**If the station is seized anyway** — the recovery drill. Practice it before you
need it:

```sh
scripts/drill-seizure-recovery.sh --profile plaintext   # runs anywhere
scripts/drill-seizure-recovery.sh --profile encrypted   # Linux, exercises the brick
```

Run them from your own shell, in your copy of the repository, because they build
the programs first. The encrypted one uses `sudo`, and stops if `sudo` would ask
for a password: run `sudo -v` first.

What each profile actually checks:

- `--profile plaintext` rehearses the **community-continues** path end to end:
  stand up a station, back it up, delete the data dir ("seize"), `station restore`
  onto fresh storage, and confirm the same identity with an openable ledger and
  wallet.
- `--profile encrypted` proves the **brick property**: with the volume closed, a
  planted marker appears nowhere in the container bytes or on the boot dir (with a
  positive control proving the sweep works), the holder set is absent from the boot
  dir, and the LUKS header has zero keyslots.

**Recovering onto new hardware** is a manual sequence, not something the drill
runs for you. The archive holds no `config.toml`, and until `encrypt-in-place`
the ledger is on the new disk in the clear. Install the software (§1.1), do the
hardening and the sudoers rule above, and hand your saved `config.toml` to
`railroad` (§1.1). Leave the archive on its stick, so that no copy of it stays on
the new disk: mount the stick for `railroad` as §1.1 shows. Then, in the station
shell:

```sh
station restore /mnt/stick/<archive>
awk '/^\[/ {skip = /^\[storage/} !skip' <saved-config.toml> > ~/.railroad/station/config.toml
station encrypt-in-place \
    --holder … --holder … --holder … --holder … --holder … --threshold 3
```

The `awk` line copies your configuration without its `[storage]` sections, which
describe a volume that does not exist yet. The restore's review goes into the new
volume with the ledger, so members stay held out. Store the passphrase inside the
volume and point the service at it (*Where the passphrase lives*), set the
backup up again (*The nightly backup*, above, and §4.1), and start both with
`sudo systemctl enable --now rrn-station rrn-backup.timer`. Last, do the
review of §4.1: shut out again every key you had shut out, and only then `station
restore-review --confirm`. Members' time to contest a payment runs from that
moment (ADR-0055). Then run `station recovery setup` again, because a backup does
not hold the station's key-recovery package.

> **Heads-up for `systemd`:** under the encrypted profile `station run` exits
> until the volume is unlocked (with `RRN_PASSPHRASE_FILE` inside the volume,
> the passphrase file is not there yet either), so after a reboot the service
> tries a few times and gives up. That is expected — unlock is a deliberate
> human step, and the ceremony above ends by starting the service.

---

## Part 5 — Life with the network

### Phones that go quiet in the background

Android aggressively suspends backgrounded apps, and some vendors (Motorola
and Samsung are repeat offenders; Xiaomi/Huawei even more so) cut a
suspended app's network entirely. The symptom: a member gets no
notifications and their app shows stale balances until they open it.

The short version, once per phone at onboarding: in the app, **Settings →
Notifications** — allow notifications and turn on **"Sync while the app is
closed"**, accepting the battery dialog the app then shows. (If that dialog
was missed: system **Settings → Apps → Railroad Network → Battery →
Unrestricted**.) Some brands need one extra vendor-specific setting on top.

The full story — what background sync actually does, the per-vendor traps
(Samsung sleep lists, Xiaomi autostart, and friends), a ten-minute
verification drill for each phone, and the expectations to set with
members — is its own runbook:
[`background-reliability.md`](background-reliability.md). Make its
checklist part of every member's day-one setup, right after pairing.

Momentary blips are normal: on a cold start the app may show a
**Connecting…** pill for a second while it re-establishes its subscription,
and brief Wi‑Fi drops heal on their own. "Offline" that persists while the
phone is on the right Wi‑Fi is what's worth investigating.

### Updating

- **The app:** build a new signed APK (bump `versionCode`), hand it out;
  members install it *over* the old one — never uninstall first, that erases
  the wallet. Details in `SIDELOAD.md`.
- **The station:** take a backup first (4.1). Then, in your own shell, in your
  copy of the repository:

  ```sh
  git pull && cargo build --release -p rrn-station -p rrn-cli
  sudo deploy/linux/install.sh    # Linux: copies the new programs in, restarts the service
  systemctl status rrn-station    # Linux: should say "active (running)"
  ```

  On macOS, stop the station, copy the programs as in §1.1, and start it again.
  Do the same around `install.sh` if you run a Linux station by hand: it restarts
  only the service. The phones reconnect by themselves.
  `station --version` names the release and commit of the program on disk, and
  `rrn status` those of the daemon that is running. Do not go back to an older
  build afterwards: one that finds a newer ledger format refuses to start, and
  not every change is caught that way.
- Update the station before the app when a release notes say they moved
  together — the app is built against a pinned station version.

### Paper fallback — when there is no network at all

When a member cannot reach the station by any means — no Wi‑Fi, no mesh, no
radio — a payment can still travel on **paper**. The member confirms (or spends)
offline, which produces QR codes — a confirmation is checked first against the
payer's carried voucher or payment note (`rrn wallet confirm --from`), since
the station's copy is out of reach; those get printed or photographed, physically
carried to the station, scanned back to text, and ingested. The station's
delivery receipt makes the return trip the same way. Today the member side of
this is the **command-line wallet** (`rrn wallet pay` / `confirm` then
`rrn wallet export qr`, §2.4); the phone app cannot yet sign offline or export
an outbox, so a phone member's paper path is to sign on a laptop or wait for
the network.

What you need: a printer (any monochrome laser is plenty) and any commodity
**QR scanner app** or webcam tool. The `rrn` CLI does **not** read camera images
— a headless station has no camera — so scanning happens with a phone/scanner app
and produces *text*: one QR payload string per line, saved to a file. That file
is what you feed the CLI.

The operator commands (all under `rrn paper`):

```sh
# Ingest a carried sheet: scan its QRs to text (one payload per line), then
rrn paper ingest --in scanned.txt --out carryback/
#   → prints each carried record's outcome (admitted / known / refused) and
#     writes the station's delivery receipts to carryback/ for the return trip,
#     each sealed to its member. Only your station can open a delivery, so this
#     is also where you learn whose each sheet was.

# Inspect a sheet without ingesting (works with the daemon stopped). Pass your
# station's address: a certificate is reported verified only when the station
# signed it — without --station, show says the signer was not checked. A
# delivery is sealed, so show says only that it is one; a receipt is sealed to
# its member, so show says only which sheet it answers:
rrn paper show --station rrn1… --in scanned.txt

# Export pending receipts for a member to carry home. Your screen lists the sheet
# and member each one answers; the printed receipts name neither member:
rrn paper export-receipts --author rrn1… --out receipts/

# Print a member credential card (their address QR):
rrn paper credential --address rrn1… --name "Jordan" --out cards/

# Print a headroom-certificate wallet card for the station's OWN wallet, to spend
# offline later (the cert reserves this station's debt-floor headroom):
rrn paper cert --request 10 --out cards/            # reserve + print a 10-Common cert
rrn paper cert --cert-id <hex> --out cards/         # print an existing live one

# Re-render any exported *.txt to a printable sheet (chunk_*.png + sheet.pdf):
rrn paper render --in receipts/receipts.txt --out sheets/
```

Each `--out` directory gets individual `chunk_NN_of_MM.png` files, a captioned
`sheet.pdf` (every QR labelled with its payload id and index, so a dropped page
is identifiable by eye), and a `*.txt` of the raw strings (the no-printer path).

**A sheet `ingest` does not take.** It says which of these it may be, takes the
others in the same pile, and ends with an error:

- **Made for another station** (or altered on the way). The member runs `rrn
  wallet status`, compares the station address with yours, corrects it with `rrn
  wallet station` if it differs, and exports again.
- **Made by an older wallet and not sealed.** The member updates `rrn` and
  exports again.
- **Damaged** or **missing pages**. Scan the sheet again, every page of it; if
  that does not help, the member prints or exports again.
- In a **form your station does not read**. Update the station; the member
  exports again if the sheet was damaged.

Their wallet still holds the records, so nothing is lost but the trip.

**Courier handling.** A delivery says nothing of whose it is. **Write the
member's name on the `From:` line** of every sheet you take, so that its receipt,
or a sheet the station cannot open, finds its way back.

- A **delivery** or a **receipt** sheet is sealed. Others see its size, and of a
  receipt which sheet it answers (the id printed on that sheet). Only the
  station opens a delivery, and only its member a receipt.
- A **voucher** or a **payment note** is not sealed: it shows who paid whom, how
  much, and the memo (§6.1).
- A **certificate** card shows the member's address and the cap.
- A **credential** card shows a member's address, and their name if you gave
  one with `--name`.

A **recovery** piece is not sealed either: it shows whose key it is, who holds
it and how many are needed.

Tell members to fold a voucher, a note or a card, seal it in an envelope, and
choose a courier they are content to show it to. A courier cannot forge or alter a record, and
losing a sheet is a **delay, not a loss of funds**. Re-scanning the same sheet
is safe: the station recognizes it and never admits a payment twice. If a
receipt sheet goes missing, just run `export-receipts` again; the receipt is
proof of what actually landed. A member without a phone originates
their own payments offline with `rrn wallet` and prints them with `rrn wallet
export` (§2.4); these `rrn paper` tools are the *courier's* verify-and-ingest
side. See the end-to-end walkthroughs in
[`scripts/demo-phase-2-paper.sh`](../scripts/demo-phase-2-paper.sh) (the phone)
and [`scripts/demo-phase-2-wallet.sh`](../scripts/demo-phase-2-wallet.sh) (the
laptop member).

### Reticulum carrier — optional, off by default (experimental)

Between paper and full internet sits a middle rung: carrying traffic over
**Reticulum**, the mesh/LoRa/packet-radio stack the network adopted as its
federation and collapse-mode carrier (ADR-0013). In this build the station can
*supervise* the Reticulum daemon (`rnsd`) as a managed background service and
carry delay-tolerant traffic over it — including over a LoRa radio. To take a
station onto a radio end to end (flashing, config, and a scripted field
acceptance), follow [the LoRa radio bring-up guide](lora-radio-bringup.md).

It is **off unless you turn it on** (`[sidecar] enabled = false` by default), and
turning it on asks something of you first:

- **Install the daemon yourself.** `rnsd` is not bundled with the station — you
  install it separately, as the user that runs the station (on Linux, in the
  station shell of §1.1, with its own clone of the repository, which you also
  `git pull` when you update), with
  `scripts/reticulum/install.sh` from a checkout of this repository. It installs
  only the packages listed with their hashes in
  [`scripts/reticulum/requirements.txt`](../scripts/reticulum/requirements.txt),
  needs Python 3.11 to 3.15 on 64-bit Linux (Raspberry Pi OS 64-bit included) or
  a Mac with Apple silicon, and prints where `rnsd` and its Python are (any
  `rnsd` `1.5.x` is accepted; the station refuses to manage an unpinned build).
- **Know what you're installing.** Reticulum's code is under the **Reticulum
  License** — permissive (MIT-style) but with two use restrictions (no use in a
  system built to harm people; no use in building AI/ML training datasets). It is
  not an OSI-approved license. The station never bundles or links it — you install
  it as a separate program — but by enabling the sidecar you choose to run that
  software. If that is a problem for your community, leave the sidecar off; nothing
  else depends on it.
- **Turn it on** in the `[sidecar]` section that `config.toml` already has: set
  `enabled = true` and `rnsd_path` as the script printed it, and optionally add
  `tcp_listen` and change `tcp_peers`. To carry traffic, also add `adapter_script` and
  change `adapter_python` in the `[lora]` section that is there (see the LoRa
  guide). Do not add a second `[sidecar]` or `[lora]` section: the station does
  not start on a section written twice. The station generates a
  Reticulum config under `<data_dir>/reticulum/` on first run and never overwrites
  your edits.

Watch it with `rrn status`: the `connectivity.sidecar` block reads `disabled`,
`running` (with the version), `degraded` (with a reason — e.g. a version
mismatch), or `restarting`. A degraded or crashed sidecar **never takes the
station down** — its loss is a connectivity event, exactly like an unreachable
peer. When an adapter is configured, a `radio adapter` line reads `waiting` (for
the sidecar), `running`, or `restarting` with the reason: the station restarts an
adapter that exits or that it can no longer hear.

### A disputed payment

A member contests a confirmed payment within 24 hours (48 for a Tier-2 amount),
and the payment freezes. Then (ADR-0043):

- **The other side has two days to answer.** The jury is called when they answer,
  or after the two days.
- **Three members are called**, in an order drawn by lot. For each one who has not
  ruled after three days, one more is called. A late juror can still rule.
- **The first three rulings are the jury**, and two that agree decide.
- **After 14 days with no two rulings that agree**, the case lapses and the
  payment stands. There is no community vote in its place.
- **An upheld dispute can cost standing** to the member who accepted the payment
  or the payment request, and to nobody if that member raised the dispute
  (ADR-0046). The same two members can cost that member at most one such penalty
  a week. A seller who cheats through a payment request loses the money and no
  standing.

Members with no tie to either side are called first, then those with a tie, then
founders who are not established members. The station wallet is never one of
those last founders, even when the Charter names it. A member is tied if they vouched for a
side, or if a side vouched for them before they were established and they are not
a founder.

The side a ruling went against can appeal it to all established members other
than the two of them (ADR-0045). The station refuses an appeal from the other
side, and any appeal while fewer than two members can vote on it: there is then
none to make.

- **They have two days from the ruling to appeal**, and the vote runs five days
  from the appeal. Both run in full whatever day the ruling came, so a payment
  can stay frozen for 21 days.
- **The ruling stands unless the votes against it outnumber the votes for it**,
  there are at least three against (two where fewer than five can vote), and
  those against are at least 30 % of those who can vote. A tie or an empty vote
  changes nothing.

Where fewer than two members can be called, either side may ask the established
members, and the same three conditions apply to cancelling the payment. A dispute
goes to them only once, so the station does not open the vote while fewer than
two members can vote. Ask again once two can, until day 14.

**Who is told.** The station can tell each paired member which cases wait for
them and by when (ADR-0048): the side that has not answered, each called juror,
the side a ruling went against, the members who can vote, and the accused in an
equivocation case. It answers when a member's device asks and pushes nothing.
`rrn wallet sync` ends with a line for each case that asks something of the
member. The phone app lists the cases and shows one notification from its next
release. **An app built before 2027-01-01 does neither**, so tell those members
yourself. The notification needs the app's background sync, which phones often
stop.

**From a laptop.** A member with `rrn wallet` (§2.4) can take every step:

```sh
rrn wallet dispute list                              # the cases they have a part in
rrn wallet dispute show <tx>                         # the payment and both sides' words
rrn wallet dispute raise <tx> "<what went wrong>"    # then `submit`, or a courier
rrn wallet dispute respond <tx> "<their side>"       # the same
rrn wallet dispute rule <tx> cancel|stand            # a called juror
rrn wallet dispute appeal <tx>                       # the side a ruling went against
rrn wallet dispute escalate <tx>                     # where no jury can be called
rrn wallet dispute vote <tx> cancel|stand            # the community vote
```

`raise` and `respond` can travel by courier; the rest need the station. `show`,
`rule` and `vote` check the payment and each statement on the member's computer,
and nothing is signed if the payment cannot be checked.

**From a phone.** From its next release the phone app lets a member answer,
rule, appeal and vote on the cases it lists. **An app built before 2027-01-01**
answers and appeals only from the dispute screen of the member's own payment,
and shows no case to rule on or vote on. Where most members have such an app,
expect disputes to lapse and a jury's ruling to stand: only laptop members and
the station wallet can rule or vote. `rrn dispute show <tx>` shows you who has
been called; `rrn dispute rule` and `vote` cast only the station wallet's.

Once a case has closed the two sides can still read it: what each said, the
result and the count, with no juror's name. No juror or voter can.

Members see a dispute only if they have a part in it (§2.5). Your `rrn dispute`
shows you every one whole, votes included, so say so when you tell them.

You, and anyone hosting a read-replica, can read every record, so you can try
wordings of a dispute before you send one and see which jury each would call.
Members cannot.

### A yes to a regular service

Someone who offers a weekly or monthly service says yes to each person who
asks. That yes lasts **seven days**. The buyer sets up the contract in that
time, or asks again. Until the buyer has set it up, the seller can take the yes
back. Afterwards either side ends the contract, with its notice and any early
exit fee. A one-off purchase is not affected: the seller confirms each payment.

For a service the station itself offers:

```sh
rrn show-inquiry <inquiry-id>                      # sign_up_by, in Unix seconds
rrn inquiry-close <inquiry-id> --outcome declined  # take back your yes
```

The phone app does not yet show the date or let a seller take a yes back. A
buyer who tries after seven days is only told that it did not work; they should
ask again. Tell sellers to say yes only when they mean to hold the place for a
week.

### Contracts with someone you removed

When you end a member's enrollment, or a proven equivocation stands against
them, the other side of each of their regular services may end it **at once,
with no notice and no fee**. Nothing ends by itself, and the station tells
nobody, so tell the other side. The command that ends an enrollment names them.

They end it the usual way: the end button on the phone, or `rrn
terminate-contract <contract-id>` for one the station is in. `rrn show-contract`
says `may_leave_at_once` when they can. The phone app does not yet say it, so
its warning about notice and a fee is wrong there; and it offers no button on a
contract already under notice.

The person concerned **cannot stop their own charges**. An unpaired phone can
send nothing, and one still paired pays the notice and the fee as before. A
buyer whose enrollment you ended is charged only from the Commons they still
hold. One with a proven equivocation is still enrolled, so they can be charged
down to the debt floor. You cannot end a contract between two other members: ask
the other side to.

Unpairing alone changes nothing here. A contract someone has left this way stays
ended if you enroll the person again, or if a jury later overturns the case.

### When a member's writes run out

Everything a member sends is kept for good, so the station takes only so much
from each one: 4 MiB at once, and 1 MiB back each day. A seller taking 200
payments in a day uses about a sixth of one day's share, so an ordinary member
never meets the limit. When one does, the station log says so, at most once a
day for each member, with their address:

```
WARN ... a member's write allowance is used up; their new records wait (ADR-0054) member=rrn1... retry_after_secs=...
```

The member is told the time they can send again. Until then they can still
confirm, dispute, answer, judge, appeal, vote, co-sign, end a contract, take
back a yes, return a certificate, and deliver a certificate-backed payment.
Starting a payment, listing, vouching and asking wait.

1. **Ask what the phone or wallet has been doing.** The usual cause is a fault
   that sends the same kind of record over and over.
2. **Look before you raise the limit.** `rrn history` lists what the ledger
   log holds.
3. **If it is a fault or abuse,** disconnect the phone (`station unpair
   <rrn1...>`) until it is fixed. What is already on the log stays there.
4. **If the member has a good reason,** raise `[limits]` in `config.toml` and
   restart. A restart also gives every member a full allowance again.
5. **Records brought to you on paper or in files** are not limited when you
   submit them yourself.

A line about "keys that are not members" means records arriving by radio or text
from keys you have neither paired nor enrolled have used up the share they have
between them.

### When a member reports a problem

Every error the app hits is recorded on the phone, surviving restarts. Ask
the member for **Settings → Advanced → Diagnostics**: it lists recent
errors with a **copy** button, so they can paste the details to you over
any channel. If the app ever crashes to an error screen, that screen offers
the same copy-and-recover path. (One known gap: a crash in the app's dying
breath may not be captured — an empty Diagnostics screen doesn't prove
nothing happened.)

### Troubleshooting quick table

| Symptom | Likely cause → fix |
| --- | --- |
| Phone's Join screen finds no station | Phone on guest/other Wi‑Fi → same network. mDNS blocked → *Add by address* with the station's IP, port 7500. Station down → start it. |
| *Add by address* fails too | Firewall on the station machine → allow TCP 7500 from LAN. Wrong IP → check the router / `ip addr`. |
| Pairing codes don't match | Something else answered in the station's place. Don't pair; identify the machine that owns that IP. |
| App says the station "couldn't be verified" | Same as above — the endpoint can't prove it holds the station key. Refuse. |
| Member gets no notifications when app is closed | Battery optimization → set Unrestricted (see above). |
| A tap fails with a transient error, retry works | Usually a momentary network race; if a member can reproduce one, Diagnostics → copy → send it to the maintainers. |
| A member is told they have sent as much as the station takes | Their write allowance is used up → "When a member's writes run out" above. |
| Station machine won't start the daemon: wrong passphrase | It's the *wallet* passphrase from `init`, not the machine login. Lost it? → Part 4.2, today. |

---

## Part 6 — Resilience: when the network goes away

*Added 2026-09-13 at the close of Phase 2 (single-community resilience,
ADR-0017). This part is the operator's story for the day the internet, the
Wi-Fi, or the power is gone. Everything in it runs on the same station and
phones you already have; nothing here needs federation.*

The design principle to hold onto: **the station is the only thing that writes
the ledger** (ADR-0020). When members cannot reach it, they do not stop — they
keep signing on their own devices, and their signed records travel to the
station later over whatever still works: a courier, a radio, a text message, or
a printed sheet. Nothing *settles* until the record arrives, and every
settlement window is served in full from arrival (ADR-0022). Offline mode is
normal mode, running late.

> **What "their own devices" means today.** The command-line wallet (§2.4)
> signs offline into a durable outbox, holds headroom certificates, and exports
> to paper or a bundle. The **phone app does not yet**: it needs the station
> reachable to send, confirm, vote, or contest, and it cannot request or accept
> a certificate. The Rust core behind the app already has these functions; the
> screens are not written. Plan the drill in 6.6 around laptops and paper for
> offline trade, and treat every "on their phone" below as the design target.

### 6.1 The "before the storm" ritual — headroom certificates

A member who will be out of reach and expects to *pay* someone should reserve a
**headroom certificate** first, while still connected (ADR-0021). A certificate
sets aside part of the member's credit headroom so a later offline payment
against it is accepted on arrival no matter what else happened in the meantime
— the receiver can hand over the goods knowing the credit was already reserved.

What the numbers are, and where they come from (`config.toml` `[credit]`,
defaults shown):

| Setting | Default | Meaning |
| --- | --- | --- |
| `cert_max_cap_centi` | 1000 (10 Commons) | The most one certificate can reserve. |
| `cert_max_outstanding` | 4 | How many certificates still reserving headroom one member may hold, returned or not. |
| `cert_validity_seconds` | 7 days | How long a certificate can be spent against. |
| `cert_delivery_grace_seconds` | 14 days | How late a spend against it may *arrive* and still be admitted. |

The trade: **reserved headroom is idle headroom.** A member holding a 10-Common
certificate has 10 Commons less to spend online until it expires or they return
it. So the ritual is: reserve before a market day, a storm warning, a trip up
the valley; return what you did not use when you are back.

Members with the command-line wallet do this with `rrn wallet cert request`
(and print it with `rrn paper cert`); the phone app cannot request or accept a
certificate yet. The station's own wallet can do it from the console (the same
rules apply to the steward):

```sh
rrn cert request 10          # reserve a 10-Common certificate (Commons, not centicommons)
rrn cert list                # what still reserves headroom (returned too), with caps and expiries
rrn paper cert --cert-id <hex> --out cards/   # print it as a wallet card (Part 5)
```

What a receiver checks offline, before handing over goods: the certificate is
station-signed, it belongs to the payer, the payment fits the certificate's
limit, and it has not expired (the `rrnspend:` voucher the payer's wallet writes with
`--voucher-out` carries what is needed). Check it with `rrn paper show --in
voucher.txt --station <the station's rrn1…> --receiver <your rrn1…>`, or confirm
straight from it with `rrn wallet confirm --from voucher.txt`; without both
addresses `paper show` only checks that the signatures are self-consistent and
says `verified: false`.

The voucher holds this payment only, so a receiver does not see what the payer
paid anyone else, or what is left of the certificate. **Tell members: the payer
may have spent from the certificate already, and never accept more than its limit
from one certificate in all.** A seller who keeps to that can lose no more than
the limit to it. A payment that goes over the limit is refused and
recorded as **provable equivocation** when it reaches the station: the member's
standing drops to nothing, they can issue no new certificates, and a jury case
opens (ADR-0025). The station also refuses every payment past the 15th on one
certificate, and records nothing for that. A payer's own `rrn wallet` refuses to
sign either. Neither can be prevented offline: going over the limit has a price,
and going past the 15th payment does not.

**Tell members: a voucher is not encrypted.** Whoever receives, finds or
photographs it reads its one payment: who paid whom, how much, and the memo.

**Tell members: handing over a voucher is paying.** A receiver who confirms from
it with `rrn wallet` delivers the payment and the confirmation together, whether
or not the payer ever connects again (ADR-0042). So a payer who loses their
wallet asks the receiver before paying again. The payer's time to dispute (24
hours, or 48 for a Tier-2 amount) starts when the seller delivers the payment,
and can run out while the buyer is still offline. The receiver has to reach the
station, directly or by courier, within the certificate's validity plus the
delivery grace. A receiver whose wallet says they have not been paid has not
been. When it says to show the voucher to the operator, check the station's
clock and what it answered for that payment. Confirming from the voucher again
carries it again. After the certificate expired `rrn wallet` still confirms from
the voucher, even for the first time, and warns that the station may refuse it:
the receiver is not paid until a station receipt says so. The phone app cannot confirm from a voucher: a
phone member who accepts one is paid only once the payer delivers it.

**Tell members: a payment note promises nothing.** A payer without a certificate
can hand over a payment note (`rrn wallet note`) so the receiver can confirm
without the station. The station takes the payment only if it also reaches it,
which the receiver's wallet leaves to the payer, and the payer has the credit for
it then. A receiver who hands over goods against a note is trusting the payer.
`rrn wallet confirm` signs one only with `--unbacked`, and `rrn paper show`
reports it `no-certificate`, never `ok`. Where a seller needs more than trust,
the buyer reserves a certificate before going offline and pays with a voucher.

Settle which before the buyer signs. A signed payment stays signed whether or not
the note is taken, so a buyer who then pays by voucher can pay twice, if the
seller confirms both. Whoever holds a note can deliver its payment, so a buyer
who loses their wallet asks the seller before paying again. The phone app cannot
read a payment note.

**How a juror rules from a laptop wallet.** An equivocation case calls three
members from the jury pool, and one more for each who has not ruled after three
days. The first three ballots are the jury, and two that match decide it
(ADR-0025, ADR-0043). A juror who uses
`rrn wallet` signs their own ballot with their own key and sends it to the
station over their paired connection:

```sh
rrn wallet equivocation list                        # every case and where it stands
rrn wallet equivocation show <case>                 # the round, your own seat, and the proof
rrn wallet equivocation rule <case> overturn        # or `confirm`; shows the proof, then signs
rrn wallet equivocation reseat <case>               # open the next round of a lapsed case
```

The proof is the signed records that conflict: who signed each, the amounts, who
was to be paid and what was written on them. Your wallet checks them itself. The
station shows them only to the member accused, the members who were to be paid
and the jurors of the current round. For an overspend the certificate's limit is
not among them, so they do not show that the limit was passed. `rule` signs
nothing unless it could show you a checked proof; if the proof does not check
out and you want to vote all the same, add `--without-proof`.

`confirm` means the evidence stands and so does the penalty; `overturn` lifts
it. The station refuses a ballot from a wallet that has not been called in the
current round, or once three ballots are in, and says so. If a round's 14-day window closes with no
majority, the case lapses and the penalty stays; any established member other
than the accused can then open the next round with `reseat`. These commands
need the station reachable: a ballot is never carried on paper. Your
`rrn dispute equivocation rule` casts only the station wallet's ballot, and
only when the station wallet has been called, so a ruling needs jurors who rule
from their own wallets. The phone app casts this ballot too, and from its next
release it tells a called juror that the case waits. An app built before
2027-01-01 does not, so tell them yourself.

### 6.2 The courier workflow

A **courier** is anyone who physically moves records between a cut-off member
and the station: a neighbour walking to the community hall, the person who
drives to town, a bicycle. A courier needs no trust to deliver — every record is
signed by its author and the station re-checks every signature. A courier can
lose, delay, or duplicate what they carry; they cannot forge or alter it. Nor
can they read a delivery or a receipt. They can read a voucher, a payment note, a
certificate card and a recovery piece (Part 5).

The three kinds of thing a courier carries:

- **A delivery**: one member's signed records, sealed, going *to* the station.
  From a laptop member this is `rrn wallet export qr` (a printed sheet, whose
  `.txt` also travels on a USB stick to `rrn paper ingest`) or `rrn wallet export
  bundle` (one file, for a radio). `--to rrn1…` seals to another station; nobody
  else can open what it writes, and the wallet reads an answer only from a station
  it names.
- **Delivery receipts**: the station's signed answer, going *back* to each
  author, saying per record whether it was admitted, was already known, or was
  refused and why. Each is sealed to its author, and names the sheet it answers.
  A wallet given another member's says so; a buyer whose payment a seller
  delivered looks for it in `rrn wallet transactions`. A member whose phone has not seen a receipt simply re-sends; re-sending is always safe.
- **Certificates and credential cards**: printed once (Part 5), carried by
  their owner.

At the station, the courier's arrival is:

```sh
# A paper sheet, scanned to text (one QR payload per line):
rrn paper ingest --in scanned.txt --out carryback/
#   → per-record outcome (admitted / known / refused) + receipts to carry back

# Receipts for a member who is about to walk home:
rrn paper export-receipts --author rrn1… --out receipts/
```

A laptop member who reaches the station's Wi-Fi again submits their own outbox
with `rrn wallet submit`; you do not need to do anything at the console.

A refused payment is not always dead: unless the reason is about the payment
itself (`expired`, `tier-unsupported`, `cert-expired`, `cert-overspent`,
`cert-returned`), a signed copy may still be admitted. So `rrn wallet` remembers
it, and `rrn wallet status` lists it. Until the station shows it dead or
admitted, what the wallet will sign to that receiver depends on what was
refused:

| Refused | Still signed to that receiver | To clear it |
|---|---|---|
| A payment without `--cert` | one without `--cert` that gets the same number | `rrn wallet sync` |
| A certificate payment (`pay --cert`) | nothing | `rrn wallet submit` (or carry it again), then `sync` |
| Confirming their payment request | confirming that same request again | `rrn wallet sync` |

There is no override. A refused certificate payment or confirmation stays
pending and is carried again, so the member does not sign it again and does not
pay it again. Abandoning the confirmation stops carrying it, revokes nothing and
does not lift the block. One the station turns out to hold shows in
`rrn wallet show` as admitted after all: do not pay it again unless it says it
paid nothing. Some cases the wallet cannot see, and the member asks the receiver
before paying again: a lost wallet, one restored from a backup, a second copy of
one wallet, a payment that still shows as pending, and a payment request they
confirmed and abandoned before the station answered (ADR-0041).

Rules of thumb for members: **a receipt is proof; the absence of a receipt is
not proof of anything.** Keep re-sending until the receipt comes back. Two
couriers carrying the same delivery is fine. A refused record names its reason;
the commonest are `nonce-gap` (an earlier record has not arrived yet — wait) and
`debt-floor` (the payer was at their credit limit and had no certificate).

### 6.3 Radio and text message

Two electronic carriers sit between "Wi-Fi to the station" and "paper":

- **LoRa radio via Reticulum** — the station supervises a Reticulum daemon and,
  with an RNode-class radio attached, can push sealed deliveries to another
  station's radio and receive them from it, kilometres away with no
  infrastructure. A member has no radio tool: they hand a delivery file to the
  operator of a station
  that has a radio, who sends it with `rrn dtn push`.
  Bring-up, frequency and power (your responsibility, per region), and the field
  acceptance checklist are in [the LoRa radio bring-up
  guide](lora-radio-bringup.md). Watch a push cross with `rrn dtn status`.
  The station limits no airtime by default; if you have to follow a local
  transmit rule, set `[lora] duty_cycle_percent` (`1.0` where the limit is 1 %,
  as on the common EU 868 MHz sub-bands).
  The radio is **off unless you configure it** (`[lora.rnode]` has no default
  frequency or power, on purpose).
- **SMS** — the design is for a phone with cellular text but no data to text
  its records to the station's number as `rrnp:` chunks, and for the station to
  text the receipt back. The phone app does not compose these texts yet.
  The codec, the sender registry (`[sms] allowed_senders = "paired"` — spam
  control, not security), the per-sender rate cap, and money-first pacing are
  built and tested against a mock gateway. **The physical modem gateway is not
  built yet** ([`spec/sms-carrier.md`](spec/sms-carrier.md) §7 records what is
  reserved), so today SMS is a tested seam, not a carrier you can switch on.

Neither one can forge or alter a record. They differ in what others can read:

- **Radio.** A delivery and a receipt are sealed, and Reticulum encrypts between
  the two stations' radio adapters besides. A listener can still tell when a
  station transmits and how much, can find the transmitter, and hears it
  announce itself by the name `rrn-station`. The operator of the station that
  sends a member's file cannot read it.
- **SMS.** The phone network cannot read a delivery or a receipt. It sees which
  numbers text the station, when, and how much. A voucher or a note that a member
  texts by hand it can read.

A community under surveillance pressure should prefer paper (Part 5), sealed in
an envelope, for sensitive traffic; the honest trade is spelled out in the
threat model.

### 6.4 Seizure drills

If your community runs the encrypted profile (§4.4), practise the two things
that only work if practised:

| Drill | How often | Command |
| --- | --- | --- |
| The unlock ceremony, with the real holders | After arming, after every holder change, and at least twice a year | `station unlock` (K holders present, fingerprint read aloud) |
| The community-continues path (restore from backup on fresh storage) | Quarterly, and before any upgrade | `scripts/drill-seizure-recovery.sh --profile plaintext` |
| The brick property (the closed container leaks nothing) | After arming and after every re-key | `scripts/drill-seizure-recovery.sh --profile encrypted` (Linux) |
| The UPS | Monthly: pull the mains and confirm the station shuts down cleanly on low battery rather than losing power | — |

The ceremony drill matters most. The failure mode is not cryptographic; it is
three holders who cannot be found, or who have never actually scanned the
request before. Under the plaintext profile only the second row applies.

### 6.5 Emergency governance — deciding faster, and nothing else

In a real crisis a seven-day proposal window is too slow. Emergency governance
(ADR-0023, ADR-0027) lets the community **compress the decision window** for a
narrow class of temporary measures — and deliberately does nothing else. It is
the sharpest capture lever in the system, so know exactly what it does:

- **Declaring takes a supermajority.** A declaration activates only once
  distinct electorate members' signatures reach two-thirds of the electorate
  (`ceil(2N/3)`, the author's own included). One person, or a bare majority,
  compresses nothing.
- **What it compresses:** the deliberation/voting window for `Emergency`-kind
  proposals admitted while the declaration is active — down to 24 hours (the
  floor; a charter cannot go lower). Everything else runs its normal window.
- **What it freezes and pins:** no charter amendment *or replacement founder
  charter* can be admitted (or enacted) while the emergency holds — the whole
  constitution is frozen, not just one door — and the electorate (who counts,
  who may vote) is pinned at the moment of activation, so nobody can be minted
  into it mid-crisis.
- **What it never touches:** settlement and dispute windows, the debt floor,
  certificates, reputation. A flood does not authorize economic restructuring.
- **How it ends:** by itself. Default 72 hours, at most 7 days per declaration,
  at most 14 days per chain of renewals (each renewal needs the full
  supermajority again), then a fixed 14-day cooldown. A part-signed declaration
  expires after 7 days. Every measure passed under it carries an enforced
  expiry. A community can also lift it early with the same supermajority.

**What works today.** A member who can vote asks for an emergency, signs one,
proposes a measure under it and asks to end it in the phone app, under
**Community → Charter & proposals → Emergencies** (ADR-0056). The phone has to
reach the station: nothing is signed offline, and `rrn wallet` has none of these
commands. The station also takes a declaration, a co-signature, an ending and a
measure from a carried delivery, and its own wallet signs with the commands
below, which counts only while that key can vote. No version of the app is
published yet, and these screens have not been tried on a real phone.

The app sends no notification, so agree beforehand how members tell each other
that a request is waiting. A request that would break a limit takes no effect
when its last signature arrives. The app tells only the member who signed last,
so that member should tell the others; `rrn governance emergency-status` lists
such a request for seven days.

**Set the station's clock first.** A computer with no clock battery comes back
from a power cut behind. Every window and expiry is read from its clock, and it
refuses a phone whose clock differs from its own by more than five minutes.

A member may have two declarations waiting. A measure is taken only while an
emergency is in force, and must end after its own vote closes. `rrn paper ingest`
answers `no-emergency` for one that came too early: keep the sheet and scan it
again once an emergency is in force. A rehearsal is a real emergency, and counts
toward the renewals and the 14-day limit.

The station's commands:

```sh
rrn governance emergency-declare "Flood — river road closed" "logistics" \
    --duration-secs 172800                 # request 48 h (clamped to 24 h … 7 d)
rrn governance emergency-cosign <declaration-hash>   # the station wallet's signature
rrn governance emergency-status            # active? reason, expiry, pinned electorate
rrn governance propose "…" "…" --kind emergency --expires-at <unix-secs>
rrn governance emergency-lapse <declaration-hash>    # start an early lift; needs co-signs too
rrn governance emergency-report            # afterwards: how many signed, and how each measure came out
```

`emergency-declare` and `emergency-cosign` say what came of the signature:
`in force`, `waiting: 2 of 3 signed`, `ended` for a request to end that now has
enough, or `stopped by the limits` and which limit. A stopped declaration takes
no more signatures. `emergency-lapse` says when asking was already enough to end
the emergency.

`rrn governance emergency-status` is the console banner. It lists every emergency
in force, what waits for signatures, counted and not named, and what the limits
stopped. `rrn status` and `rrn whoami` carry the same `emergency` field in their
`--format json` output (the plain text renderers do not print it). The app shows
a banner on Home and Governance for every emergency in force. The report says of
each measure whether it passed. Read it together when it is over; the design
relies on that review being *possible*, not on it being compulsory.

### 6.6 The outage drill — a facilitator's guide

The software's 72-hour outage scenario runs in seconds
([`phase-2-exit-evidence.md`](phase-2-exit-evidence.md)). The community's
version takes a half-day and real people, and it is the only way to learn where
*your* community actually breaks. Run it before you need it. This guide is for
the person facilitating.

**What you need.** The station on a UPS or battery; a printer and a phone
scanner app (Part 5); optionally a LoRa pair (6.3); paper and pens; about 8–20
members; four hours. Take a `station backup` first.

**Roles.** Assign before the day:

- *Facilitator* — runs the clock, calls the phases, keeps the log sheet.
- *Steward* — at the station console the whole time (ingest, export, status).
- *Two couriers* — one on foot, one "slow" (deliberately delays and reorders
  what they carry).
- *A merchant and a customer or two* — trade for real, with real goods (lunch
  works).
- *A holder quorum* — if you run the encrypted profile, the K key-holders.
- *One adversary* — briefed privately (below).
- *Everyone else* — members who transact, vote, and try to break things.

**Timeline.** The emergency step is optional and comes before the cut, because
phones sign only while they reach the station. It is a **real emergency**: it
counts toward the renewals and the 14-day limit (6.5), so agree to that before
the day.

| Time | Phase | What happens |
| --- | --- | --- |
| T−1 day | Prepare | Every member who will pay reserves a certificate (6.1). Steward prints credential cards for anyone who wants one. Facilitator briefs the adversary. |
| 0:00 | Normal | Fifteen minutes of ordinary trade on Wi-Fi. Steward notes `rrn balance` for a few members and the log length (`rrn history`). |
| 0:05 | Emergency (optional) | One member asks for a one-day emergency in the app, beginning the words with "Drill". Two thirds of the voters sign on their own phones, and everyone opens the app to see the banner. Then one member asks to end it and two thirds sign again. Leave measures out: each is a real vote that closes a day later and cannot be taken back. |
| 0:15 | **Cut** | Turn off the Wi-Fi access point. Phones can no longer reach the station. Announce it. |
| 0:15–2:15 | Outage | Trade continues *offline* on the devices that can: laptop members sign certificate-backed and plain payments into their `rrn wallet` outbox and export them to paper or a bundle; phone members trade on paper through a laptop member or wait (the app cannot sign offline yet). Couriers carry bundles to the steward on foot; the steward ingests and hands back receipt sheets. The slow courier holds one bundle back deliberately. One member's laptop "dies" (close it) after signing and exporting. If you have radios, push at least one bundle over LoRa. |
| 2:15 | Power loss (encrypted profile only) | Pull the station's power. Convene the holders and run `station unlock` — read the fingerprint aloud. Time it. |
| 2:45 | **Reconnect** | Wi-Fi back on. Laptop members run `rrn wallet submit`; phones reconnect and catch up; the slow courier finally delivers. |
| 3:00 | Reconcile | Steward reads every receipt outcome aloud: admitted / known / refused (and why). The adversary reveals what they tried. |
| 3:30 | Settle & debrief | Wait out the settlement window if you shortened it for the drill (`[settlement]` uniform override), or read the pending list. If you ran the emergency step, read `rrn governance emergency-report` aloud. Debrief. |

**The adversary's brief** (choose two or three; the software should catch every one):

1. Pay from two copies of one wallet, with a throwaway identity: no penalty,
   and the payment number still holds. Before the cut, the throwaway makes one
   payment and runs `rrn wallet submit`. Then put a copy of its
   `member.rrnwallet` on a second laptop, run `rrn wallet init --station
   <rrn1…> --restore <copy>` and `rrn wallet pair --url <host:port>`, confirm
   the pair, and run `rrn wallet sync`. During the outage, sign one payment on
   each laptop and send both to the station. Expect: each is judged on its own.
   Both used the same payment number, so the one that arrives second is refused
   `nonce-gap`; the member's standing is unchanged and no case opens.
   `rrn wallet sync` on that laptop then says another copy of the key has
   signed. Going over a certificate's limit, which is still punished, cannot be
   drilled this way: `rrn wallet` refuses to sign it.
2. Lose one member's sheet on the way (expect: the others land; that member's
   `rrn wallet status` still lists the sheet, and they export again).
3. Re-scan the same sheet twice (expect: same receipt, nothing double-counted).
4. Edit one character near the end of a one-page sheet's QR payload line before
   ingest (expect: that sheet is not ingested and is called damaged; the others
   are).

**The log sheet.** Record, per event: time, who, what carrier, and the receipt
outcome. Afterwards verify with the steward:

- every value is conserved — balances still sum to zero (`rrn balance` across
  members; the harness's `assert_conservation` is the software version);
- no record was silently lost — everything on the log sheet has a receipt or a
  known re-send;
- the two-copy payment, if you planted it, cost nobody their standing, and no
  case was opened for it (`rrn dispute equivocation list`);
- no settlement happened before its window elapsed from *arrival*;
- the ceremony completed with the holders you actually had.

**What you are really testing** is not the software. It is: does everyone know
how to reserve a certificate; can the couriers find the steward; do the holders
answer the phone; does the merchant trust an offline payment. Write down what
surprised you and fix the people-side before the storm.

The organizer-facing version of this guide is
[Running an outage drill](https://railroadnetwork.org/organizers/outage-drill.html)
on the docs site.

---

## Appendix — command quick reference

```sh
# lifecycle (on Linux, station and rrn commands go in `sudo -iu railroad`)
sudo deploy/linux/install.sh      # Linux: install, and again after every update
station init                      # once: create identity + storage (prompts passphrase)
station run                       # serve (prompts passphrase, or RRN_PASSPHRASE_FILE / RRN_PASSPHRASE)

# phones
station pair-mobile               # list pending pair requests + codes
station pair-mobile <rrn1-addr> --code <code>   # confirm one, typing the phone's code
station pair-mobile <rrn1-addr> --code <code> --money-only   # a retired key, to pay out only (§4.3)
station list-mobiles              # who is paired
station unpair <rrn1-addr>        # disconnect a phone (the member stays enrolled)

# enrollment — who may go into debt (pairing enrolls automatically)
station enroll <rrn1-addr>        # enroll a member who never pairs, after an in-person check
station enroll <rrn1-addr> --retire-key   # end a lost, stolen or departed member's key; vouches stand
station enroll <rrn1-addr> --revoke-fake  # revoke a fake; its vouches are void
station enroll --list             # the enrolled members, who is established, and through whom

# founding
rrn governance charter-begin --community-id <id> --principle … --right … --founder <addr> …
rrn governance charter-begin --replace …  # drop the unratified Charter and begin again
rrn governance charter-status     # ceremony progress
rrn governance charter            # the effective Charter

# safety net
station backup [--out <file>]     # encrypted archive; safe while running
sudo systemctl restart rrn-backup # Linux: run the nightly backup now (§4.1)
station restore <archive> [--force]
station restore-review [--confirm [--yes]]                # after a restore
station recovery setup --threshold K --holder <addr> …   # arm; prints shard QRs
station recovery status | show-shard <addr>
station recovery restore [--from-backup <archive>]       # the ceremony

# seizure resistance — encrypted at-rest profile (optional, Linux; §4.4)
station status                                            # at-rest profile + unlock state
station encrypt-in-place --holder <addr> … [--threshold K]  # migrate; K defaults to config (3)
station unlock                                            # boot ceremony → mount the volume
station vmk status | refresh --holder <addr> … [--threshold K]
scripts/drill-seizure-recovery.sh --profile plaintext|encrypted

# resilience (Part 6)
rrn cert request <commons> | list [<addr>]                # headroom certificates (§6.1)
rrn wallet note | voucher <tx_id> --out <file>            # one payment for its receiver (§2.4)
rrn wallet dispute list | show | raise | respond | rule | appeal | escalate | vote   # a member's part
rrn paper ingest --in <txt> --out <dir>                   # courier arrival (§6.2, Part 5)
rrn paper export-receipts --author <addr> --out <dir>     # receipts to carry back
rrn dtn answers --out <dir>                               # answers to your radio pushes, sealed
rrn dtn push --peer <hex|addr> --bundle <file> | status | bind --destination <32-hex>
rrn governance emergency-declare <reason> <scope> [--duration-secs N]
rrn governance emergency-cosign <hash> | emergency-lapse <hash>
rrn governance emergency-status | emergency-report
rrn dispute equivocation list | show | rule <id> <confirm|overturn> | reseat <id>
rrn wallet equivocation list | show | rule <id> <confirm|overturn> | reseat <id>  # a member juror (§6.1)
scripts/demo-phase-2-outage.sh [1|2|3]                    # the narrated 72-hour simulation

# everyday admin / poking around
rrn whoami | balance | history | transactions | status
rrn governance list | show | statutes
rrn dispute list | show
```

*Everything here is pre-audit research software. Run it with people you
trust, for stakes you can afford to lose, and report what breaks.*

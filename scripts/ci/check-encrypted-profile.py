#!/usr/bin/env python3
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time
from typing import NamedTuple

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PHONE = os.path.join(REPO, "target/debug/examples/holder_phone")
RUNBOOK = os.path.join(REPO, "docs/community-setup.md")
DATA = "/var/lib/railroad/.railroad/station"
STATE = f"{DATA}/state"
MARKER = "ledger-marker-7f3a91c6d2"
# `sudo` logs its command line, so the searches read what they look for from
# files.
PATTERN = "/run/rrn-marker"
SECRETS = "/run/rrn-secrets"
PASSPHRASE = ["first station passphrase", "second station passphrase",
              "third station passphrase", "fourth station passphrase"]
ANSI = re.compile(rb"\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b\[[0-9;?]*[a-zA-Z]")


class Shell:
    def __init__(self):
        pid, self.fd = pty.fork()
        if pid == 0:
            os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])
        self.log = b""
        self.seen = 0
        self.type("PS1='$ '")
        self.run("stty cols 4000")

    def text(self):
        return ANSI.sub(b"", self.log).decode(errors="replace")

    def expect(self, pattern, timeout=180):
        deadline = time.time() + timeout
        while time.time() < deadline:
            match = re.compile(pattern).search(self.text(), self.seen)
            if match:
                self.seen = match.end()
                return match
            if select.select([self.fd], [], [], 0.5)[0]:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    break
                self.log += chunk
                sys.stdout.buffer.write(chunk)
                sys.stdout.flush()
        sys.exit(f"\nFAILED: never saw {pattern!r}")

    def type(self, line):
        time.sleep(0.4)
        os.write(self.fd, (line + "\n").encode())

    def start(self, command):
        self.type(f'{command}; echo "<<$?>>"')

    def wait(self, status=0, timeout=180):
        before = self.seen
        got = int(self.expect(r"<<(\d+)>>", timeout).group(1))
        if status is not None and (got == 0) != (status == 0):
            sys.exit(f"\nFAILED: the command ended with status {got}")
        return self.text()[before:self.seen]

    def run(self, command, status=0):
        self.start(command)
        return self.wait(status)


def station_shell():
    shell = Shell()
    shell.type("sudo -iu railroad")
    shell.expect(r"railroad@.*\$ ")
    shell.type("PS1='$ '")
    shell.run("stty cols 4000")
    return shell


def answer_passphrase(shell, prompt, passphrase):
    shell.expect(prompt)
    shell.type(passphrase)


def new_passphrase(shell, passphrase):
    answer_passphrase(shell, "New wallet passphrase: ", passphrase)
    answer_passphrase(shell, "Confirm passphrase: ", passphrase)


def phone(*args):
    return subprocess.run([PHONE, *args], check=True, capture_output=True,
                          text=True).stdout.split()


def holders(name):
    return " ".join(f"--holder {address}" for address in phone("addresses", name, "5"))


class Armed(NamedTuple):
    shards: list
    vmk_address: str


def encrypt(shell, data_dir, name, current, new):
    where = f"--data-dir {data_dir} " if data_dir else ""
    shell.start(f"station {where}encrypt-in-place {holders(name)} --threshold 3")
    answer_passphrase(shell, "Wallet passphrase: ", current)
    new_passphrase(shell, new)
    shown = shell.expect(r"(?s)(.*)VMK address: (rrn1[a-z0-9]+)\s.*?last 6 characters")
    shell.type(shown.group(2)[-6:])
    shell.wait()
    shards = re.findall(r"or paste this if scanning fails: (rrnrecovery:[A-Za-z0-9+/=]+)",
                        shown.group(1))
    assert len(shards) == 5, f"{len(shards)} shards shown"
    return Armed(shards, shown.group(2))


def ask_to_unlock(shell):
    shell.start("station unlock")
    request = shell.expect(r"or send them this line: (rrnrecover-req:[A-Za-z0-9+/=]+)")
    shell.expect("when you have enough:")
    return request.group(1)


def paste(shell, responses):
    assert len(responses) >= 3, f"only {len(responses)} holders answered"
    for response in responses[:3]:
        shell.type(response)
    shell.type("")


def unlock(shell, name, shards):
    paste(shell, phone("respond", name, ask_to_unlock(shell), *shards))
    return shell.wait()


def unlock_refuses_old_holders(shell, name, shards, old_address):
    request = ask_to_unlock(shell)
    assert not phone("respond", name, request, *shards), "an old holder's phone answered"
    paste(shell, phone("respond-anyway", name, old_address, request, *shards))
    shell.expect("Paste more")
    os.write(shell.fd, b"\x04")
    shell.wait(status=1)


def stop_and_close_as_a_reboot_would(own):
    own.run("sudo systemctl stop rrn-station rrn-backup.timer rrn-backup.service")
    own.run("for m in $(findmnt -rno TARGET,SOURCE | awk '$2 ~ /rrnstate/ {print $1}');"
            " do sudo umount $m; done")
    own.run("for m in /dev/mapper/rrnstate-*; do [ -e $m ] && sudo cryptsetup close"
            " ${m##*/}; done; true")
    attached = ("sudo losetup --list --noheadings -O NAME,AUTOCLEAR,BACK-FILE |"
                " awk '$2 == 0 && /state[.]img/ {print $1}'")
    own.run(f"for d in $({attached}); do sudo losetup -d $d; done")
    own.run(f'test -z "$({attached})"')


def store_passphrase(own, passphrase):
    own.start("sudo -u railroad sh -c 'umask 077; systemd-ask-password"
             f' "Station passphrase:" > {STATE}/station.passphrase\'')
    answer_passphrase(own, "Station passphrase:", passphrase)
    own.wait()


def start_service(own):
    own.run("sudo systemctl reset-failed rrn-station && sudo systemctl start rrn-station")
    own.run("sleep 5; systemctl is-active rrn-station")


def answers(own):
    history = own.run("sudo -iu railroad rrn history")
    assert "charter" in history, "the station does not answer with its ledger"
    return history.count(" charter ")


def published(command, filled=()):
    """A command the walk types, which must stand in the runbook as written."""
    assert command in open(RUNBOOK).read(), f"the runbook does not have: {command}"
    for placeholder, value in filled:
        assert placeholder in command, placeholder
        command = command.replace(placeholder, value)
    return command


def marker_in(own, *paths, pattern=PATTERN):
    found = own.run(f"sudo grep -raFl -f {pattern} {' '.join(paths)} 2>/dev/null; true")
    return [line for line in found.splitlines() if line.startswith("/")]


def sudoers_rule():
    text = open(RUNBOOK).read()
    block = re.search(r"```\n(# /etc/sudoers\.d/rrn-station.*?)```", text, re.S)
    assert block, "the runbook's sudoers rule was not found"
    return block.group(1)


def install_station(own):
    os.makedirs("target/release", exist_ok=True)
    for program in ("station", "rrn"):
        shutil.copy(f"target/debug/{program}", f"target/release/{program}")
    own.run("sudo deploy/linux/install.sh")
    subprocess.run(["sudo", "tee", "/etc/sudoers.d/rrn-station"], input=sudoers_rule(),
                   text=True, check=True, stdout=subprocess.DEVNULL)
    own.run("sudo chmod 440 /etc/sudoers.d/rrn-station && sudo visudo -cf"
            " /etc/sudoers.d/rrn-station")


def main():
    if os.environ.get("CI") != "true":
        sys.exit("this changes the machine it runs on: CI only")
    os.chdir(REPO)
    own = Shell()

    install_station(own)
    own.run("sudo mkdir -p /mnt/stick && sudo mount -t tmpfs -o uid=railroad tmpfs /mnt/stick")
    for file, text in ((PATTERN, MARKER), (SECRETS, "\n".join(PASSPHRASE))):
        subprocess.run(["sudo", "tee", file], input=text, text=True, check=True,
                       stdout=subprocess.DEVNULL)

    shell = station_shell()
    shell.start("station init")
    new_passphrase(shell, PASSPHRASE[0])
    shell.wait()
    own.start("sudo sh -c 'umask 077; systemd-ask-password \"Station passphrase:\""
             " > /etc/railroad/passphrase'")
    answer_passphrase(own, "Station passphrase:", PASSPHRASE[0])
    own.wait()
    own.run("sudo chown railroad /etc/railroad/passphrase")
    own.run("sudo systemctl enable --now rrn-station rrn-backup.timer")
    own.run("sleep 5; systemctl is-active rrn-station")
    shell.run(f'rrn governance charter-init --community-id ci --principle "{MARKER}"'
              ' --right "Any member may contest"')
    assert marker_in(own, DATA), "the positive control: a plaintext ledger shows the marker"

    print("\n=== turn it on ===")
    own.run("sudo systemctl stop rrn-station rrn-backup.timer rrn-backup.service")
    shell.start("station backup --out /mnt/stick/before-encrypt.rrnbak")
    answer_passphrase(shell, "Wallet passphrase: ", PASSPHRASE[0])
    shell.wait()
    first = encrypt(shell, None, "first", PASSPHRASE[0], PASSPHRASE[1])
    store_passphrase(own, PASSPHRASE[1])
    own.run("sudo mkdir -p /etc/systemd/system/rrn-station.service.d")
    own.run(f"printf '[Service]\\nEnvironment=RRN_PASSPHRASE_FILE={STATE}/station.passphrase\\n'"
            " | sudo tee /etc/systemd/system/rrn-station.service.d/override.conf")
    own.run("sudo shred -u /etc/railroad/passphrase && sudo systemctl daemon-reload")
    start_service(own)
    answers(own)

    print("\n=== lock and unlock ===")
    stop_and_close_as_a_reboot_would(own)
    unlock(shell, "first", first.shards)
    start_service(own)
    assert marker_in(own, STATE), "the positive control: the open volume shows the marker"

    print("\n=== rotate onto a new container ===")
    own.run("sudo systemctl stop rrn-station rrn-backup.timer rrn-backup.service")
    shell.run("station status")
    shell.start("station backup --out /mnt/stick/rotate.rrnbak")
    answer_passphrase(shell, "Wallet passphrase: ", PASSPHRASE[1])
    shell.wait()
    shell.run(published("mkdir -m 700 ~/fresh"))
    shell.run(published(
        "find ~/.railroad/station/state -mindepth 1 -maxdepth 1 \\( -name station.db"
        " -o -name station.db-wal -o -name station.db-shm -o -name station.db-journal"
        " -o -name wallet.rrnwallet -o -name paired_mobiles.json"
        " -o -name recovery.rrnrecovery -o -name reticulum -o -name 'restore_*.json' \\)"
        " -exec cp -a -t ~/fresh {} +"))
    second = encrypt(shell, "~/fresh", "second", PASSPHRASE[1], PASSPHRASE[2])
    shell.run(published("cp ~/.railroad/station/config.toml ~/fresh/"))
    stop_and_close_as_a_reboot_would(own)
    shell.run(published("mv ~/.railroad/station ~/station-old"))
    shell.run(published("mv ~/fresh ~/.railroad/station"))
    unlock(shell, "second", second.shards)
    store_passphrase(own, PASSPHRASE[2])
    start_service(own)
    assert answers(own) == 1, "the ledger did not come across"
    review = shell.run("station restore-review")
    assert "No restore is waiting" in review, "a rotation restarted members' windows"
    assert marker_in(own, STATE), "the ledger did not come across"
    shell.run(published("rm -r ~/station-old"))

    print("\n=== the old holders open nothing ===")
    stop_and_close_as_a_reboot_would(own)
    unlock_refuses_old_holders(shell, "first", first.shards, first.vmk_address)
    own.run(f"mountpoint -q {STATE}", status=1)

    print("\n=== recover from an archive onto an empty directory ===")
    unlock(shell, "second", second.shards)
    shell.start("station backup --out /mnt/stick/recover.rrnbak")
    answer_passphrase(shell, "Wallet passphrase: ", PASSPHRASE[2])
    shell.wait()
    shell.run("cp ~/.railroad/station/config.toml /mnt/stick/config.toml")
    stop_and_close_as_a_reboot_would(own)
    shell.run("mv ~/.railroad/station ~/station-lost")
    shell.start("station restore /mnt/stick/recover.rrnbak")
    answer_passphrase(shell, "Wallet passphrase: ", PASSPHRASE[2])
    shell.wait()
    shell.run(published(
        "awk '/^\\[/ {skip = /^\\[storage/} !skip' <saved-config.toml>"
        " > ~/.railroad/station/config.toml",
        [("<saved-config.toml>", "/mnt/stick/config.toml")]))
    third = encrypt(shell, None, "third", PASSPHRASE[2], PASSPHRASE[3])
    store_passphrase(own, PASSPHRASE[3])
    start_service(own)
    held = own.run("sudo -iu railroad rrn status")
    assert "not yet reviewed" in held, "members were let in before the review"
    own.run(f"sudo test ! -e {DATA}/restore_review.json")
    shell.run("station restore-review")
    shell.start("station restore-review --confirm")
    shell.expect(r"\[y/N\] ")
    shell.type("y")
    shell.wait()
    let_in = own.run("sudo -iu railroad rrn status")
    assert "not yet reviewed" not in let_in, "the confirmation did not let members in"
    assert answers(own) == 1, "records were lost"
    assert marker_in(own, STATE), "the recovered ledger lacks the marker"

    print("\n=== nothing of the ledger lies outside the volume ===")
    stop_and_close_as_a_reboot_would(own)
    everywhere = ("/var/lib/railroad", "/etc/railroad", "/tmp", "/var/tmp", "/dev/shm",
                  "/var/log", "/mnt/stick")
    outside = marker_in(own, *everywhere)
    assert not outside, f"the ledger lies outside the volume: {outside}"
    outside = marker_in(own, *everywhere, pattern=SECRETS)
    assert not outside, f"a passphrase lies outside the volume: {outside}"
    journal = own.run(f"sudo journalctl --no-pager | sudo grep -c -f {PATTERN}; true")
    assert re.search(r"^0\s*$", journal, re.M), "the journal holds ledger text"
    unlock(shell, "third", third.shards)
    assert marker_in(own, STATE), "the positive control after the sweep"

    print("\nthe encrypted profile's commands work as written")


if __name__ == "__main__":
    main()

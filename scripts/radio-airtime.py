#!/usr/bin/env python3
"""Airtime figures for a station's LoRa radio, as quoted in
docs/lora-radio-bringup.md and docs/threat-model.md.

These are formula values. No radio has measured them: the field test in the
guide does that.

Time on air is Semtech's LoRa formula, with the preamble length, one header byte
per LoRa packet and the split into two LoRa packets that RNode firmware 1.86
uses. Packet sizes were measured between two `rnsd` 1.5.2 instances over local
TCP held to the radio's packet size.
"""
import argparse
import collections
import math

BANDWIDTH_HZ = 125_000
CODING_RATE = 5  # 4/5
SPREADING_FACTORS = (7, 8, 9, 10, 12)
DEFAULT_SF = 8

ANNOUNCE_BYTES = 232
# The adapter announces at start, 20 seconds later, then every nine to eleven
# minutes.
OWN_PER_HOUR = 6
# A relaying rnsd repeats an announcement up to twice (PATHFINDER_R), and after
# a station's first hour takes about one an hour from it
# (announce_rate_target 3600, grace 5).
REPEATS_PER_HOUR = 2
# Stations whose announcements reach this one, which it then repeats.
OTHERS = (0, 1, 3, 10, 100)
# Reticulum's default cap on those repeats, as a share of the bit rate.
ANNOUNCE_CAP_PERCENT = 2

# One 480-byte station frame over an already open LXMF link: what the sender
# puts on air, and what the other side answers.
FRAME_BYTES = 480
SENDER_PACKETS = (195, 483, 211)
ANSWER_PACKETS = (115, 83)
CHANNEL_SHARE = 0.5
MESSAGE_BYTES = 2000

FrameRates = collections.namedtuple(
    "FrameRates", "on_air_bytes_per_sec shared_channel_bytes_per_sec"
)


def lora_packet_seconds(payload, sf, bandwidth_hz=BANDWIDTH_HZ, coding_rate=CODING_RATE):
    symbol = 2**sf / bandwidth_hz
    preamble = max(18, math.ceil(0.024 / symbol))
    low_rate = 1 if symbol > 0.016 else 0
    coded = math.ceil((8 * payload - 4 * sf + 44) / (4 * (sf - 2 * low_rate)))
    return (preamble + 4.25 + 8 + max(coded, 0) * coding_rate) * symbol


def packet_seconds(size, sf, bandwidth_hz=BANDWIDTH_HZ, coding_rate=CODING_RATE):
    seconds = 0.0
    while size > 0:
        part = min(size, 254)
        seconds += lora_packet_seconds(part + 1, sf, bandwidth_hz, coding_rate)
        size -= part
    return seconds


def frame_seconds(packets, sf, bandwidth_hz=BANDWIDTH_HZ, coding_rate=CODING_RATE):
    return sum(packet_seconds(size, sf, bandwidth_hz, coding_rate) for size in packets)


def frame_rates(sf, bandwidth_hz=BANDWIDTH_HZ, coding_rate=CODING_RATE):
    sending = frame_seconds(SENDER_PACKETS, sf, bandwidth_hz, coding_rate)
    answers = frame_seconds(ANSWER_PACKETS, sf, bandwidth_hz, coding_rate)
    return FrameRates(
        FRAME_BYTES / sending, CHANNEL_SHARE * FRAME_BYTES / (sending + answers)
    )


def percent_of_an_hour(seconds):
    return seconds / 36


def bit_rate(sf):
    """The nominal rate, which Reticulum's announce cap is a percentage of."""
    return sf * 4 / CODING_RATE * BANDWIDTH_HZ / 2**sf


def idle_percent(others, sf):
    seconds = packet_seconds(ANNOUNCE_BYTES, sf)
    repeats = percent_of_an_hour(others * REPEATS_PER_HOUR * seconds)
    most = ANNOUNCE_CAP_PERCENT * seconds / (ANNOUNCE_BYTES * 8 / bit_rate(sf))
    return percent_of_an_hour(OWN_PER_HOUR * seconds) + min(repeats, most)


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def name(sf):
    return f"SF{sf} (default)" if sf == DEFAULT_SF else f"SF{sf}"


def duration(seconds):
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.0f} min"


def main():
    print("Radio, 125 kHz, coding rate 4/5\n")
    table(
        (
            "Setting",
            "Raw bit rate",
            "One 480-byte frame and its answers",
            "Default pace, frame bytes a second",
            f"A {MESSAGE_BYTES // 1000} kB message at that pace",
        ),
        (
            (
                name(sf),
                f"{bit_rate(sf) / 1000:.1f} kbit/s",
                f"{frame_seconds(SENDER_PACKETS + ANSWER_PACKETS, sf):.1f} s on air",
                f"{frame_rates(sf).shared_channel_bytes_per_sec:.0f}",
                duration(MESSAGE_BYTES / frame_rates(sf).shared_channel_bytes_per_sec),
            )
            for sf in SPREADING_FACTORS
        ),
    )
    print("Idle: share of an hour spent on announcements, by other stations heard\n")
    table(
        ("Setting", *(f"{n} other{'' if n == 1 else 's'}" for n in OTHERS)),
        (
            (name(sf), *(f"{idle_percent(n, sf):.2f} %" for n in OTHERS))
            for sf in SPREADING_FACTORS
        ),
    )


def print_rates():
    for sf in range(7, 13):
        for bandwidth_hz in (125_000, 250_000, 500_000):
            for coding_rate in range(5, 9):
                on_air, shared = frame_rates(sf, bandwidth_hz, coding_rate)
                print(sf, bandwidth_hz, coding_rate, repr(on_air), repr(shared))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LoRa airtime figures for a station's radio")
    parser.add_argument(
        "--rates",
        action="store_true",
        help="print the on-air and shared-channel bytes a second for SF7 to SF12",
    )
    if parser.parse_args().rates:
        print_rates()
    else:
        main()

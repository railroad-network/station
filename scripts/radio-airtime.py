#!/usr/bin/env python3
"""Airtime figures for a station's LoRa radio, as quoted in
docs/lora-radio-bringup.md and docs/threat-model.md.

These are formula values. No radio has measured them: the field test in the
guide does that.

Time on air is Semtech's LoRa formula, with the preamble length, one header byte
per LoRa packet and the split into two LoRa packets that RNode firmware 1.86
uses. Packet sizes were measured between two `rnsd` 1.5.2 instances over local
TCP, where a radio link may cut large transfers differently.
"""
import math

BANDWIDTH_HZ = 125_000
CODING_RATE = 5  # 4/5
SPREADING_FACTORS = (7, 8, 9, 10, 12)
DEFAULT_SF = 8

ANNOUNCE_BYTES = 232
# The adapter announces at start, 20 seconds later, then every nine to eleven
# minutes.
OWN_FIRST_HOUR = 8
OWN_PER_HOUR = 6
# A relaying rnsd repeats an announcement up to twice (PATHFINDER_R). It takes
# six from a station in that station's first hour, then about one an hour
# (announce_rate_target 3600, grace 5).
REPEATS_FIRST_HOUR = 12
REPEATS_PER_HOUR = 2
# Stations whose announcements reach this one, which it then repeats.
OTHERS = (0, 1, 3, 10, 100)

# What the generated config sets at a 1 % limit.
ANNOUNCE_CAP_PERCENT = 0.5

# One 480-byte station frame, over an already open LXMF link.
FRAME_BYTES = 480
SENDER_PACKETS = (195, 675, 20)
# The default budget: [lora] raw_bytes_per_sec = 250 at duty_cycle_percent = 1.
PAYLOAD_BYTES_PER_SEC = 2.5


def lora_packet_seconds(payload, sf):
    symbol = 2**sf / BANDWIDTH_HZ
    preamble = max(18, math.ceil(0.024 / symbol))
    low_rate = 1 if symbol > 0.016 else 0
    coded = math.ceil((8 * payload - 4 * sf + 44) / (4 * (sf - 2 * low_rate)))
    return (preamble + 4.25 + 8 + max(coded, 0) * CODING_RATE) * symbol


def packet_seconds(size, sf):
    seconds = 0.0
    while size > 0:
        part = min(size, 254)
        seconds += lora_packet_seconds(part + 1, sf)
        size -= part
    return seconds


def percent_of_an_hour(seconds):
    return seconds / 36


def bit_rate(sf):
    """The nominal rate, which Reticulum's announce_cap is a percentage of."""
    return sf * 4 / CODING_RATE * BANDWIDTH_HZ / 2**sf


def idle_percent(others, sf, own=OWN_PER_HOUR, repeats_each=REPEATS_PER_HOUR):
    seconds = packet_seconds(ANNOUNCE_BYTES, sf)
    repeats = percent_of_an_hour(others * repeats_each * seconds)
    most = ANNOUNCE_CAP_PERCENT * seconds / (ANNOUNCE_BYTES * 8 / bit_rate(sf))
    return percent_of_an_hour(own * seconds) + min(repeats, most)


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def name(sf):
    return f"SF{sf} (default)" if sf == DEFAULT_SF else f"SF{sf}"


def main():
    print("Radio, 125 kHz, coding rate 4/5\n")
    table(
        ("Setting", "Raw bit rate", "Bytes a second in full packets", "One announcement"),
        (
            (
                name(sf),
                f"{bit_rate(sf) / 1000:.1f} kbit/s",
                f"{254 / lora_packet_seconds(255, sf):.0f}",
                f"{packet_seconds(ANNOUNCE_BYTES, sf):.2f} s",
            )
            for sf in SPREADING_FACTORS
        ),
    )
    for title, own, repeats_each in (
        ("Idle, first hour after they all start", OWN_FIRST_HOUR, REPEATS_FIRST_HOUR),
        ("Idle, from then on", OWN_PER_HOUR, REPEATS_PER_HOUR),
    ):
        print(f"{title}: share of an hour, by other stations heard\n")
        table(
            ("Setting", *(f"{n} other{'' if n == 1 else 's'}" for n in OTHERS)),
            (
                (
                    name(sf),
                    *(f"{idle_percent(n, sf, own, repeats_each):.2f} %" for n in OTHERS),
                )
                for sf in SPREADING_FACTORS
            ),
        )
    print(
        f"Busy: one neighbour, sending {FRAME_BYTES}-byte frames at the default "
        f"budget of {PAYLOAD_BYTES_PER_SEC} B/s\n"
    )
    rows = []
    for sf in SPREADING_FACTORS:
        frame = sum(packet_seconds(size, sf) for size in SENDER_PACKETS)
        frames = PAYLOAD_BYTES_PER_SEC * 3600 / FRAME_BYTES
        wanted = idle_percent(1, sf) + percent_of_an_hour(frames * frame)
        fits = max(1 - idle_percent(1, sf), 0) * 36 / frame * FRAME_BYTES / 3600
        rows.append(
            (name(sf), f"{frame:.1f} s", f"{wanted:.2f} %", f"{fits:.1f} B/s")
        )
    table(
        (
            "Setting",
            "Sender's airtime for one frame",
            "Asked of the radio",
            "Frame bytes that fit in 1 %",
        ),
        rows,
    )


if __name__ == "__main__":
    main()

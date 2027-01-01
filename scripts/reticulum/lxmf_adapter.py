#!/usr/bin/env python3
# Reticulum LXMF adapter (ADR-0026 §3). A supervised co-process the
# station drives to move opaque carrier frames over LXMF. Unlike the earlier spike
# helper (throwaway), this is a supported component: it is the ONE place RNS/LXMF
# is spoken, because RNS exposes no language-neutral send/receive RPC (ADR-0026).
#
# It attaches to a running, station-supervised `rnsd` shared instance and:
#   - reads OUTBOUND messages on stdin  (station → adapter): {dest_hex, frame}
#     and sends each as an LXMF message carrying `frame` as opaque bytes;
#   - writes INBOUND messages on stdout (adapter → station): {source_hex, frame}
#     for each LXMF message delivered to us whose signature LXMF validated;
#   - writes a DROP NOTICE on stdout: {"!dropped:" + dest_hex, frame} for each
#     outbound frame dropped before LXMF took it, so the station refunds its
#     airtime.
#
# Standard output carries those messages and nothing else. Reticulum prints its
# log lines there, some of them about packets anyone in range can send, so
# everything printed goes to standard error, the log stream.
#
# Wire framing (both directions), matching rrn_station::reticulum::codec:
#   u32 body_len (BE) · u16 endpoint_len (BE) · endpoint (utf-8 hex) · frame bytes
#
# The adapter holds no RRN key. Its LXMF identity is a rotatable reachability
# handle (ADR-0013 "bind, do not collapse"); integrity of anything carried rides
# on the app-layer sealed/signed envelope, never on LXMF.
#
# Verified against rns==1.5.2 / lxmf==1.1.1 by the reticulum-spike CI lane
# (2026-12-09).
import argparse
import collections
import os
import random
import struct
import sys
import threading
import time


def claim_stdout_for_frames():
    frame_fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    return frame_fd


FRAME_FD = claim_stdout_for_frames()

import RNS
import LXMF

DROPPED_PREFIX = "!dropped:"
DEST_HASH_BYTES = RNS.Reticulum.TRUNCATED_HASHLENGTH // 8

# Every announcement spends radio airtime, its own and each neighbour's repeat of
# it (docs/lora-radio-bringup.md has the figures).
ANNOUNCE_INTERVAL_SECS = 10 * 60
ANNOUNCE_JITTER_SECS = 60
# rnsd 1.5.2 can drop the first announcement it sees from a destination: it may
# try to send it before it has recorded the path. So the start one is said twice.
ANNOUNCE_REPEAT_SECS = 20

# A path request for an unknown sender goes out on every rnsd interface, and
# anyone can pose as an unknown sender.
SOURCE_PATH_REQUEST_WINDOW_SECS = 10 * 60
PATH_REQUESTS_PER_MINUTE = 6


class PathRequestLimiter:
    def __init__(self, clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._granted_at = collections.OrderedDict()
        self._last_minute = collections.deque()

    def allow(self, source_hash):
        with self._lock:
            now = self._clock()
            while self._granted_at:
                oldest = next(iter(self._granted_at))
                if now - self._granted_at[oldest] < SOURCE_PATH_REQUEST_WINDOW_SECS:
                    break
                del self._granted_at[oldest]
            while self._last_minute and now - self._last_minute[0] >= 60:
                self._last_minute.popleft()
            if source_hash in self._granted_at or len(self._last_minute) >= PATH_REQUESTS_PER_MINUTE:
                return False
            self._granted_at[source_hash] = now
            self._last_minute.append(now)
            return True


def read_exact(stream, n):
    buf = b""
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None  # EOF
        buf += chunk
    return buf


def read_message(stream):
    header = read_exact(stream, 4)
    if header is None:
        return None
    (body_len,) = struct.unpack(">I", header)
    body = read_exact(stream, body_len)
    if body is None or len(body) < 2:
        return None
    (ep_len,) = struct.unpack(">H", body[:2])
    endpoint = body[2 : 2 + ep_len].decode("utf-8", "replace")
    frame = body[2 + ep_len :]
    return endpoint, frame


def write_message(stream_fd, endpoint, frame):
    ep = endpoint.encode("utf-8")
    body = struct.pack(">H", len(ep)) + ep + frame
    os.write(stream_fd, struct.pack(">I", len(body)) + body)


def load_or_create_identity(path):
    if os.path.isfile(path):
        return RNS.Identity.from_file(path)
    ident = RNS.Identity()
    ident.to_file(path)
    return ident


def main():
    p = argparse.ArgumentParser(description="Reticulum LXMF adapter")
    p.add_argument("--config", required=True)
    p.add_argument("--identity", required=True)
    p.add_argument("--max-frame", type=int, default=500)
    args = p.parse_args()

    # Attach to the station-supervised rnsd shared instance (never own the
    # interfaces ourselves).
    RNS.Reticulum(args.config, require_shared_instance=True)
    router = LXMF.LXMRouter(storagepath=os.path.join(args.config, "lxmf_adapter"))
    identity = load_or_create_identity(args.identity)
    source = router.register_delivery_identity(identity, display_name="rrn-station")
    router.announce(source.hash)

    out_lock = threading.Lock()
    path_requests = PathRequestLimiter(time.monotonic)

    def report_dropped(dest_hash, frame):
        # Echo the parsed hash, never the raw input: bytes.fromhex skips
        # whitespace, and a padded endpoint would overrun the station's cap.
        with out_lock:
            write_message(FRAME_FD, DROPPED_PREFIX + dest_hash.hex(), frame)

    def on_delivery(message):
        src = message.source_hash.hex() if message.source_hash else ""
        if message.signature_validated is not True:
            reason = message.unverified_reason
            sys.stderr.write(
                "dropping unauthenticated LXMF message from %s (reason %r)\n" % (src, reason)
            )
            if (
                reason == LXMF.LXMessage.SOURCE_UNKNOWN
                and message.source_hash
                and path_requests.allow(message.source_hash)
            ):
                # Learn the sender's identity so its next LXMF message (a later
                # poke or retransmit) validates; this one stays dropped.
                RNS.Transport.request_path(message.source_hash)
            return
        # Cap inbound frame size defensively — a peer must not be able to push an
        # oversize LXMF resource that the station would then buffer.
        if message.content is not None and len(message.content) > args.max_frame:
            sys.stderr.write("dropping oversize inbound frame (%d bytes)\n" % len(message.content))
            return
        with out_lock:
            write_message(FRAME_FD, src, message.content)

    router.register_delivery_callback(on_delivery)

    def announce_loop():
        pause = ANNOUNCE_REPEAT_SECS
        while True:
            time.sleep(pause)
            try:
                router.announce(source.hash)
            except Exception:
                pass
            pause = ANNOUNCE_INTERVAL_SECS + random.uniform(
                -ANNOUNCE_JITTER_SECS, ANNOUNCE_JITTER_SECS
            )

    threading.Thread(target=announce_loop, daemon=True).start()

    # The station sends a frame again when it has not heard about it, and on a
    # busy channel the first copy is often still waiting here, where a second
    # would only spend airtime.
    unfinished = {}

    # Outbound loop: drain stdin, send each frame over LXMF.
    stdin = sys.stdin.buffer
    while True:
        msg = read_message(stdin)
        if msg is None:
            break  # station closed the pipe → shut down
        dest_hex, frame = msg
        try:
            dest_hash = bytes.fromhex(dest_hex)
        except ValueError:
            dest_hash = None
        if dest_hash is None or len(dest_hash) != DEST_HASH_BYTES:
            sys.stderr.write("bad destination: %r; frame dropped\n" % dest_hex[:80])
            continue
        if not RNS.Transport.has_path(dest_hash):
            RNS.Transport.request_path(dest_hash)
            # LXMF will hold and retry; we drop this send if the identity is not
            # yet known, and the station's DtnSyncer resends on its own timer.
        recipient = RNS.Identity.recall(dest_hash)
        if recipient is None:
            sys.stderr.write(
                "no path yet to %s; frame dropped, will be resent\n" % dest_hash.hex()
            )
            report_dropped(dest_hash, frame)
            continue
        finished = (
            LXMF.LXMessage.DELIVERED,
            LXMF.LXMessage.REJECTED,
            LXMF.LXMessage.CANCELLED,
            LXMF.LXMessage.FAILED,
        )
        unfinished = {k: m for k, m in unfinished.items() if m.state not in finished}
        if (dest_hash, frame) in unfinished:
            report_dropped(dest_hash, frame)
            continue
        dest = RNS.Destination(
            recipient, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
        )
        lxm = LXMF.LXMessage(dest, source, frame, desired_method=LXMF.LXMessage.DIRECT)
        unfinished[(dest_hash, frame)] = lxm
        router.handle_outbound(lxm)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Read what firstlight writes, using only the Python standard library.

Sources (pick one):
  read_stream.py --format frames FILE      an hour file under OUT/frames/ or OUT/bundles/
  read_stream.py --format frames -         the client's --stdout, piped in
  read_stream.py --format frames --unix PATH   the client's --unix socket, live
  read_stream.py --format json FILE|-|--unix PATH   --per-action --format json output

Frame layout ("mpx1", all integers little-endian), see the README:
  0 u32 length of the rest | 4 u8 type | 5 u8 flags | 6 u16 actions (or index)
  8 u64 seq | 16 u64 rx_ns | 24 u64 tx_ns | 32 [32] hash | 64 payload
Type 0x02 is a control message: compact JSON from offset 8.

An LZ4 payload (flag bit 1) needs an LZ4 library; run the client with
`--format bundles` and every record arrives uncompressed instead.
"""

import argparse
import json
import socket
import struct
import sys

T_TX, T_CTL, T_ACTS, T_ACT = 0x01, 0x02, 0x03, 0x04
F_INLINE, F_LZ4, F_PATH2, F_LAST, F_SIGNED = 0x01, 0x02, 0x04, 0x08, 0x10
HDR = struct.Struct("<IBBHQQQ32s")  # 64 bytes
MAX_FRAME = 64 << 20


def read_exact(f, n):
    """n bytes from a binary file-like object, or None at a clean end of stream."""
    buf = bytearray()
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            if buf:
                raise EOFError("stream ended inside a frame")
            return None
        buf += chunk
    return bytes(buf)


def frames(f):
    """Yield each whole mpx1 frame (length prefix included)."""
    while True:
        head = read_exact(f, 4)
        if head is None:
            return
        (n,) = struct.unpack("<I", head)
        if not 4 <= n <= MAX_FRAME:
            raise ValueError(f"frame length {n} out of range")
        body = read_exact(f, n)
        if body is None:
            raise EOFError("stream ended inside a frame")
        yield head + body


def describe_frame(fr):
    ftype = fr[4]
    if ftype == T_CTL:
        return "control " + fr[8:].decode("utf-8", "replace")
    if ftype not in (T_TX, T_ACTS, T_ACT) or len(fr) < HDR.size:
        return f"skip type=0x{ftype:02x}"  # unknown types are skipped, as the client does
    _, _, flags, actions, seq, rx_ns, tx_ns, h = HDR.unpack_from(fr)
    kind = {T_TX: "tx", T_ACTS: "acts", T_ACT: "act"}[ftype]
    count = "index" if ftype == T_ACT else "actions"
    return (
        f"record type={kind} seq={seq} rx_ns={rx_ns} tx_ns={tx_ns} hash=0x{h.hex()} "
        f"inline={int(bool(flags & F_INLINE))} lz4={int(bool(flags & F_LZ4))} "
        f"path={2 if flags & F_PATH2 else 1} {count}={actions} bytes={len(fr) - HDR.size}"
    )


def describe_json(line):
    j = json.loads(line)
    t = j.get("t")
    if t == "action":
        return (
            f"action seq={j['seq']} idx={j['idx']} last={int(j['last'])} kind={j['kind']} asset={j['asset']} "
            f"nonce={j['nonce']} verify={j['verify']} signer={j.get('signer')} hash={j['hash']}"
        )
    if t == "check":  # --verify after: what the check of an action printed earlier said
        return f"check seq={j['seq']} idx={j['idx']} verify={j['verify']} signer={j['signer']} hash={j['hash']}"
    if t == "tx":
        return f"bundle seq={j['seq']} hash={j['hash']} actions={j['actions']} bytes={len(j['bundle']) // 2 - 1}"
    return "control " + json.dumps(j, separators=(",", ":"))


class Wrong(Exception):
    """The input is not what --format says."""


def read_frames(src):
    try:
        yield from frames(src)
    except ValueError as e:
        raise Wrong(f"these are not frames ({e}); JSON lines need --format json") from None


def read_json(src):
    """Yield each JSON line. A last line without its line end can be cut short."""
    for raw in src:
        if not raw.strip():
            continue
        try:
            json.loads(raw)
        except ValueError:  # not UTF-8, or not JSON
            if raw[:1] == b"{" and not raw.endswith(b"\n"):
                raise EOFError("stream ended inside a line") from None
            raise Wrong("these are not JSON lines; the client's default output needs --format frames") from None
        yield raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--format", choices=["frames", "json"], required=True)
    ap.add_argument("--unix", metavar="PATH", help="connect to the client's --unix socket")
    ap.add_argument("source", nargs="?", help="a file, or - for stdin")
    a = ap.parse_args()
    if bool(a.unix) == bool(a.source):
        ap.error("give exactly one of FILE, - or --unix PATH")
    if a.unix:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(a.unix)
        src = s.makefile("rb")
    elif a.source == "-":
        src = sys.stdin.buffer
    else:
        src = open(a.source, "rb")
    out = sys.stdout
    try:
        if a.format == "frames":
            for fr in read_frames(src):
                print(describe_frame(fr), file=out, flush=bool(a.unix))
        else:
            for raw in read_json(src):
                print(describe_json(raw), file=out, flush=bool(a.unix))
    except EOFError as e:
        print(f"the last record is incomplete ({e}); everything before it was read", file=sys.stderr)
        # normal for the file the client is writing now, not for a live stream
        return 1 if a.unix or a.source == "-" else 0
    except Wrong as e:
        print(f"cannot read this: {e}", file=sys.stderr)
        return 1
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

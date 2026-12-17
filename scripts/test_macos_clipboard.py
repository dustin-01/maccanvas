"""Verify the shipped clipboard commands against real AppKit on an isolated CI Mac."""

import base64
import os
from pathlib import Path
import re
import subprocess
import sys


def command(name):
    source = (Path(__file__).resolve().parent.parent / "src" / "files.rs").read_text(
        encoding="utf-8"
    )
    match = re.search(
        rf"const\s+{name}:\s*&str\s*=\s*r#\"(.*?)\"#;", source, re.DOTALL
    )
    if match is None:
        raise RuntimeError(f"Cannot locate the shipped {name} command")
    return match.group(1)


def invoke(script, data=b""):
    result = subprocess.run(
        ["/bin/sh", "-c", script],
        input=data,
        capture_output=True,
        timeout=20,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"Native Mac clipboard helper exited {result.returncode}: "
            f"{result.stderr.decode('utf-8', errors='replace')}"
        )
    return result.stdout


def write_payload(parts):
    return f"{len(parts)}\n".encode("ascii") + b"".join(
        kind + f"{len(data):08}\n".encode("ascii") + data
        for kind, data in parts.items()
    )


def read_snapshot(output):
    revision, _, payload = output.partition(b"\n")
    parts = {}
    while payload:
        kind, size = payload[:1], int(payload[1:9])
        assert payload[9:10] == b"\n" and len(payload) >= size + 10
        assert kind not in parts
        parts[kind] = payload[10 : 10 + size]
        payload = payload[10 + size :]
    return int(revision), parts


def main():
    if sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError(
            "Run this test only on an isolated GitHub Actions Mac. "
            "It deliberately replaces that test machine's clipboard."
        )
    helper = command("MAC_CLIPBOARD")
    samples = [
        "",
        "MacCanvas Unicode: caf\u00e9 \u03bb \U0001f34e\nsecond line",
        "{\\rtf1 This must remain literal plain text.}",
        "%!PS-Adobe-3.0 EPSF-3.0\nThis must remain literal plain text.",
        "MacCanvas clipboard test\n" * 10_000,
        "x" * 38_723,
        "x" * 712_093,
        "x" * (1024 * 1024),
    ]
    for sample in samples:
        encoded = sample.encode("utf-8")
        revision, parts = read_snapshot(invoke(helper + " write", write_payload({b"T": encoded})))
        assert parts == {}, "A write must only acknowledge its revision"
        assert read_snapshot(invoke(helper + " all manual")) == (revision, {b"T": encoded})
        assert read_snapshot(invoke(helper + f" {revision}")) == (revision, {})
    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=")
    revision, _ = read_snapshot(invoke(helper + " write", write_payload({b"P": png})))
    assert read_snapshot(invoke(helper + " all")) == (revision, {b"P": png})
    rich = {
        b"H": b"<b>MacCanvas</b>" * 50_000,
        b"P": png,
        b"R": br"{\rtf1 MacCanvas}",
        b"T": b"MacCanvas",
    }
    wire = write_payload(rich)
    revision, _ = read_snapshot(invoke(helper + " write", wire))
    assert read_snapshot(invoke(helper + " all")) == (revision, rich)
    assert read_snapshot(invoke(helper + " baseline")) == (revision, {})
    for invalid, reason in (
        (b"", b"incomplete_input"),
        (b"0\n", b"invalid_payload"),
        (b"1\nX00000000\n", b"invalid_payload"),
        (b"1\nT0000000x\n", b"invalid_payload"),
        (b"2\nT00000001\nxT00000001\ny", b"invalid_payload"),
        (b"2\nT00000001\nx", b"incomplete_input"),
        (b"1\nP00000", b"incomplete_input"),
        (wire[:-1], b"incomplete_input"),
        (wire + b"x", b"invalid_payload"),
        (b"1\nT00000001\n\xff", b"invalid_utf8"),
        (b"1\nT01048577\n", b"payload_too_large"),
        (b"1\nP16777217\n", b"payload_too_large"),
    ):
        result = subprocess.run(
            ["/bin/sh", "-c", helper + " write"],
            input=invalid,
            capture_output=True,
            timeout=20,
            check=False,
        )
        assert result.returncode != 0
        assert b'"reason":"' + reason + b'"' in result.stderr
        assert read_snapshot(invoke(helper + " all")) == (revision, rich)
    invoke(helper + " write", write_payload({b"T": b""}))
    print("PASS: AppKit clipboard round trips Unicode, HTML, RTF, PNG and revision checks.")


if __name__ == "__main__":
    main()

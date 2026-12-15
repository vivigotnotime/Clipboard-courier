"""Command-line interface for a Courier device.

    python -m courier enroll --user alice --device laptop1 [--data-dir DIR] [--out FILE]

Later pieces add install, send, listen, verify and import-crl.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from courier.errors import CourierError
from courier.identity import DeviceId
from courier.paths import DevicePaths, default_data_dir
from courier.pki import enrollment
from courier.storage.keystore import MIN_PASSPHRASE_LENGTH


def _new_passphrase() -> bytes:
    first = getpass.getpass("New device passphrase: ").encode()
    if len(first) < MIN_PASSPHRASE_LENGTH:
        raise CourierError(f"passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    if getpass.getpass("Repeat device passphrase: ").encode() != first:
        raise CourierError("passphrases do not match")
    return first


def cmd_enroll(args: argparse.Namespace) -> None:
    device = DeviceId.create(args.user, args.device)         # validate before asking anything
    paths = DevicePaths(args.data_dir)
    out = args.out or Path(f"{device.user}-{device.device}.request")
    if out.exists():
        raise CourierError(f"{out} already exists; choose another --out")

    passphrase = _new_passphrase()
    print("Generating two RSA-3072 key pairs (TLS and signing)...")
    request = enrollment.enroll_device(paths, device, passphrase)
    enrollment.write_request_file(out, request)

    print(f"Keys saved (encrypted) in {paths.keys}/")
    print(f"Enrollment request for {device} written to {out}")
    print()
    print("Request code:")
    print(f"  {request.code}")
    print()
    print("Give the request file to the admin. When the CA tool shows its request code,")
    print("check that it matches the code above before the admin approves it.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m courier", description="Clipboard Courier device tool")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir(),
                        help="where this device keeps its keys and state (default: %(default)s)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="create this device's keys and an enrollment request")
    p_enroll.add_argument("--user", required=True, help="user name, e.g. alice")
    p_enroll.add_argument("--device", required=True, help="device name, e.g. laptop1")
    p_enroll.add_argument("--out", type=Path, help="request file to write (default: <user>-<device>.request)")
    p_enroll.set_defaults(func=cmd_enroll)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except CourierError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):     # Ctrl+D or Ctrl+C at a prompt
        print("\ncancelled", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

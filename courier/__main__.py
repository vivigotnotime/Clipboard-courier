"""Command-line interface for a Courier device.

    python -m courier enroll --user alice --device laptop1 [--data-dir DIR] [--out FILE]
    python -m courier install alice-laptop1.response [--ca-fingerprint "4BD0 8378 ..."]

Later pieces add send, listen, verify and import-crl.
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
from courier.pki.certs import fingerprint, format_fingerprint
from courier.pki.install import fingerprints_match, install_response, verify_response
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


def cmd_install(args: argparse.Namespace) -> None:
    path: Path = args.response
    if not path.is_file():
        raise CourierError(f"response file not found: {path}")
    if path.stat().st_size > enrollment.MAX_REQUEST_SIZE:
        raise CourierError(f"{path} is too large to be an enrollment response")
    paths = DevicePaths(args.data_dir)
    response = enrollment.decode_response(path.read_bytes())
    number = verify_response(paths, response)          # every automatic check, before asking

    shown = format_fingerprint(fingerprint(response.ca_cert))
    print(f"Response for {response.device} passed every automatic check.")
    print("CA fingerprint in this response (SHA-256):")
    print(f"  {shown}")
    if args.ca_fingerprint:
        if not fingerprints_match(args.ca_fingerprint, response.ca_cert):
            raise CourierError("the CA fingerprint does not match the one given; nothing was installed")
        print("Matches the fingerprint given with --ca-fingerprint.")
    else:
        answer = input("Is this exactly the fingerprint the admin read out? Type 'yes' to trust this CA: ")
        if answer.strip().lower() != "yes":
            raise CourierError("CA not trusted; nothing was installed")

    install_response(paths, response)
    print(f"Installed: TLS and signing certificates, trust anchor ca.crt, CRL number {number}.")
    for purpose, cert in response.certs.items():
        print(f"  {purpose.value:5} valid until {cert.not_valid_after_utc:%Y-%m-%d} UTC")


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

    p_install = sub.add_parser("install", help="check and install the CA's response")
    p_install.add_argument("response", type=Path, help="the .response file from the admin")
    p_install.add_argument("--ca-fingerprint",
                           help="the CA fingerprint the admin gave you (otherwise you are asked to confirm it)")
    p_install.set_defaults(func=cmd_install)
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

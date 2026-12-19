"""Command-line interface for the Courier CA.

    python -m ca init [--dir ca-data] --name "Courier Demo CA" [--days 730]
    python -m ca fingerprint [--dir ca-data]
    python -m ca sign-request alice-laptop1.request [--dir ca-data] [--out FILE] [--days 180]
    python -m ca publish-crl [--dir ca-data] [--validity 24h]
    python -m ca revoke <device-id or serial> --reason keyCompromise [--dir ca-data]

Run this on the admin's machine, never on the relay.
"""
from __future__ import annotations

import argparse
import datetime
import getpass
import re
import sys
from pathlib import Path

from cryptography import x509

from ca.authority import CA_VALIDITY_DAYS, init_ca, load_ca, load_ca_certificate
from ca.crl import DEFAULT_CRL_VALIDITY, current_or_new_crl, publish_crl
from ca.database import REVOCATION_REASONS
from ca.issuing import DEVICE_CERT_VALIDITY_DAYS, issue_device_certificates
from ca.revocation import revoke
from courier.errors import CourierError
from courier.pki.certs import fingerprint, format_fingerprint
from courier.pki.enrollment import (
    MAX_REQUEST_SIZE,
    check_request,
    decode_request,
    encode_response,
    write_response_file,
)
from courier.storage.keystore import MIN_PASSPHRASE_LENGTH

DEFAULT_DIR = Path("ca-data")


def _new_passphrase() -> bytes:
    first = getpass.getpass("New CA passphrase: ").encode()
    if len(first) < MIN_PASSPHRASE_LENGTH:
        raise CourierError(f"passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    if getpass.getpass("Repeat CA passphrase: ").encode() != first:
        raise CourierError("passphrases do not match")
    return first


def _print_fingerprint(cert) -> None:
    print("CA fingerprint (SHA-256):")
    print("  " + format_fingerprint(fingerprint(cert)))


def cmd_init(args: argparse.Namespace) -> None:
    passphrase = _new_passphrase()
    print("Generating RSA-3072 CA key...")
    cert = init_ca(args.dir, args.name, passphrase, validity_days=args.days)
    print(f"CA created in {args.dir}/ (key: ca.key, certificate: ca.crt)")
    print(f"Valid until {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC")
    _print_fingerprint(cert)
    print("Keep the passphrase safe. Read this fingerprint out when enrolling devices.")


def cmd_fingerprint(args: argparse.Namespace) -> None:
    _print_fingerprint(load_ca_certificate(args.dir))


def _unlock(directory: Path):
    return load_ca(directory, getpass.getpass("CA passphrase: ").encode())


def _validity(text: str) -> datetime.timedelta:
    """'24h', '90m' or '2d' -> timedelta."""
    m = re.fullmatch(r"(\d+)([mhd])", text.strip())
    if not m:
        raise argparse.ArgumentTypeError("use a number followed by m, h or d, e.g. 24h")
    unit = {"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
    return datetime.timedelta(**{unit: int(m.group(1))})


def cmd_sign_request(args: argparse.Namespace) -> None:
    path: Path = args.request
    if not path.is_file():
        raise CourierError(f"request file not found: {path}")
    if path.stat().st_size > MAX_REQUEST_SIZE:
        raise CourierError(f"{path} is too large to be an enrollment request")
    request = decode_request(path.read_bytes())
    check_request(request)                     # reject bad requests before asking for anything
    out = args.out or path.with_suffix(".response")
    if out.exists():
        raise CourierError(f"{out} already exists; choose another --out")

    print(f"Enrollment request for {request.device}")
    print(f"  user:   {request.device.user}")
    print(f"  device: {request.device.device}")
    print("Request code:")
    print(f"  {request.code}")
    answer = input("Does the device show exactly this code? Type 'yes' to approve: ")
    if answer.strip().lower() != "yes":
        raise CourierError("not approved; nothing was issued")

    ca = _unlock(args.dir)
    certs = issue_device_certificates(ca, request, validity_days=args.days)
    crl = current_or_new_crl(ca)
    write_response_file(out, encode_response(request.device, certs, ca.cert, crl))

    print("Issued:")
    for purpose, cert in certs.items():
        print(f"  {purpose.value:5} serial {cert.serial_number:x}, valid until "
              f"{cert.not_valid_after_utc:%Y-%m-%d} UTC")
    print(f"Response written to {out}. Give it to the device to install.")
    _print_fingerprint(ca.cert)
    print("Read this fingerprint out during install; the device must see the same one.")


def cmd_publish_crl(args: argparse.Namespace) -> None:
    ca = _unlock(args.dir)
    crl = publish_crl(ca, validity=args.validity)
    number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    print(f"Published CRL number {number} with {len(crl)} revoked certificate(s)")
    print(f"Valid until {crl.next_update_utc:%Y-%m-%d %H:%M} UTC; written to {args.dir}/crl.pem")
    print("Copy crl.pem to the relay before then.")


def cmd_revoke(args: argparse.Namespace) -> None:
    ca = _unlock(args.dir)
    rows, crl = revoke(ca, args.target, args.reason, crl_validity=args.validity)
    print(f"Revoked ({args.reason}):")
    for row in rows:
        print(f"  {row.purpose:5} serial {row.serial}  {row.device}")
    number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    print(f"Published CRL number {number} with {len(crl)} revoked certificate(s); "
          f"valid until {crl.next_update_utc:%Y-%m-%d %H:%M} UTC")
    print(f"Copy {args.dir}/crl.pem to the relay now so devices learn about it.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m ca", description="Clipboard Courier CA tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create a new CA key and certificate")
    p_init.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="CA directory")
    p_init.add_argument("--name", required=True, help='CA name, e.g. "Courier Demo CA"')
    p_init.add_argument("--days", type=int, default=CA_VALIDITY_DAYS, help="validity in days")
    p_init.set_defaults(func=cmd_init)

    p_fp = sub.add_parser("fingerprint", help="print the CA certificate fingerprint")
    p_fp.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="CA directory")
    p_fp.set_defaults(func=cmd_fingerprint)

    p_sign = sub.add_parser("sign-request", help="check an enrollment request and issue certificates")
    p_sign.add_argument("request", type=Path, help="the .request file from the device")
    p_sign.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="CA directory")
    p_sign.add_argument("--out", type=Path, help="response file (default: same name, .response)")
    p_sign.add_argument("--days", type=int, default=DEVICE_CERT_VALIDITY_DAYS,
                        help="certificate validity in days")
    p_sign.set_defaults(func=cmd_sign_request)

    p_crl = sub.add_parser("publish-crl", help="sign and publish a new CRL")
    p_crl.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="CA directory")
    p_crl.add_argument("--validity", type=_validity, default=DEFAULT_CRL_VALIDITY,
                       help="how long the CRL is valid, e.g. 24h or 60m (default 24h)")
    p_crl.set_defaults(func=cmd_publish_crl)

    p_rev = sub.add_parser("revoke", help="revoke a device's certificates (or one serial) and publish a new CRL")
    p_rev.add_argument("target", help="a device ID (courier://user/.../device/...) or a certificate serial")
    p_rev.add_argument("--reason", required=True, choices=REVOCATION_REASONS)
    p_rev.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="CA directory")
    p_rev.add_argument("--validity", type=_validity, default=DEFAULT_CRL_VALIDITY,
                       help="validity of the new CRL, e.g. 24h or 60m (default 24h)")
    p_rev.set_defaults(func=cmd_revoke)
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

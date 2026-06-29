#!/usr/bin/env python3

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import sys


def leading_zero_bits(raw: bytes) -> int:
    bits = 0
    for byte in raw:
        if byte == 0:
            bits += 8
            continue
        for shift in range(7, -1, -1):
            if byte & (1 << shift):
                return bits
            bits += 1
    return bits


def parse_token(token: str) -> tuple[int, dt.datetime, str, str, str]:
    parts = token.split(":")
    if len(parts) != 6:
        raise ValueError("token must have 6 colon-separated fields")

    version, bits_raw, issued_at_raw, resource, salt, counter = parts
    if version != "H1":
        raise ValueError("unsupported token version")

    try:
        bits = int(bits_raw)
    except ValueError as exc:
        raise ValueError("difficulty bits must be an integer") from exc

    if bits < 1 or bits > 40:
        raise ValueError("difficulty bits must be between 1 and 40")

    try:
        issued_at = dt.datetime.strptime(issued_at_raw, "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)
    except ValueError as exc:
        raise ValueError("timestamp must be UTC in YYYYMMDDHHMMSS format") from exc

    if not resource:
        raise ValueError("resource must not be empty")
    if ":" in resource:
        raise ValueError("resource must not contain ':'")
    if not salt:
        raise ValueError("salt must not be empty")
    if not counter:
        raise ValueError("counter must not be empty")

    int(salt, 16)
    int(counter, 16)

    return bits, issued_at, resource, salt, counter


def verify_token(token: str, resource: str | None, max_age_hours: int | None) -> tuple[bool, str]:
    try:
        bits, issued_at, parsed_resource, _, _ = parse_token(token)
    except ValueError as exc:
        return False, str(exc)

    if resource is not None and parsed_resource != resource:
        return False, f"resource mismatch: expected {resource!r}, got {parsed_resource!r}"

    if max_age_hours is not None:
        age = dt.datetime.now(dt.timezone.utc) - issued_at
        if age.total_seconds() < 0:
            return False, "token timestamp is in the future"
        if age > dt.timedelta(hours=max_age_hours):
            return False, f"token is older than {max_age_hours} hour(s)"

    digest = hashlib.sha256(token.encode("utf-8")).digest()
    zero_bits = leading_zero_bits(digest)
    if zero_bits < bits:
        return False, f"insufficient work: required {bits} leading zero bits, got {zero_bits}"

    return True, f"valid token with {zero_bits} leading zero bits"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Hashcash NG tokens.")
    parser.add_argument("token", help="token to verify")
    parser.add_argument("--resource", help="expected resource value")
    parser.add_argument(
        "--max-age-hours",
        type=int,
        default=None,
        help="reject tokens older than this many hours",
    )
    args = parser.parse_args()

    ok, message = verify_token(args.token, args.resource, args.max_age_hours)
    print(message)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

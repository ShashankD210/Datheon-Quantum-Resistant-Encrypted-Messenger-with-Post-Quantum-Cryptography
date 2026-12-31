"""Explicit identity maintenance commands; never rotate silently."""
import argparse
import os

from qcrypto import fingerprint, load_identity, rotate_identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("show-fingerprint", "rotate"))
    parser.add_argument("--identity", required=True, help="encrypted identity file or keyring://account")
    parser.add_argument("--password-env", default="QSECURE_IDENTITY_PASSWORD")
    args = parser.parse_args()
    password = os.environ.get(args.password_env)
    if not args.identity.startswith("keyring://") and not password:
        parser.error(f"set {args.password_env} before using an encrypted-file identity")
    if args.action == "rotate":
        public = rotate_identity(args.identity, password)
        print("Identity rotated. New fingerprint:", fingerprint(public))
        print("Every peer must remove the old pin only after authenticating this change out of band.")
    else:
        key = load_identity(args.identity, password)
        print("Identity fingerprint:", fingerprint(key.public_key().public_bytes_raw()))


if __name__ == "__main__":
    main()

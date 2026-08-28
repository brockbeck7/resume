#!/usr/bin/env python3
"""Walk a folder, SHA-256 each file, and report files not seen on a previous run.

Usage:
    python3 hash_scan.py [folder] [--db path/to/hashes.json]

On each run, files are hashed and compared against a JSON database of
previously seen hashes (default: .hash_db.json inside the scanned folder).
Any file whose hash isn't already in the database is printed, then the
database is updated so it won't be reported again next time.
"""

import argparse
import hashlib
import json
import os
import sys


def sha256_file(path, chunk_size=65536):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_db(db_path):
    if os.path.isfile(db_path):
        with open(db_path, "r") as f:
            return json.load(f)
    return {}


def save_db(db_path, db):
    with open(db_path, "w") as f:
        json.dump(db, f, indent=2, sort_keys=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", default=".", help="Folder to scan")
    parser.add_argument(
        "--db",
        default=None,
        help="Path to the JSON hash database (default: <folder>/.hash_db.json)",
    )
    args = parser.parse_args()

    folder = os.path.abspath(args.folder)
    if not os.path.isdir(folder):
        print(f"Error: {folder} is not a directory", file=sys.stderr)
        return 1

    db_path = os.path.abspath(args.db) if args.db else os.path.join(folder, ".hash_db.json")
    known = load_db(db_path)

    new_files = []
    for root, _, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            if os.path.abspath(path) == db_path:
                continue
            if not os.path.isfile(path):
                continue
            try:
                digest = sha256_file(path)
            except OSError as e:
                print(f"Skipping {path}: {e}", file=sys.stderr)
                continue

            rel_path = os.path.relpath(path, folder)
            if digest not in known:
                new_files.append((rel_path, digest))
                known[digest] = rel_path

    if new_files:
        print(f"Found {len(new_files)} new file(s):")
        for rel_path, digest in new_files:
            print(f"{digest}  {rel_path}")
    else:
        print("No new files found.")

    save_db(db_path, known)
    return 0


if __name__ == "__main__":
    sys.exit(main())

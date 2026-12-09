#!/usr/bin/env python3
"""Check otp_info JSON schema files for duplicate field names."""
import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OTP_INFO_DIR = REPO_ROOT / "socsec" / "otp_info"

# Mirrors the per-chip file lists in socsec/__init__.py's OTP_INFO.
CHIP_FILES = {
    "A0":     ["a0_config.json", "a0_strap.json"],
    "A1":     ["a1_config.json", "a1_strap.json"],
    "A2":     ["a2_config.json", "a1_strap.json"],
    "A3":     ["a3_config.json", "a1_strap.json"],
    "1030A0": ["1030a0_config.json", "1030a0_strap.json"],
    "1030A1": ["1030a1_config.json", "1030a0_strap.json"],
    "2700A1": ["2700a1_rbp.json", "2700a1_config.json",
               "2700a1_strap.json", "2700a1_caliptra.json"],
    "2700A2": ["2700a2_rbp.json", "2700a2_config.json", "2700a2_strap.json",
               "2700a2_caliptra.json", "2700a2_usr.json"],
}


def check_file(path):
    """Return a list of (key, key_type, count) for keys defined more than
    once in the file. Entries are grouped by key_type when present (e.g.
    2700-series strap.json mixes "strap" and "strap_ext" entries in one
    file), otherwise the whole file is treated as a single namespace."""
    data = json.loads(path.read_text())
    has_key_type = any('key_type' in item for item in data)
    seen = {}
    for item in data:
        group = item.get('key_type') if has_key_type else None
        dup_key = (item['key'], group)
        seen[dup_key] = seen.get(dup_key, 0) + 1
    return [(key, group, count) for (key, group), count in seen.items()
            if count > 1]


def main():
    parser = argparse.ArgumentParser(
        description="Check otp_info JSON files for duplicate key names.")
    parser.add_argument("chip", nargs="*",
                         help="chip version(s), default: all. choices: {}"
                         .format(", ".join(list(CHIP_FILES) + ["all"])))
    args = parser.parse_args()

    if not args.chip or "all" in args.chip:
        chips = list(CHIP_FILES)
    else:
        unknown = [c for c in args.chip if c not in CHIP_FILES]
        if unknown:
            parser.error("unknown chip(s): {} (choose from {})".format(
                ", ".join(unknown), ", ".join(list(CHIP_FILES) + ["all"])))
        chips = args.chip

    files_to_check = {}
    for chip in chips:
        for fname in CHIP_FILES[chip]:
            files_to_check.setdefault(fname, set()).add(chip)

    had_error = False
    for fname, used_by in sorted(files_to_check.items()):
        path = OTP_INFO_DIR / fname
        if not path.exists():
            print(f"WARN  {fname} not found, skipping")
            continue
        dups = check_file(path)
        tag = f"(used by {', '.join(sorted(used_by))})"
        if not dups:
            print(f"OK    {fname} {tag}")
            continue
        had_error = True
        print(f"FAIL  {fname} {tag}")
        for key, group, count in dups:
            where = f' key_type="{group}"' if group else ""
            print(f'        "{key}"{where} defined {count} times')

    sys.exit(1 if had_error else 0)


if __name__ == "__main__":
    main()

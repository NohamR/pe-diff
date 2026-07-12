"""
CLI module for the pe-diff tool.
"""
import argparse
import os
import sys

import lief

from pe_diff.helpers import (
    parse_functions,
    compare_instructions,
    generate_batch_patches,
)

lief.logging.disable()


PE_EXTENSIONS = (".exe", ".dll")


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description="PE binary visual diff tool")
    parser.add_argument("src", help="Path to the original/source PE binary or directory")
    parser.add_argument("patched", help="Path to the patched PE binary or directory")
    parser.add_argument(
        "-b",
        "--batch",
        action="store_true",
        help="Generate a batch patch file representing the differences.",
    )
    parser.add_argument(
        "-d",
        "--dir",
        action="store_true",
        help="Treat src/patched as directories and diff all matching PE files.",
    )
    return parser.parse_args()


def load_binary(filepath):
    """Load a PE binary from the given file path."""
    if not os.path.isfile(filepath):
        print(f"Error: File not found: '{filepath}'", file=sys.stderr)
        return None
    try:
        return lief.PE.parse(filepath)
    except Exception as e:
        print(f"Error parsing binary '{filepath}': {e}", file=sys.stderr)
        return None


def read_file_raw(filepath):
    """Read the raw bytes of a file."""
    try:
        with open(filepath, "rb") as f:
            return f.read()
    except OSError as e:
        print(f"Error reading file '{filepath}': {e}", file=sys.stderr)
        return None


def process_diffs(args, binary_src, src_raw, functions_src, functions_patched):
    """Process and print the differences between functions."""
    diff_count = 0
    all_batch_patches = []

    for addr, src_data in functions_src.items():
        patched_data = functions_patched.get(addr)
        if not patched_data:
            continue

        if src_data["checksum"] != patched_data["checksum"]:
            if args.batch:
                patches = generate_batch_patches(
                    binary_src, src_raw, addr, src_data["data"], patched_data["data"]
                )
                if patches:
                    all_batch_patches.append((src_data["name"], patches))
            else:
                print(
                    f"\n[DIFF] {src_data['name']} @ {hex(addr)} size={src_data['size']}"
                )
                compare_instructions(
                    binary_src, addr, src_data["data"], patched_data["data"]
                )
            diff_count += 1

    return diff_count, all_batch_patches


def print_batch_patches(binary_src, all_batch_patches):
    """Print the batch patches."""
    machine_name = binary_src.header.machine.name
    print("\nBatch Patches:" + "\n" + "=" * 40)
    print(f"{machine_name}:\n")

    for _, patches in all_batch_patches:
        for find_str, replace_str in patches:
            print(find_str)
            print("to")
            print(replace_str)
            print()
    print("=" * 40)


def diff_pair(args, src_path, patched_path):
    """Run a single diff between two PE files.  Returns (name, diff_count)."""
    name = os.path.basename(src_path)

    binary_src = load_binary(src_path)
    if not binary_src:
        return name, 0
    binary_patched = load_binary(patched_path)
    if not binary_patched:
        return name, 0

    src_raw = read_file_raw(src_path)
    if not src_raw:
        return name, 0
    patched_raw = read_file_raw(patched_path)
    if not patched_raw:
        return name, 0

    functions_src = parse_functions(binary_src, src_raw)
    functions_patched = parse_functions(binary_patched, patched_raw)

    print(f"\n--- {name} ---")

    diff_count, all_batch_patches = process_diffs(
        args, binary_src, src_raw, functions_src, functions_patched
    )

    if diff_count and args.batch:
        print_batch_patches(binary_src, all_batch_patches)

    return name, diff_count


def diff_dirs(args):
    """Diff all PE files common to both directories."""
    src_dir = args.src
    patched_dir = args.patched

    src_files = {
        f for f in os.listdir(src_dir)
        if os.path.splitext(f)[1].lower() in PE_EXTENSIONS
    }
    patched_files = {
        f for f in os.listdir(patched_dir)
        if os.path.splitext(f)[1].lower() in PE_EXTENSIONS
    }

    common = sorted(src_files & patched_files)
    if not common:
        print("No matching PE files found in both directories.")
        return

    total_diffs = 0
    for filename in common:
        _, count = diff_pair(
            args,
            os.path.join(src_dir, filename),
            os.path.join(patched_dir, filename),
        )
        total_diffs += count

    print(f"\n{'=' * 40}")
    print(f"Total changed functions across all files: {total_diffs}")


def main():
    """Main entry point for the CLI."""
    args = parse_args()

    if args.dir:
        diff_dirs(args)
    else:
        name, count = diff_pair(args, args.src, args.patched)
        print(f"\nTotal diffs: {count}")


if __name__ == "__main__":
    main()

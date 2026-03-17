#!/usr/bin/env python3
"""
Mifare Classic dump reader.

Parses .dmp and .mfd binary dump files from Mifare Classic cards
(Mini/S20, 1K/S50, 4K/S70) and displays their contents in a
human-readable format.

Usage:
    python mifare_reader.py <dump_file> [--keys <keys_file>] [--raw] [--diff <other_dump>]
"""

import argparse
import os
import sys

# Mifare Classic card types by dump size
CARD_TYPES = {
    320: ("Mifare Classic Mini (S20)", 5, 4),     # 5 sectors, 4 blocks each
    1024: ("Mifare Classic 1K (S50)", 16, 4),     # 16 sectors, 4 blocks each
    4096: ("Mifare Classic 4K (S70)", 40, None),  # 32×4 + 8×16 blocks
}

BLOCK_SIZE = 16

# Well-known default keys
KNOWN_KEYS = {
    "ffffffffffff": "Factory default",
    "a0a1a2a3a4a5": "MAD key A",
    "b0b1b2b3b4b5": "MAD key B",
    "d3f7d3f7d3f7": "NFC Forum",
    "000000000000": "Zeroed",
    "484558414354": "HEXACT",
    "aabbccddeeff": "mfoc default",
    "a0b0c0d0e0f0": "Known default",
    "a1b1c1d1e1f1": "Known default",
    "8829da9daf76": "Vigik",
}

# SAK (Select Acknowledge) byte meanings
SAK_TYPES = {
    0x00: "Mifare Ultralight / NTAG",
    0x04: "Mifare Classic Mini (S20) / Plus SE 1K",
    0x08: "Mifare Classic 1K (S50) / Plus 2K (SL1)",
    0x09: "Mifare Mini",
    0x10: "Mifare Plus 2K (SL2)",
    0x11: "Mifare Plus 4K (SL2)",
    0x18: "Mifare Classic 4K (S70) / Plus 4K (SL1)",
    0x19: "Mifare Classic 4K",
    0x20: "Mifare Plus / DESFire / JCOP",
    0x24: "Mifare DESFire CL2",
    0x28: "JCOP / SmartMX",
    0x38: "Mifare Classic 4K emulated (SmartMX)",
    0x88: "Mifare Classic 1K - Infineon",
    0x98: "Mifare Pro",
}


def parse_access_bits(access_bytes):
    """Parse the 4 access control bytes into per-block access conditions.

    The access bits are stored inverted and non-inverted across bytes 6-8
    of the sector trailer. Returns a list of 4 tuples (C1, C2, C3) for
    blocks 0-3 of the sector.
    """
    b6, b7, b8, b9 = access_bytes

    # Extract bits (non-inverted copies)
    c1_0 = (b7 >> 4) & 1
    c1_1 = (b7 >> 5) & 1
    c1_2 = (b7 >> 6) & 1
    c1_3 = (b7 >> 7) & 1

    c2_0 = (b8 >> 0) & 1
    c2_1 = (b8 >> 1) & 1
    c2_2 = (b8 >> 2) & 1
    c2_3 = (b8 >> 3) & 1

    c3_0 = (b8 >> 4) & 1
    c3_1 = (b8 >> 5) & 1
    c3_2 = (b8 >> 6) & 1
    c3_3 = (b8 >> 7) & 1

    return [
        (c1_0, c2_0, c3_0),
        (c1_1, c2_1, c3_1),
        (c1_2, c2_2, c3_2),
        (c1_3, c2_3, c3_3),
    ]


def check_access_bits_integrity(access_bytes):
    """Verify that inverted and non-inverted access bits match."""
    b6, b7, b8, _b9 = access_bytes

    # Inverted bits are in b6 and lower nibble of b7
    c1_inv = (b6 >> 0) & 0x0F  # ~C1 in bits 0-3 of b6
    c2_inv = (b6 >> 4) & 0x0F  # ~C2 in bits 4-7 of b6
    c3_inv = (b7 >> 0) & 0x0F  # ~C3 in bits 0-3 of b7

    c1 = (b7 >> 4) & 0x0F
    c2 = (b8 >> 0) & 0x0F
    c3 = (b8 >> 4) & 0x0F

    return (c1_inv == (~c1 & 0x0F) and
            c2_inv == (~c2 & 0x0F) and
            c3_inv == (~c3 & 0x0F))


def describe_data_access(c1, c2, c3):
    """Describe access conditions for a data block."""
    conditions = {
        (0, 0, 0): "read:AB  write:AB  inc:AB  dec:AB  (transport)",
        (0, 1, 0): "read:AB  write:-   inc:-   dec:-   (read-only)",
        (1, 0, 0): "read:AB  write:B   inc:-   dec:-   (read/write-B)",
        (1, 1, 0): "read:AB  write:B   inc:B   dec:AB  (value block)",
        (0, 0, 1): "read:AB  write:-   inc:-   dec:AB  (value dec-only)",
        (0, 1, 1): "read:B   write:B   inc:-   dec:-   (B-only)",
        (1, 0, 1): "read:B   write:-   inc:-   dec:-   (B read-only)",
        (1, 1, 1): "read:-   write:-   inc:-   dec:-   (no access)",
    }
    return conditions.get((c1, c2, c3), "unknown")


def describe_trailer_access(c1, c2, c3):
    """Describe access conditions for the sector trailer."""
    conditions = {
        (0, 0, 0): "KeyA:write-A  Acc:read-A/write-A  KeyB:read-A/write-A",
        (0, 1, 0): "KeyA:never    Acc:read-A/write-never  KeyB:read-A/write-never",
        (1, 0, 0): "KeyA:write-B  Acc:read-AB/write-B  KeyB:never/write-B",
        (0, 0, 1): "KeyA:never    Acc:read-AB/write-B  KeyB:never/write-B",
        (0, 1, 1): "KeyA:never    Acc:read-AB/write-never  KeyB:never/write-never",
        (1, 0, 1): "KeyA:write-B  Acc:read-AB/write-B  KeyB:never/write-B",
        (1, 1, 0): "KeyA:never    Acc:read-AB/write-never  KeyB:never/write-never",
        (1, 1, 1): "KeyA:never    Acc:read-AB/write-never  KeyB:never/write-never",
    }
    return conditions.get((c1, c2, c3), "unknown")


def detect_value_block(block_data):
    """Check if a block contains a Mifare Classic value block format.

    Value blocks store a signed 32-bit integer in a redundant format:
    [value][~value][value][addr][~addr][addr][~addr]
    """
    if len(block_data) != 16:
        return None

    val = block_data[0:4]
    val_inv = block_data[4:8]
    val_copy = block_data[8:12]
    addr = block_data[12]
    addr_inv = block_data[13]
    addr_copy = block_data[14]
    addr_inv_copy = block_data[15]

    # Check value redundancy
    if val != val_copy:
        return None
    # Check value inversion
    if any(a ^ b != 0xFF for a, b in zip(val, val_inv)):
        return None
    # Check address
    if addr ^ addr_inv != 0xFF:
        return None
    if addr != addr_copy or addr_inv != addr_inv_copy:
        return None

    value = int.from_bytes(val, 'little', signed=True)
    return value, addr


def parse_uid(block0):
    """Parse the UID from manufacturer block (block 0).

    Supports 4-byte (single-size) and 7-byte (double-size) UIDs.
    """
    if len(block0) < 8:
        return None, None, None

    uid_bytes = block0[0:4]
    bcc = block0[4]
    sak = block0[5]
    atqa = block0[6:8]

    # Verify BCC (XOR of UID bytes)
    computed_bcc = 0
    for b in uid_bytes:
        computed_bcc ^= b

    bcc_valid = computed_bcc == bcc

    uid_hex = uid_bytes.hex().upper()

    return uid_hex, sak, atqa, bcc_valid


def get_sectors(card_size):
    """Return list of (sector_num, num_blocks, start_block) for the card type."""
    sectors = []
    if card_size == 320:
        # Mini: 5 sectors of 4 blocks
        for s in range(5):
            sectors.append((s, 4, s * 4))
    elif card_size == 1024:
        # 1K: 16 sectors of 4 blocks
        for s in range(16):
            sectors.append((s, 4, s * 4))
    elif card_size == 4096:
        # 4K: 32 sectors of 4 blocks + 8 sectors of 16 blocks
        for s in range(32):
            sectors.append((s, 4, s * 4))
        block_offset = 128  # 32 * 4
        for s in range(8):
            sectors.append((32 + s, 16, block_offset + s * 16))
    return sectors


def load_keys_file(filepath):
    """Load keys from a text key file (one hex key per line)."""
    keys = []
    with open(filepath, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            # Validate: must be 12 hex chars (6 bytes)
            clean = line.replace(' ', '').lower()
            if len(clean) == 12:
                try:
                    int(clean, 16)
                    keys.append(clean)
                except ValueError:
                    pass
    return keys


def is_block_empty(block_data):
    """Check if a block is all zeros."""
    return all(b == 0x00 for b in block_data)


def is_block_filled(block_data, fill_byte=0xFF):
    """Check if a block is filled with a single byte value."""
    return all(b == fill_byte for b in block_data)


def format_hex_line(data, offset=0):
    """Format a 16-byte block as hex + ASCII."""
    hex_part = ' '.join(f'{b:02X}' for b in data)
    ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
    return f"  {offset:04X}: {hex_part}  |{ascii_part}|"


def analyze_dump(data, keys_db=None, show_raw=False):
    """Parse and display a Mifare Classic dump."""
    size = len(data)

    if size == 0:
        print("  Empty file (0 bytes)")
        return

    if size not in CARD_TYPES:
        print(f"  Unknown dump size: {size} bytes")
        print(f"  Expected: 320 (Mini), 1024 (1K), or 4096 (4K)")
        # Try to show raw hex anyway
        if size < 4096:
            for i in range(0, size, 16):
                chunk = data[i:i+16]
                print(format_hex_line(chunk, i))
        return

    card_name, _, _ = CARD_TYPES[size]
    sectors = get_sectors(size)

    # Parse manufacturer block
    block0 = data[0:16]
    uid_hex, sak, atqa, bcc_valid = parse_uid(block0)

    print(f"  Card type : {card_name}")
    print(f"  Dump size : {size} bytes")
    print(f"  Sectors   : {len(sectors)}")
    print(f"  UID       : {uid_hex}" + (" (BCC OK)" if bcc_valid else " (BCC INVALID)"))
    if sak is not None:
        sak_desc = SAK_TYPES.get(sak, "Unknown")
        print(f"  SAK       : 0x{sak:02X} ({sak_desc})")
    if atqa is not None:
        print(f"  ATQA      : {atqa.hex().upper()}")

    # Collect all keys and stats
    all_keys_a = []
    all_keys_b = []
    non_empty_sectors = 0
    default_key_sectors = 0

    print()
    print("=" * 78)

    for sector_num, num_blocks, start_block in sectors:
        sector_offset = start_block * BLOCK_SIZE
        trailer_offset = sector_offset + (num_blocks - 1) * BLOCK_SIZE
        trailer = data[trailer_offset:trailer_offset + BLOCK_SIZE]

        key_a = trailer[0:6]
        access_bytes = trailer[6:10]
        key_b = trailer[10:16]

        key_a_hex = key_a.hex().lower()
        key_b_hex = key_b.hex().lower()
        all_keys_a.append(key_a_hex)
        all_keys_b.append(key_b_hex)

        # Check if sector has any data
        has_data = False
        for blk in range(num_blocks - 1):  # exclude trailer
            blk_offset = sector_offset + blk * BLOCK_SIZE
            blk_data = data[blk_offset:blk_offset + BLOCK_SIZE]
            if not is_block_empty(blk_data) and not is_block_filled(blk_data):
                has_data = True
                break

        if has_data:
            non_empty_sectors += 1

        if key_a_hex == "ffffffffffff" and key_b_hex == "ffffffffffff":
            default_key_sectors += 1

        # Access bits integrity
        access_ok = check_access_bits_integrity(access_bytes)
        access_conds = parse_access_bits(access_bytes)

        # Sector header
        key_a_label = KNOWN_KEYS.get(key_a_hex, "")
        key_b_label = KNOWN_KEYS.get(key_b_hex, "")
        if keys_db and key_a_hex in keys_db:
            key_a_label = key_a_label or "known"
        if keys_db and key_b_hex in keys_db:
            key_b_label = key_b_label or "known"

        if key_a_label:
            key_a_label = f" [{key_a_label}]"
        if key_b_label:
            key_b_label = f" [{key_b_label}]"

        print(f"\n--- Sector {sector_num:2d} " + "-" * 62)
        print(f"  Key A: {key_a_hex}{key_a_label}")
        print(f"  Key B: {key_b_hex}{key_b_label}")
        print(f"  Access bits: {access_bytes.hex().upper()}"
              + (" (valid)" if access_ok else " (CORRUPTED!)"))

        # Show blocks
        for blk in range(num_blocks):
            abs_block = start_block + blk
            blk_offset = sector_offset + blk * BLOCK_SIZE
            blk_data = data[blk_offset:blk_offset + BLOCK_SIZE]

            if blk == num_blocks - 1:
                blk_type = "trailer"
            elif sector_num == 0 and blk == 0:
                blk_type = "manufacturer"
            else:
                blk_type = "data"

            # Block annotation
            annotation = ""
            if blk_type == "manufacturer":
                annotation = " << Manufacturer block"
            elif blk_type == "trailer":
                c1, c2, c3 = access_conds[3] if num_blocks == 4 else access_conds[3]
                annotation = f" << Sector trailer | {describe_trailer_access(c1, c2, c3)}"

            if blk_type == "data" or blk_type == "manufacturer":
                # Try to detect value block
                vb = detect_value_block(blk_data)
                if vb is not None:
                    value, addr = vb
                    annotation += f" [VALUE: {value}, addr: {addr}]"

                if show_raw or has_data or blk_type == "manufacturer":
                    # Access condition for this data block
                    blk_idx = blk if num_blocks == 4 else min(blk, 3)
                    c1, c2, c3 = access_conds[blk_idx]
                    access_desc = describe_data_access(c1, c2, c3)

                    hex_line = format_hex_line(blk_data, blk_offset)
                    block_label = f"Blk {abs_block:3d}"
                    print(f"  {block_label} {hex_line}{annotation}")
                    if blk_type == "data" and show_raw:
                        print(f"           Access: ({c1},{c2},{c3}) {access_desc}")
            elif blk_type == "trailer" and show_raw:
                hex_line = format_hex_line(blk_data, blk_offset)
                print(f"  Blk {abs_block:3d} {hex_line}{annotation}")

        if not has_data and blk_type != "manufacturer" and not show_raw:
            if sector_num > 0:
                print("  (empty)")

    # Summary
    print()
    print("=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print(f"  Non-empty sectors  : {non_empty_sectors} / {len(sectors)}")
    print(f"  Default-key sectors: {default_key_sectors} / {len(sectors)}")

    # Unique keys
    unique_a = set(all_keys_a)
    unique_b = set(all_keys_b)
    all_unique = unique_a | unique_b

    print(f"\n  Unique Key A values ({len(unique_a)}):")
    for k in sorted(unique_a):
        label = KNOWN_KEYS.get(k, "")
        if label:
            label = f"  ({label})"
        count = all_keys_a.count(k)
        print(f"    {k}  x{count}{label}")

    print(f"\n  Unique Key B values ({len(unique_b)}):")
    for k in sorted(unique_b):
        label = KNOWN_KEYS.get(k, "")
        if label:
            label = f"  ({label})"
        count = all_keys_b.count(k)
        print(f"    {k}  x{count}{label}")

    # Check for ASCII content in data blocks
    ascii_findings = []
    for sector_num, num_blocks, start_block in sectors:
        for blk in range(num_blocks - 1):
            if sector_num == 0 and blk == 0:
                continue
            blk_offset = (start_block + blk) * BLOCK_SIZE
            blk_data = data[blk_offset:blk_offset + BLOCK_SIZE]
            if is_block_empty(blk_data) or is_block_filled(blk_data):
                continue
            text = ''.join(chr(b) if 32 <= b < 127 else '' for b in blk_data)
            if len(text) >= 4:
                ascii_findings.append((sector_num, blk, text))

    if ascii_findings:
        print(f"\n  ASCII strings found:")
        for s, b, text in ascii_findings:
            print(f"    Sector {s:2d} block {b}: \"{text}\"")


def diff_dumps(data1, data2, path1, path2):
    """Compare two dumps and show differences."""
    if len(data1) != len(data2):
        print(f"  Size mismatch: {path1} is {len(data1)} bytes, {path2} is {len(data2)} bytes")
        return

    size = len(data1)
    if size not in CARD_TYPES:
        print(f"  Unknown dump size: {size} bytes")
        return

    card_name, _, _ = CARD_TYPES[size]
    sectors = get_sectors(size)

    print(f"  Card type: {card_name}")
    print(f"  Comparing: {os.path.basename(path1)} vs {os.path.basename(path2)}")
    print()

    diff_count = 0
    for sector_num, num_blocks, start_block in sectors:
        sector_diffs = []
        for blk in range(num_blocks):
            blk_offset = (start_block + blk) * BLOCK_SIZE
            blk1 = data1[blk_offset:blk_offset + BLOCK_SIZE]
            blk2 = data2[blk_offset:blk_offset + BLOCK_SIZE]
            if blk1 != blk2:
                sector_diffs.append((blk, start_block + blk, blk1, blk2))

        if sector_diffs:
            print(f"--- Sector {sector_num:2d} ---")
            for blk, abs_blk, d1, d2 in sector_diffs:
                diff_count += 1
                is_trailer = (blk == num_blocks - 1)
                label = " (trailer)" if is_trailer else ""
                print(f"  Block {abs_blk:3d}{label}:")
                print(f"    - {d1.hex()}")
                print(f"    + {d2.hex()}")
                # Show which bytes changed
                changes = []
                for i in range(BLOCK_SIZE):
                    if d1[i] != d2[i]:
                        changes.append(f"byte {i}: {d1[i]:02X}->{d2[i]:02X}")
                print(f"    Changed: {', '.join(changes)}")
            print()

    if diff_count == 0:
        print("  Dumps are identical.")
    else:
        print(f"  Total: {diff_count} block(s) differ.")


def main():
    parser = argparse.ArgumentParser(
        description="Mifare Classic dump reader and analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python mifare_reader.py card.dmp
  python mifare_reader.py card.dmp --raw
  python mifare_reader.py card.dmp --keys keys/mykeys.keys
  python mifare_reader.py card1.dmp --diff card2.dmp
        """,
    )
    parser.add_argument("dump", help="Path to the dump file (.dmp or .mfd)")
    parser.add_argument("--keys", help="Path to a keys file for annotation")
    parser.add_argument("--raw", action="store_true", help="Show all blocks including empty ones")
    parser.add_argument("--diff", metavar="OTHER", help="Compare with another dump file")

    args = parser.parse_args()

    if not os.path.exists(args.dump):
        print(f"Error: file not found: {args.dump}")
        sys.exit(1)

    with open(args.dump, 'rb') as f:
        data = f.read()

    keys_db = set()
    if args.keys:
        if not os.path.exists(args.keys):
            print(f"Error: keys file not found: {args.keys}")
            sys.exit(1)
        keys_db = set(load_keys_file(args.keys))

    print(f"\n{'=' * 78}")
    print(f"  File: {args.dump}")
    print(f"{'=' * 78}")

    if args.diff:
        if not os.path.exists(args.diff):
            print(f"Error: file not found: {args.diff}")
            sys.exit(1)
        with open(args.diff, 'rb') as f:
            data2 = f.read()
        diff_dumps(data, data2, args.dump, args.diff)
    else:
        analyze_dump(data, keys_db, args.raw)

    print()


if __name__ == "__main__":
    main()

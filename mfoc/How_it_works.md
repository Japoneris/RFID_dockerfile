# How mfoc Works

## What is it?

`mfoc` (MIFARE Offline Cracker) is the **original open-source implementation** of the nested authentication attack against MIFARE Classic NFC cards, written by the Nethemba team.

It recovers all sector keys from a MIFARE Classic card using **only the Nested Attack**. It requires:
- An NFC reader (e.g. ACR122U) with physical access to the card
- **At least one known key** (factory default or user-supplied) to bootstrap the attack

Once all keys are recovered, it dumps the full card memory to a binary file.

**Key limitation**: if the card's PRNG is hardened (non-predictable nonces), mfoc cannot proceed and exits with code 9.

---

## The MIFARE Classic Card

### Memory layout

| Card type   | Size   | Sectors | Total blocks |
|-------------|--------|---------|--------------|
| Mini (S20)  | 320 B  | 5       | 20           |
| 1K (S50)    | 1 KB   | 16      | 64           |
| 2K          | 2 KB   | 32      | 128          |
| 4K (S70)    | 4 KB   | 40      | 256          |

Each block is **16 bytes**. The last block of each sector is the **sector trailer**:

```
[ Key A (6 bytes) ][ Access bits (4 bytes) ][ Key B (6 bytes) ]
```

Block 0 of sector 0 is the **manufacturer block** (UID, SAK, ATQA — read-only).

### Authentication (Crypto1)

Access to any block requires authenticating to its sector using Key A or Key B via the **Crypto1 stream cipher**:

```
Reader                              Card
  |  AUTH_A/B + block number  ──►    |
  |  ◄──  Nt (card nonce, 32 bits)   |
  |  {Nr} || {Ar}  ──►               |   (encrypted reader nonce + answer)
  |  ◄──  {At}                       |   (encrypted card answer)
```

Crypto1 is a **48-bit LFSR** stream cipher. Its weakness: the card's PRNG (which generates `Nt`) is a simple 16-bit LFSR whose output is predictable.

---

## Attack Flow

```
┌────────────────────────────────────┐
│  1. Try default + user keys        │
│     on all sectors (A and B)       │
└─────────────────┬──────────────────┘
                  │ at least 1 key found?
                  ▼
┌────────────────────────────────────┐
│  2. Pick exploit sector            │
│     (first sector with a known key)│
└─────────────────┬──────────────────┘
                  │
                  ▼
┌────────────────────────────────────┐
│  3. For each sector with unknown   │
│     keys (two passes: A then B):   │
│                                    │
│     a. Try already-broken keys     │
│     b. Run nested attack           │
│        (up to 'probes' attempts)   │
└─────────────────┬──────────────────┘
                  │ all keys found
                  ▼
┌────────────────────────────────────┐
│  4. Read all blocks and write      │
│     binary dump to output file     │
└────────────────────────────────────┘
```

---

## Step 1 — Default Key Check

The tool tries **13 hardcoded keys** plus any user-supplied keys (`-k` or `-f`):

```
FFFFFFFFFFFF  (factory default)
A0A1A2A3A4A5  (MAD key A)
D3F7D3F7D3F7  (NFC Forum content key)
000000000000  (blank)
B0B1B2B3B4B5
4D3A99C351DD
1A982C7E459A
AABBCCDDEEFF
714C5C886E97
587EE5F9350F
A0478CC39091
533CB6C723F6
8FD0A4F256E9
```

Output symbols per sector: `.` = no key, `/` = Key A found, `\` = Key B found, `x` = both.

**Key B extraction**: when Key A is found, the tool attempts to read the sector trailer (which is allowed if access bits permit it) — the last 6 bytes of the trailer block are Key B in plaintext, so Key B can be extracted without any cryptanalysis.

---

## Step 2 — The Nested Attack (`mf_enhanced_auth`)

### PRNG validation

Before attacking, the tool verifies the card uses a predictable PRNG by calling `validate_prng_nonce()`. If it fails, the function returns `-99999` and the tool exits with code 9 (card not vulnerable).

### Distance calibration (`mode = 'd'`)

The PRNG that generates nonces advances at a fixed rate. The tool measures this by:

1. Authenticating to the exploit sector with the known key → receives plaintext `Nt`
2. Sending another nested auth request → receives the new encrypted nonce `NtEnc`
3. Decrypting `NtEnc` using the known key: `NtLast = NtEnc ⊕ Keystream`
4. Computing `distance = nonce_distance(Nt, NtLast)` (how many PRNG steps apart)
5. Repeating 15 times and taking the **median**

This median tells the tool how many PRNG steps elapse between two successive authentication events.

### Key candidate recovery (`mode = 'r'`)

For each probe of the target sector:

1. Authenticate to exploit sector (now in encrypted session)
2. Send nested auth to target sector → get encrypted nonce `NtEnc` + 3 parity bits
3. Iterate over candidate plaintexts: `NtProbe` in `[median - tolerance, median + tolerance]` (step 2)
4. For each candidate: `Ks1 = NtEnc ⊕ NtProbe`
5. Filter with parity: `valid_nonce(NtProbe, NtEnc, Ks1, parity)` — uses 3 parity bits to discard ~7/8 of candidates
6. Call `lfsr_recovery32(Ks1, NtProbe ⊕ UID)` → returns all 48-bit LFSR states consistent with this keystream fragment
7. Roll each state back to the initial state with `lfsr_rollback_word()` → extract the 48-bit key

### Candidate ranking and verification

After collecting candidates across `sets` (default: 5) probe rounds:

- `uniqsort()` counts duplicate key occurrences and sorts by frequency
- The top 50 candidates (`TRY_KEYS`) are tested by actual authentication

Total probes per sector: up to `DEFAULT_PROBES_NR = 150`. Typically converges in 1-2 probes.

---

## Step 3 — Dump Production

Once all keys are found (two passes: Key A then Key B):

1. Iterate blocks from highest to lowest
2. Authenticate with Key A; fallback to Key B if it fails
3. Read 16-byte block data
4. For trailer blocks: write recovered Key A + access bits + Key B
5. Write the flat binary file (`-O` output)

Output sizes: 320 B (Mini), 1024 B (1K), 2048 B (2K), 4096 B (4K).

---

## Source Code Map

```
src/
├── mfoc.c          Main program: CLI, attack orchestration, card I/O, dump
├── mfoc.h          Data structures (sector, mftag, denonce, pKeys, bKeys)
├── mifare.c / .h   MIFARE command protocol (auth, read, write)
├── crypto1.c       Crypto1 cipher forward implementation
├── crapto1.c / .h  Crypto1 reversal: lfsr_recovery32/64, rollback, filter
├── nfc-utils.c/.h  NFC byte/parity utilities
├── parity.c / .h   Parity lookup tables
└── slre.c / .h     Regex engine (for parsing key files with -f)
```

---

## Command-Line Reference

```
mfoc [options]

  -h          Help
  -k <key>    Add custom 12-hex-char key (can be repeated)
  -f <file>   Load keys from file (one per line, regex-parsed)
  -O <file>   Output dump file (REQUIRED)
  -D <file>   Output partial info file if PRNG not vulnerable (exit code 9)
  -P <n>      Number of probes per sector (default: 150)
  -T <n>      Nonce distance tolerance (default: 20)

Example: mfoc -O mycard.mfd
Example: mfoc -k A0A1A2A3A4A5 -O mycard.mfd
Example: mfoc -f keys.txt -P 50 -T 30 -O mycard.mfd
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0    | Success, full dump written |
| 9    | Card PRNG not vulnerable to nested attack |
| 1    | Other failure (no tag, no key found, I/O error) |

---

## References

- Nethemba, "Offline nested attack" (2008)
- Garcia et al., "Dismantling MIFARE Classic" (ESORICS 2008)
- Courtois, "The Dark Side of Security by Obscurity" (2009) — `http://eprint.iacr.org/2009/137.pdf`

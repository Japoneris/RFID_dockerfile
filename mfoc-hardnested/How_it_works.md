# How mfoc-hardnested Works

## What is it?

`mfoc-hardnested` is a tool that **recovers the secret encryption keys** from MIFARE Classic NFC cards. It requires physical access to the card via an NFC reader (e.g. ACR122U) and **at least one known key** (often a factory default) to bootstrap the attack against all remaining unknown keys.

It combines two cryptanalytic attacks:
- **Nested attack** (Nethemba, 2008) — fast, exploits the card's weak PRNG
- **Hardnested attack** (Meijer & Verdult, 2015) — slower but works even when the PRNG is fixed/hardened

Once all keys are recovered, the tool dumps the card's entire memory to a binary file.

---

## The MIFARE Classic Card

### Memory layout

| Card type | Size | Sectors | Blocks/sector | Total blocks |
|-----------|------|---------|---------------|-------------|
| Mini (S20) | 320 B | 5 | 4 | 20 |
| 1K (S50) | 1 KB | 16 | 4 | 64 |
| 4K (S70) | 4 KB | 40 | 4 or 16 | 256 |

Each block is **16 bytes**. The last block of each sector is the **sector trailer**:

```
[ Key A (6 bytes) ][ Access bits (4 bytes) ][ Key B (6 bytes) ]
```

Block 0 of sector 0 is the **manufacturer block** (UID, SAK, ATQA — read-only).

### Authentication

To read or write any block, the reader must first **authenticate** to its sector using Key A or Key B. The authentication uses the **Crypto1 stream cipher**:

```
Reader                              Card
  |  AUTH_A/B + block number  ──►    |
  |  ◄──  Nt (card nonce, 32 bits)   |
  |  Nr_enc ⊕ Ar_enc  ──►           |   (reader nonce + answer, encrypted)
  |  ◄──  At_enc                     |   (card answer, encrypted)
  |                                   |
  |  ── encrypted session begins ──   |
```

Both sides initialize Crypto1 with the **same 48-bit key** and the card's UID. From that point, all communication is XORed with the keystream.

---

## The Crypto1 Cipher

Crypto1 is a **48-bit Linear Feedback Shift Register (LFSR)** stream cipher, split into two interleaved 24-bit halves (`odd` and `even`):

```
Key (48 bits) ──► [ odd (24 bits) | even (24 bits) ]
                          │                │
                   feedback poly      feedback poly
                   0x29CE5C           0x870804
                          │                │
                          └──► filter(odd) ──► keystream bit
```

At each clock cycle:
1. A non-linear **filter function** reads 20 bits from the odd register to produce one keystream bit
2. Both registers shift, with feedback from XOR of selected taps
3. The odd and even registers swap roles

### Why it's weak

- The feedback polynomials are **public** (not secret)
- The filter function only uses **20 out of 24 bits**, and has limited non-linearity
- The LFSR is **invertible** — knowing the state at any point lets you roll back to the initial state (= the key)
- Parity bits are sent alongside encrypted bytes, **leaking information** about the keystream

---

## Attack Strategy (Overall Flow)

```
┌─────────────────────────────────────┐
│  1. Try default/known keys          │  (no crypto needed)
│     on all sectors                  │
└──────────────┬──────────────────────┘
               │ found at least 1 key?
               ▼
┌─────────────────────────────────────┐
│  2. Pick an "exploit sector"        │  (sector with a known key)
│     that will be used to attack     │
│     the others                      │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│  3. For each sector with unknown    │
│     keys:                           │
│                                     │
│     a. Try already-recovered keys   │  (key reuse is common)
│     b. Try nested attack            │  (fast, uses weak PRNG)
│     c. If nested fails:             │
│        try hardnested attack        │  (slower, always works)
│     d. Loop back to (a) with new    │
│        keys                         │
└──────────────┬──────────────────────┘
               │ all keys found
               ▼
┌─────────────────────────────────────┐
│  4. Read all blocks with recovered  │
│     keys and write binary dump      │
└─────────────────────────────────────┘
```

---

## Step 1 — Default Key Check

The tool tries **13 hardcoded keys** plus any user-supplied keys (`-k` or `-f` options) against every sector, both as Key A and Key B:

```
FFFFFFFFFFFF   (factory default)
A0A1A2A3A4A5   (MAD key A)
B0B1B2B3B4B5   (MAD key B)
D3F7D3F7D3F7   (NFC Forum)
000000000000   (zeroed)
... and 8 more common vendor keys
```

If authentication succeeds with Key A, the tool reads the sector trailer to also extract Key B (if access bits allow it). Output symbols:
- `.` = no key found
- `/` = Key A found
- `\` = Key B found
- `x` = both keys found

---

## Step 2 — The Nested Attack

### Prerequisite
The card's PRNG must be **predictable** (true for original MIFARE Classic chips). The tool tests this by checking if `validate_prng_nonce()` succeeds.

### How it works

When already authenticated to one sector, requesting authentication to a *different* sector produces an **encrypted nonce**. The encryption uses the *current session's* keystream, which is derived from the *known* key. This means:

```
Nt_encrypted = Nt_plaintext ⊕ Keystream
```

Since we know the key for the exploit sector, we can compute the keystream and recover `Nt_plaintext`. The plaintext nonce comes from the card's PRNG, which is a simple **16-bit LFSR** — its output is predictable if you know the timing (distance from a reference point).

### Attack steps

1. **Distance calibration**: Authenticate to the exploit sector multiple times, collect nonces, measure the PRNG distance between them to estimate timing

2. **Nonce collection**: For each target sector, collect encrypted nonces (default: 150 probes × 5 sets)

3. **Key candidate generation**: For each nonce:
   - Guess `Nt_plaintext` using the measured distance (± tolerance of 20)
   - Compute `Ks1 = Nt_encrypted ⊕ Nt_guessed` (partial keystream)
   - Feed Ks1 into `lfsr_recovery32()` which returns all 48-bit LFSR states that could produce this keystream fragment
   - Roll back each candidate state to extract the 48-bit key

4. **Frequency voting**: Keys that appear across multiple nonces are more likely correct. Sort candidates by frequency, try the top 50

5. **Verification**: Attempt actual authentication with each candidate key

### Complexity
- `lfsr_recovery32` produces ~2^20 candidates from 32 bits of keystream
- Parity filtering reduces this to ~2^16
- Frequency voting across multiple nonces typically converges to 1 key
- Total time: **a few seconds**

---

## Step 3 — The Hardnested Attack

### When it's needed
Some newer MIFARE Classic chips have a **fixed or hardened PRNG** (the nonce is not predictable). The nested attack's distance measurement fails, and `mf_enhanced_auth()` returns -99999. The hardnested attack works regardless because it doesn't rely on PRNG predictability.

### Overview

The hardnested attack is a **ciphertext-only attack** that:
1. Collects many encrypted nonces with their parity bits
2. Uses statistical properties (sum properties, bit-flip correlations) to filter the 2^48 key space
3. Brute-forces the remaining candidates using SIMD acceleration

### Phase 1 — Nonce Collection (`acquire_nonces`)

Repeatedly perform nested authentication and collect:
- The **encrypted nonce** (4 bytes = 32 bits)
- The **parity bits** (4 bits, one per encrypted byte)

Nonces are indexed by their first byte (256 buckets). Collection continues until:
- All 256 first-byte values have been seen
- The state-space reduction rate stabilizes

### Phase 2 — Sum Property Analysis

The **sum of a function over all 256 possible first bytes** reveals information about the LFSR state. Specifically:

```
Sum(a0) = Σ over all first_bytes of: evenparity(nonce_enc_byte ⊕ parity_bit)
```

This sum can only take **19 specific values** out of 257 possible:
```
{0, 32, 56, 64, 80, 96, 104, 112, 120, 128, 136, 144, 152, 160, 176, 192, 200, 224, 256}
```

Each value constrains which LFSR states are valid. Precomputed **partial sum bitarrays** (indexed by even/odd half and partial sum components p, q, r, s) encode these constraints as 2^24-bit bitmaps.

### Phase 3 — Bit-Flip Filtering

This is the core innovation. For each pair of nonces whose first bytes differ by a known **bit-flip pattern** (XOR):

- Compare their parity bits
- If parity matches (or mismatches) in a way that's consistent with flipping those input bits, this **constrains the LFSR state**

For each of the 1024 possible bit-flip patterns, a precomputed **bitarray** (2^24 bits, stored LZMA-compressed in `tables.c`) marks which states are compatible. These bitarrays are AND-ed together, progressively eliminating impossible states:

```
Initial states:     2^24 = 16,777,216
After sum filter:   ~2^20
After bit-flips:    ~2^15 — 2^18
```

### Phase 4 — Candidate Generation (`generate_candidates`)

Combine the filtered odd-state and even-state bitarrays with the partial sum constraints to produce pairs of (odd_state, even_state) that satisfy all observed nonces.

### Phase 5 — SIMD Brute Force (`crack_states_bitsliced`)

The remaining candidates are tested using **bit-sliced brute force**:

- Instead of testing one LFSR state at a time, pack **128 states in parallel** into SIMD registers
- For each candidate state, decrypt all collected nonces and check parity consistency
- Uses CPU runtime detection to pick the best instruction set:

| SIMD level | Vector width | States/cycle |
|-----------|-------------|-------------|
| AVX-512 | 512 bits | 512 |
| AVX2 | 256 bits | 256 |
| AVX | 256 bits | 128 |
| SSE2 | 128 bits | 128 |
| Scalar | 64 bits | 64 |

Each worker thread processes a bucket of candidates. The first thread to find a valid key signals all others to stop.

### Complexity
- Reduces 2^48 → ~2^20-2^30 candidates via statistical filtering
- Brute force at ~10^8 keys/sec on modern CPU
- Total time: **seconds to minutes** depending on card and CPU

---

## Step 4 — Dump Production

Once all sector keys are recovered:

1. Iterate over all blocks (highest to lowest)
2. Authenticate with Key A; if it fails, use Key B
3. Read the 16-byte block
4. For trailer blocks: insert the recovered Key A, access bits, and Key B
5. Write the entire card image as a flat binary file

Output sizes: 320 bytes (Mini), 1024 bytes (1K), or 4096 bytes (4K).

---

## Source Code Map

```
src/
├── mfoc.c                  Main program: CLI, attack orchestration, card I/O, dump
├── mfoc.h                  Data structures (sector, mftag, pKeys, bKeys)
├── mifare.c / .h           MIFARE command protocol (auth, read, write)
├── crypto1.c               Crypto1 cipher forward implementation (encrypt/decrypt)
├── crapto1.c / .h          Crypto1 reversal: lfsr_recovery32/64, rollback, filter
├── parity.c / .h           Parity lookup tables and macros
├── nfc-utils.c / .h        NFC byte/parity utilities
├── cmdhfmfhard.c / .h      Hardnested attack: nonce collection, sum analysis, bit-flip filtering
├── hardnested/
│   ├── hardnested_bruteforce.c / .h      Multi-threaded brute force coordinator
│   ├── hardnested_bf_core_SSE2.c         Bit-sliced brute force (SSE2)
│   ├── hardnested_bf_core_AVX.c          Bit-sliced brute force (AVX)
│   ├── hardnested_bf_core_AVX2.c         Bit-sliced brute force (AVX2)
│   ├── hardnested_bf_core_AVX512.c       Bit-sliced brute force (AVX512)
│   ├── hardnested_bf_core_NOSIMD.c       Bit-sliced brute force (scalar fallback)
│   ├── hardnested_bitarray_core_*.c      Bitarray AND/OR/count operations (SIMD variants)
│   ├── hardnested_cpu_dispatch.c / .h    Runtime SIMD detection & function dispatch
│   └── tables.c / .h                     LZMA-compressed precomputed bit-flip bitarrays
└── slre.c / .h             Regex engine (for parsing key files)
```

---

## Command-Line Reference

```
mfoc-hardnested [options]

Options:
  -h            Help
  -k <key>      Add a custom 12-hex-char key (e.g. -k A0A1A2A3A4A5)
  -f <file>     Load keys from file (one 12-hex-char key per line)
  -O <file>     Output dump file path
  -P <n>        Number of probes for nested attack (default: 150)
  -T <n>        Nonce distance tolerance (default: 20)
  -C            Skip default key testing
  -F            Force hardnested attack (skip nested attempt)
  -Z            Low memory mode for hardnested (slower, uses less RAM)
```

---

## References

- Garcia et al., "Dismantling MIFARE Classic" (2008) — first practical attack on Crypto1
- Nethemba, "Offline nested attack" (2008) — the nested attack implemented in original mfoc
- Meijer & Verdult, "Ciphertext-only Cryptanalysis on Hardened Mifare Classic Cards" (2015) — the hardnested attack
- vk496, mylazycracker integration — original idea to merge hardnested into mfoc

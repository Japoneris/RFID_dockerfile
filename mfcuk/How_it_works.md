# How mfcuk Works

## What is it?

`mfcuk` (MiFare Classic Universal toolKit) implements the **DarkSide attack** against MIFARE Classic NFC cards. Its defining feature: it can recover **at least one key without knowing any key beforehand**.

It uses:
- An NFC reader (e.g. ACR122U) with physical access to the card
- **No prior key knowledge** — a complete bootstrap from zero

Once the first key is recovered via DarkSide, the nested attack (from MFOC) can be chained to recover all remaining keys.

**Key limitation**: only works on cards with a predictable (fixed-seed or low-entropy) PRNG. Newer hardened cards are immune.

---

## The DarkSide Attack — Core Idea

The attack exploits a specific behavior of Crypto1 when parity bits are correct but the reader's response (`Ar`) is wrong:

> "If all eight parity bits are correct, but the answer Ar is wrong, the tag responds with the 4-bit error code **0x5** (encrypted NACK), signifying failed authentication."
> — *The Dark Side of Security by Obscurity* (Courtois, 2009)

This encrypted NACK `{0x5}` leaks one keystream bit: `ks = NACK_encrypted ⊕ 0x5`.

By systematically varying the 29-bit prefix of the reader nonce `{Nr}` and collecting 8 keystream bits (one per variation of the 3 variable bits), the tool accumulates enough information to call `lfsr_common_prefix()`, which reconstructs the LFSR state and from it the key.

### Why it works from zero

Normally the nested attack requires a known key to decrypt the card's nonce. DarkSide bypasses this by:
1. **Fixing the tag nonce**: dropping and restoring the RF field with precise timing causes the card's PRNG to produce the same nonce repeatedly (nonce fixation)
2. **Brute-forcing parity bits**: instead of knowing the keystream, the tool guesses parity bits until the card produces the encrypted NACK

---

## Attack Flow

```
┌─────────────────────────────────────┐
│  1. (Optional) Try default keys     │
│     on all sectors (-D flag)        │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│  2. For each sector/key-type        │
│     marked for recovery (-R):       │
│                                     │
│     DarkSide loop:                  │
│       a. Drop+restore RF field      │
│          (nonce fixation attempt)   │
│       b. Send spoofed {Nr}/{Ar}     │
│          with guessed parity bits   │
│       c. Collect encrypted NACK     │
│          (4-bit response 0x5)       │
│       d. Repeat for all 8 {Nr}      │
│          variations (3 free bits)   │
│       e. Call lfsr_common_prefix()  │
│          → candidate LFSR states    │
│       f. Roll back to key           │
└──────────────┬──────────────────────┘
               │ key recovered
               ▼
┌─────────────────────────────────────┐
│  3. (Optional) Verify keys          │
│     with -V option                  │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│  4. Save dump (-o / -O)             │
│     Note: data block reading is     │
│     NOT implemented (keys only)     │
└─────────────────────────────────────┘
```

---

## Step 1 — Nonce Fixation

The card's PRNG state depends on time elapsed since power-up. By:
1. Cutting the RF field (`NP_ACTIVATE_FIELD = false`) and sleeping `SLEEP_AT_FIELD_OFF` ms (default: 10 ms)
2. Re-enabling the field and sleeping `SLEEP_AFTER_FIELD_ON` ms (default: 50 ms)

...the card restarts from nearly the same PRNG state, producing a limited set of nonces across many attempts.

Since 100% fixation is unreliable on ACR122U (unlike Proxmark3), the tool maintains a **sorted lookup table** (`arrSpoofEntries`, up to 65536 entries) of seen nonces. Each unique nonce gets its own state machine tracking the DarkSide collection progress for that nonce.

---

## Step 2 — DarkSide Key Recovery (`mfcuk_key_recovery_block`)

### STAGE 1 — Find valid parity bits

For a given tag nonce `Nt`:

1. Send auth request → get `Nt` from card
2. Send spoofed `{Nr} = DEADBEEF`, `{Ar} = FACECAFE` (hardcoded wrong answer), with guessed parity bits starting at 0x00
3. Increment `spoofParBitsEnc` until the card returns a **4-bit response** (the encrypted NACK `{0x5}`)
   - Any other response means parity bits are wrong (card doesn't even respond with NACK)
4. Once NACK received: extract `spoofKs = NACK ⊕ 0x5` (1 keystream bit) and record `spoofNrPfx` (29-bit prefix of `{Nr}`)

### STAGE 2 — Collect 8 keystream bits

With the 29-bit prefix fixed, vary the **3 free bits** (bits 5,6,7 of `{Nr}`) → 8 different `{Nr}` values: `spoofNrPfx | (0..7 << 5)`.

For each of the 8 values:
- Try parity bit combinations (up to 32 variations of the last 5 bits)
- Collect the encrypted NACK when parity bits match
- Record `ks[i] = nackEnc[i] ⊕ 0x5`
- Build `parBitsArr[i][8]` — the parity bits array split bit-by-bit

Once all 8 ks values are collected, call:

```c
states_list = lfsr_common_prefix(spoofNrPfx, spoofArEnc, ks, parBitsArr);
```

### STAGE 3 — Key extraction

`lfsr_common_prefix()` (from crapto1) takes:
- `pfx`: the 29-bit constant prefix of `{Nr}`
- `rr`: the reader response `{Ar}`
- `ks[8]`: the 8 keystream bits from the NACKs
- `par[8][8]`: the parity bits arrays

It returns all possible Crypto1 LFSR states after the tag nonce was loaded. For each candidate state:

```c
lfsr_rollback_word(state, UID ^ tagNonce, 0);
crypto1_get_lfsr(state, &key_recovered);
```

This rolls the state back to before the UID+nonce was loaded, recovering the 48-bit key.

If no key is recovered (e.g. `DEADBEEF` prefix didn't work), increment `spoofNrEnc` and restart.

---

## Additional Features

### Key verification (`mfcuk_verify_key_block`)

For sectors marked with `-V`, performs a full authentication and uses `lfsr_recovery64()` to verify the recovered key cryptographically (not just by successful auth):

```c
ks2 = reader_response ^ prng_successor(Nt, 64);
ks3 = tag_response    ^ prng_successor(Nt, 96);
pcs = lfsr_recovery64(ks2, ks3);
// rollback to extract key, compare with expected
```

### Proxmark3 log key recovery (`-P`)

Given a sniffed trace (UID, tag nonce, encrypted Nr, reader response, tag response), reconstruct the key offline without touching the card:

```c
ks2 = reader_resp ^ prng_successor(tag_nonce, 64);
ks3 = tag_resp    ^ prng_successor(tag_nonce, 96);
pm3_revstate = lfsr_recovery64(ks2, ks3);
// rollback with Nr_enc and UID ^ Nt to get key
```

This is a **passive attack** from a sniffed legitimate session.

### Card fingerprinting (`-F`)

Compares a dump against a database of known card layouts (e.g. transit cards from specific cities). Uses a template-matching score system (`mfcuk_finger_default_comparator`). Custom decoders (e.g. `mfcuk_finger_skgt_decoder`) can interpret application-specific data.

### Snapshot saving

After every key recovery attempt, saves current state to `./snapshot.mfd` as a crash-recovery mechanism.

---

## Source Code Map

```
src/
├── mfcuk.c             Main program: CLI, DarkSide loop, verify, fingerprint
├── mfcuk.h             DarkSide structs (tag_nonce_entry_t), constants
├── mfcuk_mifare.c/.h   MIFARE Classic memory layout helpers
├── mfcuk_utils.c/.h    Hex/key conversion, dump load/save, block/sector utils
├── mfcuk_finger.c/.h   Card fingerprinting: template DB load, comparator, decoders
├── crapto1.c/.h        Crypto1 reversal: lfsr_recovery32/64, lfsr_common_prefix
├── crypto1.c           Crypto1 cipher forward implementation
├── mifare.c/.h         Low-level MIFARE NFC commands
├── nfc-utils.c/.h      NFC utility functions
├── xgetopt.c/.h        Portable getopt (for Windows compatibility)
└── data/               Card fingerprint template files (.dmp)
```

---

## Command-Line Reference

```
mfcuk [options]

  -C              Connect to reader (REQUIRED to actually do anything)
  -R sector[:A/B] Recover key for sector (-1 = all sectors)
  -V sector[:A/B[:key]] Verify key for sector
  -D              Use default keys for verification
  -d <key>        Add additional default key (12 hex chars)
  -i <file>       Load simple dump (.mfd)
  -I <file>       Load extended dump (.mfd_ext)
  -o <file>       Output simple dump
  -O <file>       Output extended dump
  -U <UID>        Force specific UID (8 hex chars)
  -M <type>       Force tag type (8=1K, 24=4K)
  -s <ms>         Sleep after field ON (default: 50 ms)
  -S <ms>         Sleep at field OFF (default: 10 ms)
  -P uid:Nt:Nr_enc:Ar:At  Recover key from Proxmark3 sniff
  -F <file>       Fingerprint a dump against known card templates
  -v <level>      Verbose level (0-3)

Example (recover all keys from scratch):
  mfcuk -C -R -1 -v 2

Example (recover sector 0 key A, with longer delays):
  mfcuk -C -R 0:A -s 250 -S 250

Example (recover key from Proxmark3 sniff):
  mfcuk -P 0x5c72325e:0x50829cd6:0xb8671f76:0xe00eefc9:0x4888964f
```

---

## Timing and Reliability

- Default 10 ms + 50 ms delays work for most ACR122U setups
- High CPU load degrades nonce fixation quality
- Tool typically converges in ~2 minutes for a given card/reader combination
- Snapshot saved after each attempt: if the tool is killed, restart loads from snapshot

---

## References

- Courtois, "The Dark Side of Security by Obscurity and Cloning MiFare Classic Rail and Building Passes" (2009) — `http://eprint.iacr.org/2009/137.pdf`
- de Koning Gans et al., "Wirelessly Pickpocketing a Mifare Classic Card" (WPMCC09)
- Garcia et al., "Dismantling MIFARE Classic" (ESORICS 2008)
- Verdult, "Security of Contactless Payment Systems" (thesis, 2008)

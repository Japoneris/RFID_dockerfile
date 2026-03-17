# MIFARE Classic Attack Tools — Analysis

This document summarizes and compares three tools for attacking MIFARE Classic NFC cards:
- **mfoc** — MIFARE Offline Cracker (Nethemba)
- **mfcuk** — MiFare Classic Universal toolKit (Andrei Costin)
- **mfoc-hardnested** — mfoc extended with the hardnested attack (vk496)

All target MIFARE Classic cards, which use the **Crypto1** stream cipher — a 48-bit LFSR cipher that has been fully reverse-engineered and is known to be cryptographically weak.

---

## 1. mfoc — Nested Attack Only

### Purpose

Recover all sector keys and dump the full card memory, **given at least one known key**.

### How it works

**Prerequisite**: one key must be known (factory defaults are tried automatically). The card's PRNG must be predictable (original MIFARE Classic chips).

**Default key sweep**: tries 13 hardcoded common keys against every sector (A and B). Also attempts to read Key B from the sector trailer when Key A is known and access bits allow it.

**Nested attack** (`mf_enhanced_auth`):

The attack exploits the fact that when authenticated to one sector, requesting authentication for a *different* sector produces a nonce encrypted under the *current* session keystream. Since the session key is known (we authenticated with a known key), we can decrypt the new nonce. The new nonce comes from the card's predictable PRNG, so we can guess it with a calibrated timing distance.

1. **Distance calibration**: authenticate to the exploit sector multiple times, measure the PRNG step count between successive nonces (takes the median over 15 measurements)
2. **Nonce collection**: for each unknown sector, send a nested auth request, collect encrypted nonce + 3 parity bits
3. **Key candidate generation**: for each possible plaintext nonce (median ± tolerance), compute `Ks1 = NtEnc ⊕ NtGuess`, then call `lfsr_recovery32()` to get all 48-bit LFSR states that produce this keystream
4. **Rollback**: roll each state back to the initial state (= the key)
5. **Ranking and verification**: count candidates that appear across multiple rounds, try top 50 by frequency against the card

Recovers each key in **seconds**. Requires up to 150 probes per sector (default), usually converges in 1-2.

**Dump**: reads all blocks with recovered keys and writes a flat binary file.

**Failure case**: if `validate_prng_nonce()` fails (hardened PRNG), exits with code 9 and writes a partial info file (known sector + unknown sector) for chaining with another tool.

---

## 2. mfcuk — DarkSide Attack (Zero-Knowledge Bootstrap)

### Purpose

Recover **at least one key without any prior key knowledge**, then optionally verify keys. Does **not** read data blocks (no dump production).

### How it works

**Core insight** (from Courtois 2009): if the reader sends correct parity bits but a wrong authentication response `{Ar}`, the card replies with an encrypted 4-bit NACK (`0x5 XOR keystream_bit`). This leaks one keystream bit per attempt.

**Nonce fixation**: to make the attack repeatable for a given card state, the tool drops and restores the RF field with fixed delays (default 10+50 ms). This causes the card's PRNG to restart from nearly the same point each time, producing a small set of recurring nonces. A sorted lookup table (up to 65536 entries) caches per-nonce state across attempts.

**DarkSide loop** (per sector/key-type):

- **STAGE 1**: with a hardcoded `{Nr} = DEADBEEF`, guess parity bits (0x00 → 0xFF) until the card responds with a 4-bit NACK. Extract `ks = NACK ⊕ 0x5` and record the 29-bit prefix of `{Nr}`.
- **STAGE 2**: fix the 29-bit prefix, vary the 3 free bits (8 combinations). For each, find the correct parity bits and collect the encrypted NACK → 8 keystream bits total.
- **Key recovery**: call `lfsr_common_prefix(29bit_prefix, Ar, ks[8], parity[8][8])` from crapto1. This reconstructs candidate LFSR states after the tag nonce was loaded, then rolls back past UID⊕Nt initialization to extract the 48-bit key.

If `DEADBEEF` yields no valid state, increment the `{Nr}` prefix and retry.

**Additional features**:
- **Key verification** (`-V`): re-authenticates and uses `lfsr_recovery64()` to cryptographically verify the key matches
- **Proxmark3 offline recovery** (`-P`): given a sniffed auth trace (UID, Nt, {Nr}, {Ar}, {At}), recovers the key entirely offline
- **Card fingerprinting** (`-F`): matches a dump against a template database of known real-world transit/access cards
- **Snapshot saving**: writes `snapshot.mfd` after every attempt (crash recovery)

**Timing**: ~2 minutes to recover the first key on ACR122U with default delays.

---

## 3. mfoc-hardnested — Nested + Hardnested

### Purpose

Same as mfoc (recover all keys and dump the card), but adds a second attack path for **cards with hardened PRNGs** where the nested attack cannot determine the nonce distance.

### How it works

Starts identically to mfoc. If the nested attack detects a non-predictable PRNG (returns -99999), it falls back to the **hardnested attack**:

**Hardnested attack** (Meijer & Verdult 2015):

1. **Nonce collection**: gather many encrypted nonces with parity bits, indexed by their first byte (256 buckets)
2. **Sum property filtering**: the "sum" of a function over all 256 first-byte values can only take 19 specific values (out of 257). This constrains the space of valid LFSR states from 2^48 → 2^24
3. **Bit-flip filtering**: pairs of nonces whose first bytes differ by a known XOR pattern have predictable parity relationships. Precomputed LZMA-compressed bitarrays (one per 1024 XOR patterns, each 2^24 bits) are AND-ed together to eliminate impossible states — typically reduces candidates to 2^15–2^20
4. **Candidate generation**: combine filtered odd-state and even-state bitarrays with sum constraints
5. **SIMD brute force**: test remaining candidates in batches of 128–512 using AVX-512/AVX2/AVX/SSE2 bit-sliced operations; multi-threaded

Works regardless of PRNG predictability. Takes **seconds to a few minutes** depending on CPU and card.

Full dump production is identical to mfoc once all keys are recovered.

---

## Comparative Analysis

### Attack requirements

| Tool            | Known keys required | Card PRNG requirement | Physical access |
|-----------------|---------------------|-----------------------|-----------------|
| mfoc            | >= 1                | Must be predictable   | Yes             |
| mfoc-hardnested | >= 1                | Any (nested or hard)  | Yes             |
| mfcuk           | 0 (bootstrap)       | Must be predictable   | Yes             |

### Attacks implemented

| Tool            | Default key sweep | Nested attack | Hardnested attack | DarkSide attack | Proxmark3 offline |
|-----------------|:-----------------:|:-------------:|:-----------------:|:---------------:|:-----------------:|
| mfoc            | Yes               | Yes           | No                | No              | No                |
| mfoc-hardnested | Yes               | Yes           | Yes               | No              | No                |
| mfcuk           | Yes (optional)    | No            | No                | Yes             | Yes               |

### Output

| Tool            | Key dump | Full data dump | Extended dump |
|-----------------|:--------:|:--------------:|:-------------:|
| mfoc            | No*      | Yes (.mfd)     | No            |
| mfoc-hardnested | No*      | Yes (.mfd)     | No            |
| mfcuk           | Yes      | No**           | Yes (.mfd_ext)|

\* Keys are embedded in the .mfd binary dump inside sector trailers.
\*\* Data block reading is listed as TODO in mfcuk's source code.

### Speed (approximate)

| Tool            | Time for first key | Time for all keys (16-sector card) |
|-----------------|--------------------|------------------------------------|
| mfoc            | N/A (needs 1 key)  | ~30 seconds                        |
| mfoc-hardnested | N/A (needs 1 key)  | ~30s (nested) to ~10 min (hardnested) |
| mfcuk           | ~2 minutes         | ~2 min (first key) + chain to mfoc |

### Shared codebase

All three tools share the same core components:
- **crapto1** (blapost): Crypto1 LFSR reversal — `lfsr_recovery32`, `lfsr_recovery64`, `lfsr_common_prefix`, `lfsr_rollback_word`
- **crypto1**: Crypto1 cipher forward implementation
- **libnfc**: NFC reader communication (`nfc_initiator_transceive_bits`, etc.)
- **mifare.c/nfc-utils.c**: MIFARE protocol helpers

mfoc-hardnested's `src/` is a superset of mfoc's `src/`, with added hardnested modules.
mfcuk shares the crapto1/crypto1/mifare/nfc-utils files but has its own main orchestration.

### Intended workflow for a completely unknown card

```
Step 1: mfcuk -C -R -1
        → recovers first key via DarkSide (~2 min)

Step 2: mfoc -k <recovered_key> -O card.mfd
        OR
        mfoc-hardnested -k <recovered_key> -O card.mfd
        → recovers all remaining keys and dumps card (~30s - few min)
```

For a card that already has at least one default key, skip Step 1 and go directly to mfoc or mfoc-hardnested.

### Key design differences

| Aspect                 | mfoc                      | mfoc-hardnested               | mfcuk                          |
|------------------------|---------------------------|-------------------------------|--------------------------------|
| Year / origin          | 2008, Nethemba            | ~2018, vk496 fork             | 2009, Andrei Costin            |
| Attack paper           | Nested (Courtois 2008)    | Nested + Hardnested (2015)    | DarkSide (Courtois 2009)       |
| PRNG dependency        | Strong                    | None (hardnested fallback)    | Needs fixation (probabilistic) |
| Key 0 requirement      | Yes                       | Yes                           | No                             |
| Data dump              | Yes                       | Yes                           | No (not implemented)           |
| SIMD acceleration      | No                        | Yes (AVX-512/AVX2/AVX/SSE2)   | No                             |
| Multi-threading        | No                        | Yes (brute force phase)       | No                             |
| Extra features         | Minimal                   | Minimal + hardnested          | Fingerprinting, PM3 offline    |
| Nonce fixation         | No                        | No                            | Yes (timing-based)             |
| Precomputed tables     | No                        | Yes (LZMA-compressed, ~MB)    | No                             |

### Vulnerabilities exploited

All tools ultimately exploit the same root weaknesses in MIFARE Classic:

1. **Crypto1 is invertible**: given enough keystream bits, the 48-bit state (and thus the key) can be reconstructed by rolling the LFSR backward — implemented by the shared `crapto1` library.

2. **Predictable PRNG** (nested + DarkSide attacks): the card's 16-bit LFSR PRNG for generating nonces has a very small state space, making nonce fixation and distance measurement possible.

3. **Parity bit leakage**: parity bits are transmitted alongside encrypted bytes, leaking keystream bits and allowing candidate filtering without full decryption.

4. **DarkSide NACK oracle**: an incorrect-Ar-with-correct-parity response leaks one keystream bit through the encrypted NACK value, which is the basis of the mfcuk zero-knowledge bootstrap.

5. **Hardnested statistical properties** (mfoc-hardnested only): sum-of-filter-function values over 256 first bytes take only 19 possible values, dramatically reducing the state space without relying on PRNG predictability.

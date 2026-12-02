# From-scratch crypto implementation guide: AES-128, single DES, RSA

> **Implement all three primitives BY HAND, with NO ready-made crypto
> libraries.** Do not import `cryptography`, `pycryptodome`, `Crypto`,
> `hashlib`-based ciphers, `ssl`, or any other package that already contains
> AES, DES or RSA. The point of the exercise is that *you* build the maths.
> The standard library is fine for plumbing you are not being graded on:
> `secrets`/`random` for random bytes and prime candidates, `int` arithmetic
> (Python big integers do all the RSA heavy lifting for free), and
> `int.from_bytes`/`int.to_bytes` for the byte↔integer conversions.

This document is the full specification for the nine functions stubbed in
`core/objectives/crypto.py`. The app's plumbing already calls them; your job is
to make them correct. Each section gives the algorithm as prose, numbered
steps, tables and **pseudocode only** — there is deliberately no finished
Python here, because the implementation is your graded work.

Read the "How your code plugs in" section last: it tells you which direction of
each cipher the live app actually exercises, so you know what to get right
first.

---

## 0. The contract you must match

These signatures already exist as stubs and are wired into the app. Match them
exactly — names, argument order, byte lengths, return types.

| Function | Input | Output |
|---|---|---|
| `aes_key_expansion(key16: bytes)` | 16-byte key | round-key object (11 round keys) |
| `aes_encrypt_block(block16, round_keys)` | 16-byte block + round keys | 16-byte ciphertext block |
| `aes_decrypt_block(block16, round_keys)` | 16-byte block + round keys | 16-byte plaintext block |
| `des_key_schedule(key8: bytes)` | 8-byte key | subkey object (16 subkeys) |
| `des_encrypt_block(block8, subkeys)` | 8-byte block + subkeys | 8-byte ciphertext block |
| `des_decrypt_block(block8, subkeys)` | 8-byte block + subkeys | 8-byte plaintext block |
| `rsa_generate_keypair(bits=1024)` | key size in bits | `((e, n), (d, n))` |
| `rsa_encrypt(data: bytes, public)` | short blob + `(e, n)` | ciphertext bytes |
| `rsa_decrypt(data: bytes, private)` | ciphertext bytes + `(d, n)` | plaintext bytes |

The *shape* of `round_keys` and `subkeys` is up to you (a list of lists, a list
of ints, a list of `bytes` — whatever is convenient), as long as your own
`*_key_*` producer and your `*_block` consumers agree. The plumbing only ever
calls the producer once and passes the result straight into the block function
(see `_block_encryptor` in `crypto.py`), so it never inspects the internals.

Each primitive has a **known-answer test (KAT)** already written and skipped in
`tests/test_crypto.py`. When a primitive is done, delete its `@pytest.mark.skip`
line and run the suite: a green KAT is strong evidence your maths is right.

---

## 1. AES-128

AES-128 encrypts a single 16-byte block under a 16-byte key using 10 rounds. It
has no feel for "messages" — it is a fixed 128-bit→128-bit permutation once the
key is fixed. (The app turns it into a stream cipher itself; see §4.)

### 1.1 The state: a 4×4 column-major byte matrix

Lay the 16 input bytes into a 4×4 matrix of bytes **column by column**:

```
input bytes:  b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15

state (column-major):
        col0 col1 col2 col3
 row0 [ b0   b4   b8   b12 ]
 row1 [ b1   b5   b9   b13 ]
 row2 [ b2   b6   b10  b14 ]
 row3 [ b3   b7   b11  b15 ]
```

So `state[row][col] = input[col*4 + row]`. This "fill down each column first"
ordering matters: `ShiftRows` works along rows, `MixColumns` works down columns,
and if you store the state row-major by mistake every vector will be wrong. When
you are done, read the bytes back out in the same column-major order to form the
output.

A flat 16-byte array also works if you keep the index convention
`state[col*4 + row]` straight everywhere.

### 1.2 GF(2⁸) arithmetic — the one piece of maths everything else needs

AES bytes are elements of the finite field GF(2⁸) with reducing polynomial
`0x11B` (x⁸ + x⁴ + x³ + x + 1).

- **Addition** is XOR. That's it — `a + b == a ^ b`.
- **`xtime(a)`** = multiply by 2: shift left one bit; if the result overflowed
  past 8 bits (bit 0x100 set), XOR with `0x1B` to reduce.

  ```
  function xtime(a):
      a = a << 1
      if a AND 0x100:  a = a XOR 0x11B   # or: (a ^ 0x1B) & 0xFF after masking
      return a AND 0xFF
  ```

- **General multiply** `mul(a, b)` in GF(2⁸): the Russian-peasant / shift-and-add
  method — for each set bit of `b`, XOR in the running `xtime`-doubled `a`.

  ```
  function gmul(a, b):
      result = 0
      for i in 0..7:
          if b AND 1:  result = result XOR a
          b = b >> 1
          a = xtime(a)
      return result
  ```

You only ever need to multiply by the small constants 1, 2, 3 (encrypt) and
9, 11, 13, 14 (decrypt), so `xtime` plus XOR is enough, but a general `gmul`
keeps `MixColumns` readable.

### 1.3 The S-box (SubBytes) and inverse S-box

`SubBytes` replaces every byte `b` with `Sbox[b]`. It is a fixed 256-entry
lookup table. You may hard-code the table below verbatim (it is public and
standard — copying the table is not the graded part; building the transform is).

**AES S-box** (row = high nibble, column = low nibble; e.g. `Sbox[0x53] = 0xED`):

```
      00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
00:   63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
10:   ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0
20:   b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15
30:   04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75
40:   09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84
50:   53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf
60:   d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8
70:   51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2
80:   cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73
90:   60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db
a0:   e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79
b0:   e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08
c0:   ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a
d0:   70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e
e0:   e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df
f0:   8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16
```

**Inverse S-box** (for `InvSubBytes` in decrypt; `InvSbox[0xED] = 0x53`):

```
      00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
00:   52 09 6a d5 30 36 a5 38 bf 40 a3 9e 81 f3 d7 fb
10:   7c e3 39 82 9b 2f ff 87 34 8e 43 44 c4 de e9 cb
20:   54 7b 94 32 a6 c2 23 3d ee 4c 95 0b 42 fa c3 4e
30:   08 2e a1 66 28 d9 24 b2 76 5b a2 49 6d 8b d1 25
40:   72 f8 f6 64 86 68 98 16 d4 a4 5c cc 5d 65 b6 92
50:   6c 70 48 50 fd ed b9 da 5e 15 46 57 a7 8d 9d 84
60:   90 d8 ab 00 8c bc d3 0a f7 e4 58 05 b8 b3 45 06
70:   d0 2c 1e 8f ca 3f 0f 02 c1 af bd 03 01 13 8a 6b
80:   3a 91 11 41 4f 67 dc ea 97 f2 cf ce f0 b4 e6 73
90:   96 ac 74 22 e7 ad 35 85 e2 f9 37 e8 1c 75 df 6e
a0:   47 f1 1a 71 1d 29 c5 89 6f b7 62 0e aa 18 be 1b
b0:   fc 56 3e 4b c6 d2 79 20 9a db c0 fe 78 cd 5a f4
c0:   1f dd a8 33 88 07 c7 31 b1 12 10 59 27 80 ec 5f
d0:   60 51 7f a9 19 b5 4a 0d 2d e5 7a 9f 93 c9 9c ef
e0:   a0 e0 3b 4d ae 2a f5 b0 c8 eb bb 3c 83 53 99 61
f0:   17 2b 04 7e ba 77 d6 26 e1 69 14 63 55 21 0c 7d
```

(If you prefer, you can *derive* the inverse S-box at startup by inverting the
forward table: `InvSbox[Sbox[i]] = i` for all `i`. That guarantees the two
agree.)

### 1.4 The four round transforms (and their inverses)

**AddRoundKey** — XOR the 16 state bytes with the 16 bytes of the round key. It
is its own inverse. This is the only step that uses the key.

**SubBytes / InvSubBytes** — replace every byte via `Sbox` / `InvSbox`.

**ShiftRows / InvShiftRows** — cyclically rotate the matrix *rows* left by the
row index (row 0 by 0, row 1 by 1, row 2 by 2, row 3 by 3). Inverse rotates
right by the same amounts.

```
before            after ShiftRows
r0: a b c d       a b c d      (no shift)
r1: e f g h  -->  f g h e      (left 1)
r2: i j k l       k l i j      (left 2)
r3: m n o p       p m n o      (left 3)
```

**MixColumns / InvMixColumns** — treat each column as a 4-byte vector and
multiply (in GF(2⁸)) by a fixed matrix. For each column `(s0, s1, s2, s3)`:

Encrypt (fixed MDS matrix with rows `02 03 01 01`, `01 02 03 01`,
`01 01 02 03`, `03 01 01 02`):

```
s0' = 2·s0 ⊕ 3·s1 ⊕ 1·s2 ⊕ 1·s3
s1' = 1·s0 ⊕ 2·s1 ⊕ 3·s2 ⊕ 1·s3
s2' = 1·s0 ⊕ 1·s1 ⊕ 2·s2 ⊕ 3·s3
s3' = 3·s0 ⊕ 1·s1 ⊕ 1·s2 ⊕ 2·s3
```

Decrypt (inverse matrix with constants 14, 11, 13, 9 = `0e 0b 0d 09`):

```
s0' = 14·s0 ⊕ 11·s1 ⊕ 13·s2 ⊕  9·s3
s1' =  9·s0 ⊕ 14·s1 ⊕ 11·s2 ⊕ 13·s3
s2' = 13·s0 ⊕  9·s1 ⊕ 14·s2 ⊕ 11·s3
s3' = 11·s0 ⊕ 13·s1 ⊕  9·s2 ⊕ 14·s3
```

where `·` is `gmul` from §1.2.

### 1.5 Key expansion with Rcon

`aes_key_expansion` turns the 16-byte key into **11 round keys** of 16 bytes
each (one for the initial AddRoundKey plus one per round). Think of the schedule
as 44 four-byte "words" `w[0..43]`; `w[0..3]` are the original key, and round
key `r` is `w[4r] w[4r+1] w[4r+2] w[4r+3]`.

The round constants:

| round i | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|---|---|
| Rcon[i] | 01 | 02 | 04 | 08 | 10 | 20 | 40 | 80 | 1b | 36 |

(each is the previous one `xtime`-doubled in GF(2⁸)).

```
function key_expansion(key16):
    w[0..3] = the four 4-byte words of key16
    for i in 4..43:
        temp = w[i-1]
        if i mod 4 == 0:
            temp = SubWord(RotWord(temp)) XOR (Rcon[i/4], 0, 0, 0)
        w[i] = w[i-4] XOR temp
    return the 11 round keys grouped from w[0..43]
```

- **RotWord** rotates a 4-byte word left by one byte: `(a,b,c,d) -> (b,c,d,a)`.
- **SubWord** applies the S-box to each of the 4 bytes.
- The Rcon byte is XORed into the **first** byte of the word only.

For `aes_decrypt_block` you use the same 11 round keys but apply them in reverse
order (round 10's key first), with the inverse transforms.

### 1.6 The 10-round structure

```
function aes_encrypt_block(block16, round_keys):
    state = load_column_major(block16)
    AddRoundKey(state, round_keys[0])          # initial
    for r in 1..9:                             # 9 full rounds
        SubBytes(state)
        ShiftRows(state)
        MixColumns(state)
        AddRoundKey(state, round_keys[r])
    SubBytes(state)                            # final round: NO MixColumns
    ShiftRows(state)
    AddRoundKey(state, round_keys[10])
    return read_column_major(state)
```

Decrypt runs the inverse operations in reverse. The straightforward
("equivalent inverse cipher" not required) form:

```
function aes_decrypt_block(block16, round_keys):
    state = load_column_major(block16)
    AddRoundKey(state, round_keys[10])
    for r in 9..1 step -1:                     # 9 full rounds
        InvShiftRows(state)
        InvSubBytes(state)
        AddRoundKey(state, round_keys[r])
        InvMixColumns(state)
    InvShiftRows(state)                        # final: no InvMixColumns
    InvSubBytes(state)
    AddRoundKey(state, round_keys[0])
    return read_column_major(state)
```

Note the order inside the decrypt loop (InvShiftRows and InvSubBytes commute, so
either order of those two is fine, but `AddRoundKey` must come *before*
`InvMixColumns` because MixColumns is linear and the key was added after it in
encryption).

### 1.7 AES known-answer vector (FIPS-197 Appendix C.1)

Use this to self-check `aes_encrypt_block` (feed the key through
`aes_key_expansion` first). All values are hex:

```
Key        = 000102030405060708090a0b0c0d0e0f
Plaintext  = 00112233445566778899aabbccddeeff
Ciphertext = 69c4e0d86a7b0430d8cdb78070b4c55a
```

This exact vector is published in NIST FIPS-197, Appendix C.1 ("AES-128
(Nk=4, Nr=10)"), and is the already-written (skipped) test
`test_aes_fips197_kat` in `tests/test_crypto.py`.

---

## 2. Single DES

DES encrypts a single 8-byte (64-bit) block under a 64-bit key (of which 56 bits
are used; the low bit of each byte is a parity bit DES ignores) through a
16-round Feistel network. Work at the **bit** level: the cleanest approach is to
expand the 8 input bytes into a list of 64 bits (MSB first), run all the
permutations as index lookups into that list, and pack back to bytes at the end.

A bit-list helper pair makes the whole thing readable:

```
bytes_to_bits(b):  for each byte, append bits 7..0  -> list of 8*len bits
bits_to_bytes(L):  take bits 8 at a time, MSB first -> bytes
permute(bits, table):  return [bits[i-1] for i in table]   # tables are 1-based
```

**Important: all DES tables below are 1-based** (bit numbering starts at 1, as
in the standard), so subtract 1 when indexing a 0-based Python list.

### 2.1 Initial and final permutations (IP, FP)

IP reorders the 64 input bits; FP (= IP⁻¹) reorders them back at the very end.
`FP(IP(x)) == x`.

**IP:**
```
58 50 42 34 26 18 10  2   60 52 44 36 28 20 12  4
62 54 46 38 30 22 14  6   64 56 48 40 32 24 16  8
57 49 41 33 25 17  9  1   59 51 43 35 27 19 11  3
61 53 45 37 29 21 13  5   63 55 47 39 31 23 15  7
```

**FP (IP⁻¹):**
```
40  8 48 16 56 24 64 32   39  7 47 15 55 23 63 31
38  6 46 14 54 22 62 30   37  5 45 13 53 21 61 29
36  4 44 12 52 20 60 28   35  3 43 11 51 19 59 27
34  2 42 10 50 18 58 26   33  1 41  9 49 17 57 25
```

### 2.2 The 16-round Feistel structure

After IP, split the 64 bits into left `L0` and right `R0` (32 bits each). For
rounds 1..16:

```
L[i] = R[i-1]
R[i] = L[i-1] XOR f(R[i-1], subkey[i])
```

After round 16, **swap**: form the pre-output as `R16 || L16` (right then left),
then apply FP.

```
function des_encrypt_block(block8, subkeys):
    bits = permute(bytes_to_bits(block8), IP)
    L, R = bits[0:32], bits[32:64]
    for i in 0..15:
        L, R = R, xor(L, f(R, subkeys[i]))
    preoutput = R + L                 # note the final swap: R before L
    return bits_to_bytes(permute(preoutput, FP))
```

Decryption is *identical* except the subkeys are consumed in reverse order
(subkey 16 first, subkey 1 last). That is the beauty of a Feistel network — so
`des_decrypt_block` can literally be `des_encrypt_block` with `subkeys[::-1]`.

### 2.3 The round function f(R, K)

Four steps: Expand, XOR with subkey, S-box substitution, permute.

1. **Expansion E**: expand the 32-bit `R` to 48 bits (some bits are duplicated):

```
E:
32  1  2  3  4  5    4  5  6  7  8  9
 8  9 10 11 12 13   12 13 14 15 16 17
16 17 18 19 20 21   20 21 22 23 24 25
24 25 26 27 28 29   28 29 30 31 32  1
```

2. **XOR** the 48-bit expanded value with the 48-bit round subkey.

3. **S-box substitution (6→4 bits, eight boxes)**: split the 48 bits into eight
   6-bit groups, one per S-box `S1..S8`. For a 6-bit group `b1 b2 b3 b4 b5 b6`:
   - **row** = the 2 outer bits `(b1 b6)` → 0..3
   - **column** = the 4 inner bits `(b2 b3 b4 b5)` → 0..15
   - look up `S[box][row][column]`, a value 0..15, and emit it as **4 bits**.

   Concatenate the eight 4-bit outputs → 32 bits.

4. **Permutation P** on those 32 bits:

```
P:
16  7 20 21   29 12 28 17
 1 15 23 26    5 18 31 10
 2  8 24 14   32 27  3  9
19 13 30  6   22 11  4 25
```

### 2.4 The 8 S-boxes

Each S-box is a 4×16 table of values 0..15, indexed `[row][column]` as described
above. These are the standard DES S-boxes; copy them verbatim (they are public
and are not the graded part — the graded part is the 6→4 indexing in step 3).
Each box is written as its 4 rows (row 0 first):

```
S1: 14  4 13  1  2 15 11  8  3 10  6 12  5  9  0  7
     0 15  7  4 14  2 13  1 10  6 12 11  9  5  3  8
     4  1 14  8 13  6  2 11 15 12  9  7  3 10  5  0
    15 12  8  2  4  9  1  7  5 11  3 14 10  0  6 13

S2: 15  1  8 14  6 11  3  4  9  7  2 13 12  0  5 10
     3 13  4  7 15  2  8 14 12  0  1 10  6  9 11  5
     0 14  7 11 10  4 13  1  5  8 12  6  9  3  2 15
    13  8 10  1  3 15  4  2 11  6  7 12  0  5 14  9

S3: 10  0  9 14  6  3 15  5  1 13 12  7 11  4  2  8
    13  7  0  9  3  4  6 10  2  8  5 14 12 11 15  1
    13  6  4  9  8 15  3  0 11  1  2 12  5 10 14  7
     1 10 13  0  6  9  8  7  4 15 14  3 11  5  2 12

S4:  7 13 14  3  0  6  9 10  1  2  8  5 11 12  4 15
    13  8 11  5  6 15  0  3  4  7  2 12  1 10 14  9
    10  6  9  0 12 11  7 13 15  1  3 14  5  2  8  4
     3 15  0  6 10  1 13  8  9  4  5 11 12  7  2 14

S5:  2 12  4  1  7 10 11  6  8  5  3 15 13  0 14  9
    14 11  2 12  4  7 13  1  5  0 15 10  3  9  8  6
     4  2  1 11 10 13  7  8 15  9 12  5  6  3  0 14
    11  8 12  7  1 14  2 13  6 15  0  9 10  4  5  3

S6: 12  1 10 15  9  2  6  8  0 13  3  4 14  7  5 11
    10 15  4  2  7 12  9  5  6  1 13 14  0 11  3  8
     9 14 15  5  2  8 12  3  7  0  4 10  1 13 11  6
     4  3  2 12  9  5 15 10 11 14  1  7  6  0  8 13

S7:  4 11  2 14 15  0  8 13  3 12  9  7  5 10  6  1
    13  0 11  7  4  9  1 10 14  3  5 12  2 15  8  6
     1  4 11 13 12  3  7 14 10 15  6  8  0  5  9  2
     6 11 13  8  1  4 10  7  9  5  0 15 14  2  3 12

S8: 13  2  8  4  6 15 11  1 10  9  3 14  5  0 12  7
     1 15 13  8 10  3  7  4 12  5  6 11  0 14  9  2
     7 11  4  1  9 12 14  2  0  6 10 13 15  3  5  8
     2  1 14  7  4 10  8 13 15 12  9  0  3  5  6 11
```

### 2.5 Key schedule (PC-1, PC-2, rotations)

`des_key_schedule` turns the 8-byte key into **16 subkeys of 48 bits** each.

1. **PC-1** selects 56 bits from the 64-bit key (dropping the 8 parity bits) and
   permutes them. Split the 56 bits into `C0` (first 28) and `D0` (last 28).

```
PC-1:
57 49 41 33 25 17  9    1 58 50 42 34 26 18
10  2 59 51 43 35 27   19 11  3 60 52 44 36
63 55 47 39 31 23 15    7 62 54 46 38 30 22
14  6 61 53 45 37 29   21 13  5 28 20 12  4
```

2. For each round, **left-rotate** `C` and `D` by the schedule amount:

| round | 1 2 3 4 5 6 7 8 | 9 10 11 12 13 14 15 16 |
|---|---|---|
| shift | 1 1 2 2 2 2 2 2 | 1 2 2 2 2 2 2 1 |

(Totals 28, so after round 16 `C`/`D` are back to start.)

3. **PC-2** selects 48 bits from the 56-bit `C||D` to form that round's subkey:

```
PC-2:
14 17 11 24  1  5    3 28 15  6 21 10
23 19 12  4 26  8   16  7 27 20 13  2
41 52 31 37 47 55   30 40 51 45 33 48
44 49 39 56 34 53   46 42 50 36 29 32
```

```
function des_key_schedule(key8):
    bits = permute(bytes_to_bits(key8), PC1)      # 56 bits
    C, D = bits[0:28], bits[28:56]
    subkeys = []
    for i in 0..15:
        C = rotate_left(C, SHIFT[i])
        D = rotate_left(D, SHIFT[i])
        subkeys.append(permute(C + D, PC2))        # 48 bits
    return subkeys
```

### 2.6 DES known-answer vector

Use this to self-check `des_encrypt_block` (feed the key through
`des_key_schedule` first). Hex:

```
Key        = 133457799BBCDFF1
Plaintext  = 0123456789ABCDEF
Ciphertext = 85E813540F0AB405
```

This is the already-written (skipped) test `test_des_kat`. It is the classic
Grabbe DES worked example (J. Orlin Grabbe, "The DES Algorithm Illustrated"),
widely reproduced in the DES literature. Every byte of this key carries correct
odd parity, so it is a valid DES key; DES would ignore the parity bits either
way.

---

## 3. RSA

RSA here protects **only the session key** during the key exchange — it is never
run per voice packet. A single RSA operation on one small integer is all you
need. Python's arbitrary-precision `int` does the big-number arithmetic for you;
you must still write the prime generation, the modular inverse, and the
modular exponentiation yourself (no library calls for those).

### 3.1 Generating the key pair

```
function rsa_generate_keypair(bits=1024):
    p = random_prime(bits // 2)
    q = random_prime(bits // 2)       # q != p
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537                         # common choice; must be coprime to phi
    if gcd(e, phi) != 1:
        pick another e (e.g. 3, 17) or regenerate p, q
    d = modinv(e, phi)                # d = e^(-1) mod phi
    return ((e, n), (d, n))           # (public, private)
```

Target size: **1024-bit** `n` for the project; **512-bit** is fine for a faster
classroom demo (and is what the RSA round-trip test uses so it runs quickly).

**Generating one prime of `k` bits:**

```
function random_prime(k):
    loop:
        candidate = random odd k-bit integer with the top bit set
        if is_probable_prime(candidate):  return candidate
```

Set the top bit so the number really is `k` bits (so `n = p*q` reaches the size
you asked for), and set the low bit so it is odd. Use `secrets` (not `random`)
for the bytes.

**Miller–Rabin primality test** (probabilistic; ~40 random bases gives a
negligible error probability):

```
function is_probable_prime(n, rounds=40):
    handle small cases: n < 2 -> False; n in {2,3} -> True; n even -> False
    write n - 1 = d * 2^r  with d odd
    repeat rounds times:
        a = random base in [2, n-2]
        x = pow(a, d, n)                      # fast modular exponentiation
        if x == 1 or x == n-1:  continue      # probably prime for this base
        for _ in range(r - 1):
            x = (x * x) mod n
            if x == n-1:  break
        else:
            return False                      # composite
    return True                               # probably prime
```

### 3.2 Extended Euclidean algorithm → modular inverse

`d` is the modular inverse of `e` modulo `phi`: the number with
`(e * d) mod phi == 1`. Compute it with the extended Euclidean algorithm, which
returns `g, x, y` such that `e*x + phi*y = g = gcd(e, phi)`; when `g == 1`,
`x mod phi` is the inverse.

```
function egcd(a, b):
    if b == 0:  return (a, 1, 0)
    g, x1, y1 = egcd(b, a mod b)
    return (g, y1, x1 - (a // b) * y1)

function modinv(a, m):
    g, x, _ = egcd(a mod m, m)
    if g != 1:  error "no inverse — e not coprime to phi"
    return x mod m
```

### 3.3 Encrypt / decrypt by modular exponentiation

RSA on an integer `m` (with `0 <= m < n`):

```
ciphertext integer  c = m^e mod n          (public key)
plaintext integer   m = c^d mod n          (private key)
```

Both are modular exponentiation. Implement **square-and-multiply** so the
exponent's size, not its value, drives the cost (Python's built-in
`pow(base, exp, mod)` already does exactly this and is allowed — it is integer
arithmetic, not a crypto library; writing your own is also fine and good
practice):

```
function modpow(base, exp, mod):
    result = 1
    base = base mod mod
    while exp > 0:
        if exp AND 1:  result = (result * base) mod mod
        exp = exp >> 1
        base = (base * base) mod mod
    return result
```

### 3.4 The exact bytes ↔ integer convention (match this precisely)

The wrappers hand `rsa_encrypt` the **raw session-key bytes** (16 bytes for AES,
8 for DES). `rsa_decrypt` must return *those exact bytes* — same length, leading
zeros intact — because `exchange_key()` in `core/objectives/crypto.py` installs
the return value **directly** as the session key with no further processing, and
`rsa_decrypt(ct, private)` has no length argument to strip to. So the length has
to survive the round trip on its own.

The naive `int.from_bytes` / `to_bytes` pair cannot do that: `int.from_bytes`
discards leading zero bytes (the integer `0x00ABCD` *is* `0xABCD`), so any key
that happens to start with a `0x00` byte — about 1 in 256 random AES keys — would
decrypt a byte short and silently corrupt the key. We fix this with a
**self-contained sentinel byte** that needs no change to `exchange_key` and no
out-of-band length:

**Encrypt** — prepend one `0x01` sentinel byte so the message integer always has
a known, nonzero leading byte:
```
function rsa_encrypt(data, public):              # public = (e, n)
    e, n = public
    m = int.from_bytes(b"\x01" + data, "big")    # sentinel + data -> integer
    # (caller guarantees m < n; see note below)
    c = modpow(m, e, n)
    size = (n.bit_length() + 7) // 8             # modulus width in bytes
    return c.to_bytes(size, "big")               # fixed width, big-endian
```

**Decrypt** — convert back to the *minimal* byte width, then drop the sentinel:
```
function rsa_decrypt(ct, private):     # private = (d, n)
    d, n = private
    c = int.from_bytes(ct, "big")
    m = modpow(c, d, n)
    mb = m.to_bytes((m.bit_length() + 7) // 8, "big")   # minimal width
    return mb[1:]                                       # strip the 0x01 sentinel
```

**Why the sentinel works.** Because the plaintext integer starts with `0x01`,
its minimal big-endian width is *always exactly* `1 + len(data)` bytes — the top
byte can never be zero, so nothing is lost. `mb[0]` is the `0x01` sentinel and
`mb[1:]` is the original `data`, byte-for-byte, **including any leading zero
bytes** in the real key. No length parameter, no agreement needed beyond "both
sides use this convention", and `exchange_key` uses the result unchanged.

**Why one block is enough.** The session key is at most 16 bytes = 128 bits; the
sentinel makes the encrypted integer `1 + len(key)` bytes, i.e. at most 17 bytes
= 136 bits. A 512-bit (or 1024-bit) modulus `n` is far larger than any such
integer, so `m < n` always holds and a single RSA operation covers the whole key
— no chunking, no CBC-of-RSA, nothing. The plumbing in `exchange_key()` already
checks `len(local_key) < modulus_bytes` and raises if a key would not fit; the
one extra sentinel byte stays far below that bound, so the guard is unaffected.
You can assume `m < n` inside `rsa_encrypt`.

> RSA with no padding (this "textbook RSA") is **not secure** for general
> messages and you would never ship it — but for a one-shot encryption of a
> random session key in a classroom demo it is exactly the right scope. Do not
> reuse it to encrypt voice.

### 3.5 A tiny worked example (trace it by hand)

Use toy primes so you can check every step with a calculator:

```
p = 61, q = 53
n   = p*q       = 3233
phi = 60*52     = 3120
e   = 17                         (gcd(17, 3120) = 1  ✓)
d   = 17^-1 mod 3120 = 2753      (check: 17*2753 = 46801 = 15*3120 + 1  ✓)

Encrypt m = 65:   c = 65^17  mod 3233 = 2790
Decrypt c = 2790: m = 2790^2753 mod 3233 = 65     ✓ round-trips
```

If your `modpow` gives `65 -> 2790 -> 65` with these numbers, the core maths is
right; then scale `bits` up and plug in real byte conversions.

---

## 4. How your code plugs in

Everything lives in `core/objectives/crypto.py`. The relevant call sites:

| Your function | Called by | Direction exercised live |
|---|---|---|
| `aes_key_expansion` | `_block_encryptor("AES", key)` | once per call setup |
| `aes_encrypt_block` | the CTR keystream generator `_ctr_xor` | **ENCRYPT only** |
| `aes_decrypt_block` | — (tests/completeness) | not on the live path |
| `des_key_schedule` | `_block_encryptor("DES", key)` | once per call setup |
| `des_encrypt_block` | the CTR keystream generator `_ctr_xor` | **ENCRYPT only** |
| `des_decrypt_block` | — (tests/completeness) | not on the live path |
| `rsa_generate_keypair` | `exchange_key` (responder side) | per call |
| `rsa_encrypt` | `exchange_key` (initiator encrypts the session key) | per call |
| `rsa_decrypt` | `exchange_key` (responder recovers the session key) | per call |

### 4.1 The block ciphers run in CTR mode — you only need encrypt-block

The voice path never calls `*_decrypt_block`. `_ctr_xor` builds a counter value
per block, calls your **encrypt-block** on that counter to make a keystream
block, and XORs it into the audio. Decryption is the *same* operation (XOR is
its own inverse), so it also only calls encrypt-block. Priorities:

1. Get `aes_key_expansion` + `aes_encrypt_block` exactly right — pass the AES
   KAT. The same for DES. That alone makes encrypted voice work end to end.
2. Implement `aes_decrypt_block` / `des_decrypt_block` too (they are easy once
   encrypt works, and round-tripping a block is a good extra self-test), but the
   app does not depend on them.

Because CTR feeds your block function a counter that is already reduced
`mod 2**(8*block_size)` and handed over as exactly `block_size` big-endian bytes,
your `*_encrypt_block` will always receive a correctly-sized block — but still
validate the length, since the KAT and your own tests call it directly.

### 4.2 RSA encrypts the session key, once per call

In `exchange_key`, the responder calls `rsa_generate_keypair()` and sends the
public `(e, n)` over the control channel. The initiator calls `rsa_encrypt` on
the raw session-key bytes and sends the ciphertext (base64-wrapped in JSON); the
responder calls `rsa_decrypt` to recover the key, which `exchange_key` installs
**directly** as the session key (no stripping, no length argument) — so
`rsa_decrypt` must return the key at its exact original length. Use the sentinel
convention in §3.4: `rsa_encrypt` prepends a `0x01` byte and `rsa_decrypt`
removes it, which preserves the length and any leading zero bytes. The
modulus-size guard (`len(local_key) < modulus_bytes`) is already in
`exchange_key`, and the one extra sentinel byte stays well under it, so a single
block always suffices. Match this big-endian + sentinel convention exactly or
the two sides will disagree on the key and every voice packet will decode to
noise.

---

## 5. Self-check checklist

- [ ] AES: `aes_encrypt_block` passes the FIPS-197 vector (§1.7) — enable
      `test_aes_fips197_kat`.
- [ ] AES: optional — a random block round-trips through
      `aes_encrypt_block` → `aes_decrypt_block`.
- [ ] DES: `des_encrypt_block` passes the vector (§2.6) — enable `test_des_kat`.
- [ ] DES: optional — `des_decrypt_block` is `des_encrypt_block` with reversed
      subkeys, and round-trips a random block.
- [ ] RSA: the toy example (§3.5) traces correctly, then the 512-bit round-trip
      passes — enable `test_rsa_roundtrip`.
- [ ] `python -c "import main"` still exits 0 and the app launches.
- [ ] No crypto library anywhere in your implementation.

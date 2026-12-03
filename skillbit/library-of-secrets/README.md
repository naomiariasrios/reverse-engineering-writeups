# Library of Secrets

## Index

- [Library of Secrets](#library-of-secrets)
  - [Index](#index)
  - [1. Challenge Overview](#1-challenge-overview)
  - [2. Triage with strings](#2-triage-with-strings)
  - [3. Decompile printSecret in Ghidra](#3-decompile-printsecret-in-ghidra)
  - [4. Understand the Transformation](#4-understand-the-transformation)
  - [5. Locate the Encoded Flag](#5-locate-the-encoded-flag)
  - [6. Mistake - Decoding the Bytes As-Is](#6-mistake---decoding-the-bytes-as-is)
  - [7. Decode the Flag](#7-decode-the-flag)
  - [8. Alternative Route - Load the Library](#8-alternative-route---load-the-library)
  - [9. What I Learned](#9-what-i-learned)

## 1. Challenge Overview

**Platform:** SkillBit (Learning challenge, write-ups allowed)
**Category:** Reverse Engineering
**Tools:** `strings`, **Ghidra**, Python

For this challenge, all you get is one file: a shared library called **libsecret.so**. Somewhere inside it is a flag, and the library knows how to reveal it. My job was to figure out how.

## 2. Triage with strings

I always start with `strings`, because it's the fastest way to see what a binary is willing to tell you on its own:

```bash
strings libsecret.so
```

```text
__gmon_start__
_ITM_deregisterTMCloneTable
_ITM_registerTMCloneTable
__cxa_finalize
flag
printSecret
puts
libc.so.6
libsecret.so
GLIBC_2.2.5
GCC: (Debian 8.3.0-2) 8.3.0
test.c
...
```

Most of this is boilerplate that GCC adds to almost every binary (`__gmon_start__`, `_ITM_*`, `__cxa_finalize`, `crtstuff.c`), so I skipped past it. Two names stood out right away:

- `flag`: the name of the secret, but no actual flag text anywhere.
- `printSecret`: a function that sounded like exactly what I wanted. The only libc function it imports is `puts`, so I figured it prints something.

Why doesn't the flag show up in the `strings` output?

<details>
<summary>Answer</summary>

Because it's stored encoded. `strings` only finds runs of printable characters, so the encoded bytes don't show up. The name `flag` appears only because it's a symbol.

</details>

## 3. Decompile printSecret in Ghidra

Since `printSecret` was the obvious lead, that's where I went next. I opened **libsecret.so** in **Ghidra**, let auto-analysis run, and pulled up `printSecret` from the **Symbol Tree** (Exports):

![Ghidra decompiler view of printSecret](images/printsecret-decompiler.png)

```c
void printSecret(void)
{
  int local_c;

  for (local_c = 0; local_c < 0x19; local_c = local_c + 1) {
    flag[local_c] =
         flag[local_c] << 7 | (flag[local_c] & 2) << 5 | (flag[local_c] & 4) << 3 |
         flag[local_c] * '\x02' & 0x10U | (char)flag[local_c] >> 1 & 8U |
         (char)flag[local_c] >> 3 & 4U | (char)flag[local_c] >> 5 & 2U |
         (char)flag[local_c] >> 7 & 1U;
  }
  puts(flag);
  return;
}
```

The first thing I noticed was the loop: it runs `0x19` times, which is **25**, so the flag is 25 bytes long. Each time through, it changes one byte of `flag`, and once it's done, it hands the whole thing to `puts`.

The end of the function in the **Listing** view lines up with that:

```nasm
CMP   dword ptr [RBP + local_c], 0x18   ; keep looping while i <= 24
JLE   LAB_00101119
MOV   RAX, qword ptr [->flag]           ; flag reached through the GOT
MOV   RDI, RAX                          ; 1st argument (System V calling convention)
CALL  puts
LEAVE
RET
```

Note that because this is a shared library, the code reaches `flag` through the GOT instead of a fixed address, and `puts` gets its argument in `rdi`, the first argument register in the System V x86-64 calling convention. It was cool to see things I'd only studied show up in a real binary.

## 4. Understand the Transformation

That long expression looked scary at first, but it's really just eight small pieces joined by `|`. Each piece grabs one bit with a mask and moves it somewhere else:

| Term | Bit in | Bit out |
|---|---|---|
| `b << 7` | 0 | 7 |
| `(b & 2) << 5` | 1 | 6 |
| `(b & 4) << 3` | 2 | 5 |
| `b * 2 & 0x10` | 3 | 4 |
| `b >> 1 & 8` | 4 | 3 |
| `b >> 3 & 4` | 5 | 2 |
| `b >> 5 & 2` | 6 | 1 |
| `b >> 7 & 1` | 7 | 0 |

What does this do to each byte?

<details>
<summary>Answer</summary>

Every bit moves to its mirror position, so the function **reverses the bit order of each byte**. This is obfuscation, not encryption: there's no key involved.

</details>

## 5. Locate the Encoded Flag

Next, I double-clicked `flag` in the decompiler (you can also press `G` and enter `00104030`) to jump to where the bytes actually live:

![Ghidra listing of the first flag bytes at 0x00104030](images/flag-bytes.png)

```text
0e 4e a6 36 f6 86 26 a6 26 fa ... 00
```

Only the first 10 bytes are shown here so the flag stays redacted. The full array is 25 bytes, `[0]` through `[24]`.

Note that the last byte, `[24]`, is `00`. Reversing the bits of zero still gives you zero, so it comes out of the decoding unchanged and becomes the null terminator that tells `puts` where the string ends. That means the flag itself is 24 characters.

## 6. Mistake - Decoding the Bytes As-Is

I'll be honest: my first move was to convert the raw bytes straight to ASCII, skipping right past the code I had just read. It made no sense:

| Byte | As ASCII |
|---|---|
| `0e` | non-printable (control character) |
| `4e` | `N` |
| `a6` | not ASCII (above `0x7f`) |
| `36` | `6` |
| `f6` | not ASCII (above `0x7f`) |

About half the bytes weren't even valid ASCII, and the rest didn't spell anything. That's when I realized I needed to stop guessing and go back to `printSecret`. The whole point of that function is to change these bytes before `puts` prints them, so they were never meant to be read as-is. The answer was in the code I'd already found.

## 7. Decode the Flag

Once I understood the bit reversal, I tested it by hand on the first byte:

```text
0x0e = 00001110
reversed: 01110000 = 0x70 = 'p'
```

It worked, so I kept going to make sure it wasn't a fluke:

| Byte | Binary | Reversed | ASCII |
|---|---|---|---|
| `0e` | `00001110` | `01110000` | `p` |
| `4e` | `01001110` | `01110010` | `r` |
| `a6` | `10100110` | `01100101` | `e` |
| `36` | `00110110` | `01101100` | `l` |
| `f6` | `11110110` | `01101111` | `o` |

Letters started showing up, which was the best feeling. Doing all 24 by hand is slow, though, so here's the same thing in Python:

```python
data = bytes.fromhex("0e4ea636f68626a626fa...")  # the 24 bytes before the 00, from your copy of libsecret.so
print("".join(chr(int(f"{b:08b}"[::-1], 2)) for b in data))
```

What's the flag?

<details>
<summary>Flag</summary>

```text
preloaded_**************
```

Redacted so this write-up doesn't spoil the challenge for anyone else.

</details>

## 8. Alternative Route - Load the Library

Looking back, the first word of the flag, "preloaded", was a hint at a second way to solve this. Since **libsecret.so** is a shared library, you don't actually have to reverse the routine at all: you can load it into your own program (with `dlopen`, or with `LD_PRELOAD` into a program that calls it) and just call `printSecret()`, letting the library decode its own flag.

For an extra challenge, write a short C program that loads the library and calls `printSecret()`.

## 9. What I Learned

- `strings` is a great first filter. Separating compiler boilerplate from the real symbols pointed me straight at the function that mattered.
- An intimidating line of code is usually just a few simple pieces. Eight shift-and-mask terms turned into one idea: reverse the bits.
- Read the code that touches the data before trying to decode the data. I skipped that step at first and got garbage.
- Test an idea on one byte by hand before automating it.
- Obfuscation isn't encryption. If a program can decode something by itself, an analyst can too.

---

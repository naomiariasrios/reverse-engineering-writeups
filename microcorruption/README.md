# Microcorruption Writeups

[Microcorruption](https://microcorruption.com) is an embedded security CTF. Each level is
firmware for a smart lock running on a simulated **TI MSP430** (16-bit microcontroller),
with an in-browser debugger. The goal is to reverse engineer the firmware and unlock the
door, first in the debugger and then on the "real" lock.

**Skills shown:** MSP430 assembly, debugging (breakpoints, memory inspection),
reading firmware control flow, identifying vulnerability classes.

| Level | Weakness | Key technique |
|---|---|---|
| [New Orleans](#new-orleans) | Hardcoded password in RAM | Memory inspection |

---

## New Orleans

**Date:** Nov 27, 2026 · **Arch:** MSP430 · **Tools:** Microcorruption debugger, Lock User Manual

### Goal
Find the password that makes `check_password` return non-zero so `main` calls `unlock_door`.

### Recon: reading `main`
![main disassembly](img/new-orleans-01-main.png)

`main` calls four functions in order:
1. `create_password`, which runs **before** any user input (the first red flag)
2. `puts`, which prints the prompt
3. `get_password`, which reads up to 100 (`0x64`) bytes into a stack buffer
4. `check_password(input)`, whose return value in `r15` is tested with `tst r15` / `jnz`.
   Non-zero leads to "Access Granted!" and `unlock_door`.

My first thought on seeing `create_password` was that the password was probably being built
here, since it runs before the program even asks for input.

### Analysis

**1. `create_password` writes a fixed string to RAM.**

It moves seven byte constants (`mov.b #0x.., N(r15)`) into memory starting at `0x2400`,
then writes `0x00` at offset 7, which is a null terminator. (The last few of these
instructions are visible at the top of the `check_password` screenshot below.) Viewing the
memory dump at `0x2400` after it runs, before any input, shows the string in plain ASCII:

![memory at 0x2400](img/new-orleans-03-memory-2400.png)

**2. `check_password` compares my input to `0x2400`, one byte at a time.**
![check_password](img/new-orleans-04-check-password.png)

| Address | Instruction | Meaning |
|---|---|---|
| 44bc | `clr r14` | i = 0 |
| 44be–44c0 | `mov r15, r13` / `add r14, r13` | r13 = &input[i] |
| 44c2 | `cmp.b @r13, 0x2400(r14)` | compare input[i] with stored[i] |
| 44c6 | `jnz` | mismatch, so return 0 |
| 44c8–44cc | `inc r14` / `cmp #0x8, r14` / `jnz` | loop for 8 bytes |
| 44ce | `mov #0x1, r15` | all matched, so return 1 |

**3. Confirmed dynamically.** I set `break check_password`, entered my candidate password,
and confirmed `r15` pointed to my input on the stack (`0x439c`). I ran through
`check_password` twice. The debugger then reported that the door would have unlocked
and told me to submit the password on the real lock with `solve`.

### Solution
Password: `dlvj2gg`. Solved on the real lock.

![door unlocked](img/new-orleans-05-unlocked.png)

### Findings
- **Hardcoded secret stored in readable memory.** The password is built in RAM at a fixed
  address before any authentication, so anyone with debug access can read it. On real
  hardware, that's what an attacker gets from an exposed JTAG/SWD port or a memory dump.
- The comparison covers 8 bytes **including the null terminator**, so the input must be
  exactly 7 characters.

### Lessons learned
- To find a secret, read what the check compares **against**, not just what it reads in.
- MSP430 calling convention: `r15` carries the first argument and the return value.
- The CPU pauses at `pc = 0x0010` (the I/O trap) while it waits for input, and continues
  once the input is submitted. I wasn't sure what I was looking at until I read the Lock
  User Manual's interrupt section. Read the manual first next time.
- The disassembly view jumps to the line that matches your current command or breakpoint,
  so scrolling away just makes you lose your place.
- Next time I'd check memory right after the setup functions run, before entering any input.

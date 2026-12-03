# Security Writeups

Writeups of security challenges I've solved: reverse engineering, embedded security, and
more. Each one covers what the target does, how I analyzed it, and what the weakness was.

| Challenge | Platform | Category | Weakness | Writeup |
|---|---|---|---|---|
| New Orleans | Microcorruption | Embedded (MSP430) | Hardcoded password in RAM | [Read](microcorruption/README.md#new-orleans) |
| Library of Secrets | SkillBit | Reverse engineering (x86-64 ELF) | Flag hidden with reversible bit-reversal obfuscation | [Read](skillbit/library-of-secrets/README.md) |

More levels and platforms (picoCTF) are in progress.

Writeups are grouped by platform. Each one covers the goal, tools, recon, analysis with
screenshots, solution, and lessons learned, starting from [TEMPLATE.md](TEMPLATE.md). All
challenges are public practice platforms. No live competitions.

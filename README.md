# XNU Kernel Security Research Master Skill

A comprehensive Claude skill for Apple XNU kernel vulnerability research, exploitation techniques, and security analysis covering iOS, macOS, watchOS, and tvOS.

## Overview

This skill provides deep knowledge on:
- **XNU Architecture**: Mach, BSD, IOKit internals
- **Vulnerability Classes**: UAF, integer overflow, race conditions, type confusion
- **Exploitation Primitives**: Heap spray, fake ports, PAC bypass
- **Major Exploit Chains**: Operation Triangulation, FORCEDENTRY, DarkSword, checkm8
- **Tools & Methodology**: IDA Pro, Ghidra, LLDB, syzkaller, binary diffing
- **Mitigations**: PAC, PPL, SPTM, TXM, kalloc_type

## Files

| File | Description | Lines |
|------|-------------|-------|
| `SKILL.md` | Core skill with XNU fundamentals and CVE reference | ~700 |
| `ADVANCED.md` | Low-level OS theory, CPU exploitation, formal methods | ~700 |
| `TOOLS.md` | Practical tools, scripts, and methodology | ~740 |

## Data Sources

Research compiled from 100+ sources including:
- Google Project Zero publications
- Apple Security Research blog
- Kaspersky GReAT (Operation Triangulation)
- Citizen Lab / Amnesty International
- USENIX Security, NDSS, ACM CCS papers
- Black Hat / DEF CON presentations
- Independent researchers (Siguza, Brandon Azad, Ian Beer)

## Coverage

### Vulnerability Categories
- Use-After-Free (UAF)
- Integer Overflow/Underflow
- Race Conditions / TOCTOU
- Type Confusion
- Mach IPC / MIG bugs
- IOKit driver vulnerabilities
- Copy-on-Write bugs

### Critical CVEs Documented
| CVE | Type | Impact |
|-----|------|--------|
| CVE-2023-32434 | Integer overflow | Operation Triangulation |
| CVE-2021-30860 | JBIG2 overflow | FORCEDENTRY |
| CVE-2019-6225 | MIG ref counting | voucher_swap |
| CVE-2019-8900 | BootROM UAF | checkm8 |
| CVE-2025-43510/20 | COW + Race | DarkSword |
| + 150 more... | | |

### Tools Documented
- IDA Pro (plugins, scripts)
- Ghidra (XNU configuration)
- LLDB (kernel debugging)
- BinDiff / Diaphora
- Syzkaller / SockFuzzer
- DTrace / Frida

## Usage

### As Claude Skill
Place in `~/.claude/skills/xnu-kernel-security-master/` and the skill activates when asking about:
- iOS/macOS kernel vulnerabilities
- XNU exploitation techniques
- Jailbreak/CVE analysis
- Kernel reverse engineering

### Direct Invocation
```
/xnu-kernel-security-master
```

## Topics Covered

### Low-Level Theory
- ARM64 architecture (exception levels, PAC)
- Speculative execution attacks (Spectre/Meltdown)
- Cache timing side channels
- Memory allocator exploitation
- Heap metadata corruption
- Control flow integrity bypasses

### Hardware Security
- DMA attacks / IOMMU bypass
- Rowhammer exploitation
- Secure Enclave / TrustZone
- BootROM vulnerabilities

### Formal Methods
- Symbolic execution (angr, KLEE)
- Model checking
- Static analysis (CodeQL)

## Disclaimer

This skill is for **security research and educational purposes only**. The vulnerabilities documented have been responsibly disclosed and patched. Always follow responsible disclosure practices.

## License

MIT License

## Author

Compiled from public security research by Claude.

---

*Last updated: December 2026*

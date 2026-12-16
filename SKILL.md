# XNU Kernel Security Research Master Skill

## Overview

This is a comprehensive skill for Apple XNU kernel vulnerability research, exploitation techniques, and security analysis. It covers iOS, macOS, watchOS, and tvOS kernel security from low-level CPU architecture to high-level attack chains.

## Activation Triggers

Activate this skill when the user:
- Asks about iOS/macOS kernel vulnerabilities or exploitation
- Wants to analyze XNU kernel security
- Needs help with kernel exploit development
- Asks about jailbreak techniques or CVE analysis
- Wants to reverse engineer Apple kernels
- Asks about Mach IPC, IOKit, or XNU internals
- Needs help with Ghidra/IDA kernel analysis
- Asks about PAC, PPL, SPTM, TXM bypasses

---

## Part 1: XNU Architecture Fundamentals

### 1.1 XNU Kernel Structure

XNU is a hybrid kernel combining:
- **Mach microkernel**: Tasks, threads, ports, IPC, virtual memory
- **BSD layer**: POSIX syscalls, networking, filesystems, processes
- **I/O Kit**: Object-oriented driver framework (C++ based)
- **Platform Expert**: Hardware abstraction

```
User Space
    │
    ├── BSD syscalls (read, write, fork, etc.)
    ├── Mach traps (mach_msg, task_for_pid, etc.)
    └── IOKit user clients (IOConnectCallMethod)
    │
────────────────────────────────────────────────
    │
Kernel Space (XNU)
    │
    ├── BSD Layer (bsd/)
    │   ├── struct proc (process descriptor)
    │   ├── struct ucred (credentials)
    │   └── VFS, networking, signals
    │
    ├── Mach Layer (osfmk/)
    │   ├── task (address space, ports)
    │   ├── thread (execution context)
    │   ├── ipc_port (Mach port object)
    │   └── vm_map (virtual memory)
    │
    └── IOKit Layer (iokit/)
        ├── IOService (driver base class)
        ├── IOUserClient (user-kernel interface)
        └── IOKit registry
```

### 1.2 Key Data Structures for Exploitation

| Structure | Location | Purpose | Exploitation Target |
|-----------|----------|---------|---------------------|
| `struct proc` | `bsd/sys/proc.h` | Process descriptor | Credential pointer |
| `struct ucred` | `bsd/sys/ucred.h` | User credentials | UID/GID, entitlements |
| `task_t` | `osfmk/kern/task.h` | Mach task | bsd_info, port space |
| `ipc_port` | `osfmk/ipc/ipc_port.h` | Mach port object | Fake port forging |
| `ipc_voucher` | `osfmk/ipc/ipc_voucher.h` | Voucher object | Reference counting |
| `vm_map` | `osfmk/vm/vm_map.h` | Virtual memory map | Memory mapping |
| `IOUserClient` | `iokit/IOKit/IOUserClient.h` | Driver interface | External methods |

### 1.3 Memory Allocators

**Zone Allocator (zalloc)**
- Primary kernel memory allocator
- Objects grouped by size class
- Uses per-zone freelists
- Modern: zone_require() validates zone membership

**kalloc**
- General-purpose allocator built on zones
- Size-bucketed (kalloc.16, kalloc.32, kalloc.48, etc.)
- Modern: kalloc_type for type-based isolation

```c
// Zone allocation flow
zalloc(zone) → zone_alloc_internal() → 
    if (freelist not empty) → pop from freelist
    else → allocate new page, carve into elements
```

---

## Part 2: Vulnerability Classes

### 2.1 Use-After-Free (UAF)

**Definition**: Accessing memory after it has been freed

**XNU-Specific Patterns**:
- MIG reference counting errors (voucher_swap, CVE-2019-6225)
- Socket/PCB lifecycle bugs (SockPuppet, CVE-2019-8605)
- IOKit object lifecycle issues
- Port over-release via race conditions

**Exploitation Chain**:
```
1. Trigger free of target object
2. Spray controlled data to reclaim freed slot:
   - ipc_kmsg messages
   - pipe buffers
   - IOSurface properties
   - out-of-line Mach ports
3. Dangling pointer now points to attacker data
4. Trigger use → type confusion or controlled call
5. Build read/write primitive
```

**Key CVEs**:
- CVE-2019-6225 (voucher_swap): MIG reference counting
- CVE-2019-8605 (SockPuppet): in6_pcbdetach UAF
- CVE-2016-7644: Mach port over-release race
- CVE-2023-41974: XNU kernel UAF

### 2.2 Integer Overflow

**Definition**: Arithmetic wrap-around bypassing size checks

**Common Patterns**:
- Size calculation in memory mapping (CVE-2023-32434)
- Buffer allocation arithmetic
- Length field manipulation in network protocols

**Operation Triangulation Example (CVE-2023-32434)**:
```
1. mach_make_memory_entry_64() with huge size
2. Integer overflow in boundary check
3. Create memory entry larger than device memory
4. Map arbitrary physical addresses
5. Bypass PPL/KTRR via hardware MMIO
```

**Key CVEs**:
- CVE-2023-32434: vm_map integer overflow (Triangulation)
- CVE-2018-4407: ICMP mbuf negative overflow
- CVE-2021-30860: JBIG2 parser overflow (FORCEDENTRY)

### 2.3 Race Conditions / TOCTOU

**Definition**: Time-of-check to time-of-use bugs

**Double-Fetch Pattern**:
```
1. Kernel reads user data, validates it
2. Kernel reads same data again without re-validation
3. Attacker thread modifies data between reads
4. Second read gets malicious data that passed check
```

**Techniques to Widen Race Window**:
- Inter-processor interrupts (IPIs)
- CPU affinity manipulation
- Timing via scheduler contention

**Key CVEs**:
- CVE-2021-1782: Kernel race condition
- CVE-2025-31219: vm_map race (CVSS 8.8)
- CVE-2025-43520: VFS race (DarkSword)

### 2.4 Type Confusion

**Definition**: Treating object of one type as another

**XNU Patterns**:
- MIG argument confusion
- Zone cross-allocation (freed object replaced with different type)
- ipc_port object confusion

**Exploitation**:
```
1. UAF or OOB to corrupt type field
2. Allocate different object type in same slot
3. Access via original pointer interprets new layout
4. Pointer in new object overlaps attacker-controlled data
```

### 2.5 Mach IPC / MIG Vulnerabilities

**MIG (Mach Interface Generator)**:
- Auto-generates kernel IPC stubs
- Complex ownership/lifetime semantics
- Reference counting errors common

**Classic Bugs**:
- Over-release (extra reference drop)
- Under-release (reference leak → use-after-free setup)
- Port replacement attacks

**Exploitation via Fake Ports**:
```c
// Classic fake kernel task port technique
1. Corrupt ipc_port structure in kernel memory
2. Set ip_kobject to point to fake task
3. Fake task's bsd_info points to controlled data
4. Call mach_vm_read/mach_vm_write through fake port
5. Arbitrary kernel read/write achieved
```

### 2.6 IOKit Driver Vulnerabilities

**Attack Surface**:
- IOConnectCallMethod() from user space
- External method handlers in drivers
- Serialized object handling

**Common Bug Classes**:
- Unchecked scalar inputs
- OOB in struct input handling
- Race conditions in async operations
- Reference counting in user clients

**Key CVEs**:
- CVE-2022-32947: AGX GPU kernel compromise
- CVE-2017-13861: IOSurface (multiple jailbreaks)
- CVE-2016-4654: IOMobileFrameBuffer heap overflow

---

## Part 3: Exploitation Primitives

### 3.1 Achieving Arbitrary Read

**Method 1: pid_for_task() with fake task**
```c
// 32-bit read primitive
struct fake_task {
    char padding[BSDINFO_OFFSET];
    void* bsd_info;  // points to (target - offsetof(proc, p_pid))
};
pid_for_task(fake_task_port, &pid);
// pid now contains 4 bytes from target address
```

**Method 2: OOL descriptor leak**
```c
// Spray OOL port descriptors
// Freed object reclaimed by descriptor array
// Read back kernel pointers from descriptors
```

### 3.2 Achieving Arbitrary Write

**Method 1: mach_vm_write() with kernel task port**
```c
mach_vm_write(kernel_task_port, target_addr, data, size);
```

**Method 2: Corrupting kernel object fields**
```c
// Overwrite pointer field in kernel object
// Object's methods then use attacker-controlled address
```

### 3.3 Heap Feng Shui / Zone Grooming

**Goal**: Place victim object adjacent to attacker-controlled objects

**Techniques**:
```
1. Spray objects to fill target zone completely
2. Free specific objects to create holes
3. Trigger vulnerability to allocate into hole
4. Victim object now neighbors attacker objects
```

**Spray Primitives**:
| Primitive | Zone | Control |
|-----------|------|---------|
| OOL ports | kalloc.* | Port array content |
| ipc_kmsg | ipc.kmsg | Message data |
| pipe buffers | kalloc.* | Arbitrary data |
| IOSurface props | kalloc.* | Property values |

### 3.4 KASLR Bypass Techniques

| Era | Technique | Method |
|-----|-----------|--------|
| Pre-iOS 9 | mach_port_kobject() | Direct kernel pointer leak |
| iOS 9-10 | OSNumber serialization | Pointers in plist output |
| iOS 11-12 | OOL port statistics | Most common pointer = known object |
| Modern | Side channels | Cache/TLB timing |
| PPL bypass | Hardware registers | Physical kernel address |

### 3.5 PAC (Pointer Authentication) Bypass

**Techniques**:
1. **Signature forging**: With kernel R/W, forge PAC using known keys
2. **JOP chains**: Jump-oriented programming without corrupting signed pointers
3. **Gadget hunting**: Find specific instruction sequences (Predator method)
4. **Speculative execution**: PACMAN-style attacks

**Key CVEs**:
- CVE-2024-27834: PAC bypass actively exploited
- CVE-2023-32424: Apple silicon M1/M2 bypass

---

## Part 4: Apple Security Mitigations

### 4.1 Mitigation Timeline

| Year | Mitigation | Description |
|------|------------|-------------|
| 2015 | KPP | Kernel Patch Protection |
| A10 | KTRR | Kernel Text Read-only Region (hardware) |
| 2017 | Task port hardening | Block userspace kernel task port access |
| A12 | PAC | Pointer Authentication Codes (arm64e) |
| 2019 | PPL | Page Protection Layer (kernel-within-kernel) |
| 2020 | zone_require() | Zone membership validation |
| 2020 | BlastDoor | Sandboxed iMessage parsing |
| 2021 | os_refcnt | Hardened reference counting |
| 2022 | kalloc_type | Type-based heap isolation |
| A15/M2 | SPTM | Secure Page Table Monitor (replaces PPL) |
| A15/M2 | TXM | Trusted Execution Monitor |
| iOS 17+ | Exclaves | Further kernel compartmentalization |

### 4.2 SPTM/TXM Architecture

```
┌─────────────────────────────────────────┐
│              User Space                 │
├─────────────────────────────────────────┤
│           XNU Kernel (EL1)              │
├─────────────────────────────────────────┤
│    TXM - Trusted Execution Monitor      │
│    (Code signing, entitlements)         │
├─────────────────────────────────────────┤
│    SPTM - Secure Page Table Monitor     │
│    (Page table protection, GL2)         │
└─────────────────────────────────────────┘
```

**Key Properties**:
- SPTM runs at higher privilege than kernel
- TXM compromise doesn't auto-grant SPTM bypass
- Both enforce signed code execution

---

## Part 5: Major Exploit Chains

### 5.1 Operation Triangulation (2023)

**CVEs**: 2023-41990, 2023-32434, 2023-32435, 2023-38606

**Chain**:
```
1. Zero-click iMessage attachment (invisible)
2. Font parsing vulnerability → initial execution
3. $vm JSCore debugging abuse (11K lines JS)
4. Integer overflow in vm_map → kernel R/W
5. Hardware MMIO register manipulation → PPL/KTRR bypass
6. WebKit RCE for stealth
7. Cleanup via IMAgent
```

**Unique Aspects**:
- Used undocumented hardware features
- PAC bypass for arm64e
- Worked on iOS ≤16.2

### 5.2 FORCEDENTRY (2021)

**CVE**: 2021-30860

**Chain**:
```
1. iMessage attachment (.gif extension, actually PDF)
2. Integer overflow in JBIG2 parser (CoreGraphics)
3. JBIG2 logical operations as computation engine
4. No JavaScript - purely image-based exploitation
5. Sandbox escape (bypass BlastDoor)
6. Pegasus spyware deployment
```

### 5.3 DarkSword (2025-2026)

**CVEs**: 2025-43510, 2025-43520, 2026-20700

**Chain**:
```
1. WebKit/JSCore type confusion
2. GPU process sandbox escape
3. COW bug → arbitrary function calls (mediaplaybackd)
4. VFS race → kernel R/W
5. PAC/TPRO bypass via dyld
```

### 5.4 checkm8 (2019)

**CVE**: 2019-8900

**Affects**: A5-A11 chips (iPhone 4S - iPhone X)

**Mechanism**:
```
1. USB DFU control request starts data phase
2. Violate USB spec - leave global pointer set
3. DFU re-entry causes I/O buffer free
4. Heap feng shui via USB reset
5. Use-after-free for controlled branch
6. ROP chain disables W^X
7. Boot unsigned iBoot
```

**Unpatchable**: Burned into silicon

### 5.5 usbliter8 (2026)

**Affects**: A12/A13 chips

**Key Difference from checkm8**:
- USB DART in bypass mode (no IOMMU)
- DMA overwrites arbitrary SRAM
- A13 has no PAC in SecureROM

---

## Part 6: Research Methodology

### 6.1 Vulnerability Discovery Workflow

```
Phase 1: Target Selection
├── Review Apple security advisories
├── Analyze recent patches (binary diffing)
├── Map attack surface (syscalls, IOKit, Mach)
└── Review historical bug classes in target

Phase 2: Analysis
├── Static analysis (CodeQL, Ghidra, IDA)
├── Dynamic analysis (kernel debugging)
├── Fuzzing (syzkaller, SockFuzzer)
└── Manual code review

Phase 3: Validation
├── Build reproducible PoC
├── Verify reachability from attack context
├── Assess exploitability
└── Root cause analysis

Phase 4: Exploitation
├── Determine required primitives
├── Design heap layout / grooming
├── Build exploit chain
├── Handle mitigations (PAC, PPL, SPTM)
└── Achieve persistence if needed

Phase 5: Reporting
├── Document vulnerability details
├── Prepare PoC
├── Responsible disclosure
└── CVE assignment
```

### 6.2 Binary Diffing for Patch Analysis

**Tools**: BinDiff, Diaphora, Ghidriff

**Workflow**:
```
1. Obtain pre-patch and post-patch kernelcache
2. Extract from IPSW using pyimg4
3. Load both into IDA/Ghidra
4. Run BinDiff/Diaphora
5. Review changed functions
6. Focus on security-relevant changes:
   - New bounds checks
   - Reference counting changes
   - Lock additions
   - Input validation
7. Trace root cause
```

### 6.3 Fuzzing XNU

**SockFuzzer (Project Zero)**:
```bash
git clone https://github.com/googleprojectzero/SockFuzzer
# Converts XNU to userspace library
# Invokes syscalls and Mach messages directly
# Collects coverage via KCOV-equivalent
```

**Syzkaller**:
```bash
# Requires KCOV-enabled kernel (Linux 4.6+)
# XNU support limited
# Uses Syzlang syscall descriptions
# Mutation-based with coverage feedback
```

### 6.4 Kernel Debugging Setup

**Option 1: Darwin-VM (QEMU)**
```bash
git clone https://github.com/jprx/darwin-vm
# Supports SPTM-based iOS/macOS
# Boot development kernel from KDK
# Attach LLDB to gdb-remote
```

**Option 2: Physical Device**
```bash
# Download Kernel Debug Kit
# Set boot-args: debug=0x144 kdp_match_name=en0
# Build XNU with DEVELOPMENT=1
# LLDB source-map to XNU checkout
```

**Option 3: KTRW (iOS 12, A11)**
```bash
git clone https://github.com/googleprojectzero/ktrw
# Bypasses KTRR
# Loads GDB stub kext
# USB debugging with LLDB
```

---

## Part 7: Tools Reference

### 7.1 Reverse Engineering

| Tool | Purpose | XNU Support |
|------|---------|-------------|
| IDA Pro | Disassembly, decompilation | Excellent |
| Ghidra | Free disassembly | Good (use ghidra_kernelcache) |
| Binary Ninja | Modern disassembler | Good |
| Hopper | macOS-focused | Good |

### 7.2 Ghidra for XNU

**Setup**:
```
1. Language: AARCH64:LE:64:AppleSilicon
2. Install ghidra_kernelcache plugin
3. Load XNU function signatures
4. Enable auto-analysis
```

**Useful Scripts**:
- `find_dangerous_functions.py` - Flag risky calls
- Syscall table recovery
- IOKit vtable analysis

### 7.3 IDA Pro for XNU

**Plugins**:
- **Driver Buddy Revolutions**: Windows kernel driver triage
- **VulFi**: Cross-reference risky functions
- **IDA Sploiter**: ROP gadget search
- **ida_kernelcache**: iOS kernel metadata

### 7.4 Dynamic Analysis

| Tool | Purpose |
|------|---------|
| LLDB | Apple's debugger |
| XNU lldbmacros | Kernel-aware commands |
| dtrace | Dynamic tracing |
| frida | Runtime instrumentation |

---

## Part 8: CVE Quick Reference

### Critical XNU CVEs (2016-2026)

| CVE | Year | Type | Impact | Used By |
|-----|------|------|--------|---------|
| CVE-2016-4655/4656/4657 | 2016 | Info leak + Memory corruption | Kernel exec | Pegasus |
| CVE-2017-13861 | 2017 | IOSurface bug | Kernel R/W | Multiple jailbreaks |
| CVE-2019-6225 | 2019 | MIG reference counting | Kernel R/W | voucher_swap |
| CVE-2019-8605 | 2019 | Socket UAF | Kernel R/W | SockPuppet/unc0ver |
| CVE-2019-8900 | 2019 | BootROM UAF | Full chain | checkm8 |
| CVE-2020-27950 | 2020 | Mach message disclosure | Info leak | ITW chain |
| CVE-2021-1782 | 2021 | Race condition | Kernel exec | unc0ver |
| CVE-2021-30860 | 2021 | JBIG2 integer overflow | RCE | FORCEDENTRY |
| CVE-2023-32434 | 2023 | vm_map integer overflow | Kernel R/W | Triangulation |
| CVE-2023-38606 | 2023 | Hardware MMIO | PPL bypass | Triangulation |
| CVE-2025-24201 | 2025 | XNU flaw | Kernel exec | ITW |
| CVE-2025-43510/43520 | 2025 | COW + VFS race | Full chain | DarkSword |

---

## Part 9: Advanced Topics

### 9.1 Speculative Execution Attacks

**Spectre-type**: Branch/data misprediction
**Meltdown-type**: Transient execution after fault

**ARM64 Considerations**:
- Some variants affect Apple silicon
- Timer-less attacks possible (S2C on M1)
- Cache side channels for KASLR defeat

### 9.2 Rowhammer in Kernel Context

**PTE Attacks**:
```
1. Bit flip in page table entry
2. Change user/supervisor bit → SMEP bypass
3. Or change frame number → map other memory
```

**Key Papers**:
- Original PTE attack (2015)
- GbHammer (global bit flipping)
- Thunderhammer (via PCIe/Thunderbolt)

### 9.3 TrustZone / Secure Enclave

**SEP Architecture**:
- Independent subsystem on Apple SoCs (A7+)
- Protects keys even with AP compromise
- Limited public vulnerability research

**Known Attacks**:
- Team Pangu MOSEC 2020 (requires checkm8)
- usbliter8 opens wider SEP attack surface

### 9.4 Data-Only Attacks

**Credential Modification**:
```c
// Classic technique
1. Find current process's struct proc
2. Locate ucred pointer
3. Overwrite to point at launchd's ucred
4. Process now has root privileges
```

**Modern Hardening**:
- ucred in ZC_READONLY zone (iOS 15+)
- proc_ro structure
- Requires specific write gadgets

---

## Part 10: Resources

### Primary Sources

**Apple**:
- https://security.apple.com/blog/
- https://github.com/apple-oss-distributions/xnu
- Apple Security Advisories

**Google Project Zero**:
- https://projectzero.google
- https://github.com/googleprojectzero

**Academic**:
- USENIX Security proceedings
- NDSS proceedings
- ACM CCS proceedings

### Key Researchers

- **Ian Beer** (Project Zero): voucher_swap, AWDL, kernel survey
- **Brandon Azad** (Project Zero): PPL, PAC, x18-leak
- **Siguza**: IOHIDeous, tachy0n, KTRR analysis
- **Luca Todesco**: Yalu, El Capitan attacks

### Learning Resources

- *OS Internals (Jonathan Levin) - Volume II/III
- Siguza's ios-resources: https://github.com/Siguza/ios-resources
- papers.put.as iOS archive
- Black Hat/DEF CON archives

---

## Usage Guidelines

When using this skill:

1. **Confirm scope** before providing exploitation details
2. **Emphasize responsible disclosure** for new findings
3. **Verify CVE details** against Apple advisories
4. **Note version specifics** - techniques vary by iOS/macOS version
5. **Consider mitigations** - modern iOS has many layers
6. **Recommend defensive measures** when appropriate

This skill is for **security research and education only**.

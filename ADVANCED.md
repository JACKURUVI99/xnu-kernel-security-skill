# Advanced OS Security & Exploitation Theory

## Supplementary Reference for XNU Kernel Security Research

---

## Part 1: CPU Architecture Exploitation

### 1.1 ARM64 Architecture Fundamentals

**Exception Levels**:
```
EL3 - Secure Monitor (highest privilege)
EL2 - Hypervisor
EL1 - Kernel (XNU runs here)
EL0 - User space
```

**Security-Relevant Registers**:
| Register | Purpose |
|----------|---------|
| SCTLR_EL1 | System control (MMU, caches) |
| TCR_EL1 | Translation control |
| TTBR0/1_EL1 | Translation table base |
| VBAR_EL1 | Vector base address |
| DAIF | Interrupt masks |

### 1.2 Speculative Execution Attacks

**Spectre Variants**:
- **V1 (Bounds Check Bypass)**: Speculative array access
- **V2 (Branch Target Injection)**: Poison branch predictor
- **V4 (Speculative Store Bypass)**: Store-to-load forwarding

**Meltdown Variants**:
- Original: Read kernel memory from user space
- Foreshadow: Attack SGX enclaves
- Fallout: MDS on store buffers

**ARM64 Mitigations**:
- SSBS (Speculative Store Bypass Safe)
- CSV2 (Cache Speculation Variant 2)
- Kernel page table isolation

### 1.3 Cache Timing Attacks

**Prime+Probe**:
```
1. Fill cache set with attacker data (Prime)
2. Victim executes, evicts some attacker lines
3. Time access to attacker data (Probe)
4. Slow access = victim used that cache set
```

**Flush+Reload**:
```
1. Flush shared memory line (clflush)
2. Victim executes
3. Reload and time the shared line
4. Fast = victim accessed it
```

**Timer-less Attacks (Apple M1)**:
- S2C: Use load-linked/store-conditional
- Store-conditional fails when line evicted
- No timing measurement needed

### 1.4 Pointer Authentication (PAC)

**Mechanism**:
```
Pointer = Address | PAC | Metadata
         (bottom)  (top bits)

PAC = AES(Key, Address || Context || Salt)
```

**Key Types**:
- IA/IB: Instruction pointers
- DA/DB: Data pointers
- GA: Generic authentication

**Bypass Techniques**:
1. Forge signatures with kernel R/W
2. Find signing/auth gadgets
3. JOP chains avoiding signed pointers
4. Speculative execution (PACMAN)

---

## Part 2: Memory Exploitation Theory

### 2.1 Heap Exploitation Mathematics

**Chunk Metadata Layout (glibc ptmalloc)**:
```
┌─────────────────────────────┐
│ prev_size (if prev free)    │
├─────────────────────────────┤
│ size | A | M | P            │  ← Header
├─────────────────────────────┤
│ fd (forward pointer)        │  ← Only when free
├─────────────────────────────┤
│ bk (backward pointer)       │  ← Only when free
├─────────────────────────────┤
│ user data...                │
└─────────────────────────────┘

A = NON_MAIN_ARENA
M = IS_MMAPPED
P = PREV_INUSE
```

**Unsafe Unlink Attack**:
```c
// Classic (pre-hardening)
// If we control fd and bk of a free chunk:
unlink(P) {
    FD = P->fd;
    BK = P->bk;
    FD->bk = BK;  // Write BK to FD+offset
    BK->fd = FD;  // Write FD to BK+offset
}
// Set fd = target - offset_bk
// Set bk = value_to_write
// Results in arbitrary write
```

**tcache Poisoning**:
```c
// tcache is singly-linked, no checks
// Corrupt tcache_entry->next
// Next allocation returns attacker address
```

### 2.2 Integer Arithmetic Vulnerabilities

**Overflow Types**:
```c
// Unsigned wraparound (defined behavior)
uint32_t a = 0xFFFFFFFF;
a + 1;  // = 0

// Signed overflow (undefined in C!)
int32_t b = INT_MAX;
b + 1;  // UB - compiler may optimize away checks

// Width truncation
uint64_t size64 = user_input;
uint32_t size32 = (uint32_t)size64;  // High bits lost

// Sign extension
int8_t len = -1;
size_t alloc = len;  // = 0xFFFFFFFFFFFFFFFF on 64-bit
```

**Exploitation Pattern**:
```c
// Classic vulnerable pattern
size_t total = count * element_size;  // Can overflow
char* buf = malloc(total);            // Small allocation
for (i = 0; i < count; i++)
    memcpy(buf + i*element_size, src, element_size);  // Heap overflow
```

### 2.3 Type Confusion Theory

**Object Layout Exploitation**:
```
Object A (expected):        Object B (actual):
┌─────────────────┐        ┌─────────────────┐
│ vtable pointer  │        │ attacker data   │ ← Interpreted as vtable
├─────────────────┤        ├─────────────────┤
│ size field      │        │ attacker data   │ ← Interpreted as size
├─────────────────┤        ├─────────────────┤
│ data pointer    │        │ attacker addr   │ ← Interpreted as pointer
└─────────────────┘        └─────────────────┘
```

**Triggering Conditions**:
1. UAF + different type allocation
2. OOB write corrupting type field
3. Improper casting
4. Deserialization bugs

### 2.4 Race Condition Exploitation

**Double-Fetch Model**:
```
Kernel                          Attacker Thread
──────                          ───────────────
1. read user_data[0] → valid
2. validate(user_data[0])
   │
   │                            modify user_data[0]
   │
3. read user_data[0] → malicious
4. use(user_data[0])  // Uses unchecked data
```

**Widening Race Windows**:
- **IPI flooding**: Send inter-processor interrupts
- **Scheduler manipulation**: Pin threads to CPUs
- **Memory pressure**: Force page faults
- **Contention**: Create lock contention

---

## Part 3: Kernel-Specific Exploitation

### 3.1 Page Table Manipulation

**PTE Structure (ARM64)**:
```
Bits 63-48: Ignored (used by kernel)
Bits 47-12: Physical page frame number
Bit 11:     nG (not Global)
Bit 10:     AF (Access Flag)
Bit 9-8:    SH (Shareability)
Bit 7-6:    AP (Access Permissions)
Bit 5:      NS (Non-Secure)
Bit 4-2:    AttrIndx (Memory attributes)
Bit 1:      Block/Table
Bit 0:      Valid
```

**Exploitation Techniques**:
1. **SMEP/SMAP bypass**: Flip AP bits
2. **Arbitrary mapping**: Change PFN
3. **Code execution**: Map user page as kernel executable

**Dirty Pagetable Attack**:
```
1. Free page used as page table
2. Reallocate as user data
3. Write controlled PTEs
4. Map kernel memory into user space
```

### 3.2 Credential Manipulation

**Linux cred Structure**:
```c
struct cred {
    atomic_t usage;
    kuid_t uid, euid, suid, fsuid;
    kgid_t gid, egid, sgid, fsgid;
    struct group_info *group_info;
    kernel_cap_t cap_inheritable;
    kernel_cap_t cap_permitted;
    kernel_cap_t cap_effective;
    // ...
};
```

**XNU ucred Structure**:
```c
struct ucred {
    int32_t cr_ref;
    uid_t cr_uid;
    uid_t cr_ruid;
    uid_t cr_svuid;
    gid_t cr_gid;
    gid_t cr_rgid;
    gid_t cr_svgid;
    // MAC label, audit info, etc.
};
```

**Attack Patterns**:
- Overwrite uid/euid to 0
- Point cred pointer to init_cred
- DirtyCred: swap creds between processes

### 3.3 Function Pointer Hijacking

**Common Targets**:
```
Kernel:
- file_operations vtable
- seq_operations vtable
- Interrupt handlers
- Timer callbacks

XNU:
- IOUserClient external methods
- Mach port kobject handlers
- Sysctl handlers
```

**ops Structure Pattern**:
```c
struct file_operations {
    struct module *owner;
    loff_t (*llseek)(struct file *, loff_t, int);
    ssize_t (*read)(struct file *, char __user *, size_t, loff_t *);
    ssize_t (*write)(struct file *, const char __user *, size_t, loff_t *);
    // ...
};
// Corrupt ops pointer or ops contents
```

### 3.4 Zone/Slab Allocator Exploitation

**XNU Zone Allocator**:
```
Zone: collection of fixed-size elements
├── Active magazine (per-CPU)
├── Depot magazines
└── Zone pages

Allocation: magazine → depot → new page
Free: return to magazine → depot when full
```

**Cross-Zone Attacks**:
```
1. Free object in zone A
2. Zone A releases page to allocator
3. Zone B claims same page
4. Dangling pointer in zone A hits zone B object
5. Type confusion between unrelated types
```

**Mitigations**:
- zone_require(): Validate zone membership
- kalloc_type: Type-based isolation
- Randomized freelists
- Guard pages

---

## Part 4: Control Flow Integrity

### 4.1 CFI Concepts

**Forward-Edge CFI**: Indirect calls/jumps
**Backward-Edge CFI**: Returns (shadow stacks)

**Granularity Levels**:
- **Coarse-grained**: Type signature matching
- **Fine-grained**: Per-call-site valid targets
- **Ideal**: Exact call graph enforcement

### 4.2 CFI Bypass Techniques

**Control-Flow Bending**:
```
If CFG edge A→B→C is valid
And edge A→D→C is also valid
Attacker can reach D when B was intended
```

**Data-Only Attacks**:
```
No control flow corruption
Modify non-control data:
- Credentials
- File paths
- Configuration flags
- Size/length fields
```

**Gadget Chains Under CFI**:
```
Find valid edges that chain together
Each transition is legitimate
Combined effect is malicious
```

### 4.3 Shadow Stack Attacks

**Bypass Techniques**:
1. Find writable shadow stack (misconfiguration)
2. Use non-call/ret control flow (longjmp)
3. Corrupt shadow stack pointer
4. Signal handler manipulation

---

## Part 5: Side Channels

### 5.1 Microarchitectural Leakage

**Timing Channels**:
- Cache access timing
- TLB timing
- Branch predictor state
- Memory bus contention

**Power/EM Channels**:
- Differential power analysis
- Electromagnetic emanations
- Acoustic analysis

### 5.2 Covert Channels in Kernel

**Examples**:
```
- /proc filesystem timing
- Scheduler timing
- Network timing
- Memory allocation timing
```

### 5.3 KASLR Defeat

**Techniques**:
| Method | Reliability | Requirements |
|--------|-------------|--------------|
| Info leak vulnerability | High | Specific bug |
| Timing side channel | Medium | Measurement capability |
| Hardware perf counters | Medium | Access to PMCs |
| Speculative execution | Variable | Vulnerable CPU |

---

## Part 6: Formal Methods in Security

### 6.1 Symbolic Execution

**Concept**:
```
Instead of concrete values, use symbols
Track constraints on symbols
At branch: fork state, add constraint
When sink reached: solve constraints for input
```

**Tools**:
- **KLEE**: LLVM-based, strong for C
- **angr**: Binary-level, Python
- **Triton**: Dynamic symbolic execution

**Kernel Applications**:
- FUZE: UAF exploit generation
- Path exploration from crash to sink

### 6.2 Model Checking

**Approach**:
```
Define state space
Define properties to verify
Exhaustively check all reachable states
```

**HeapHopper**:
```
Model heap allocator semantics
Check if corruption leads to primitives
Automatically found tcache weaknesses
```

### 6.3 Static Analysis

**Techniques**:
- Control flow analysis
- Data flow analysis
- Taint tracking
- Abstract interpretation

**Tools for Kernels**:
- CodeQL
- Coccinelle (Linux-specific)
- Sparse
- LLVM sanitizers (KASAN, KMSAN)

---

## Part 7: Hardware Security

### 7.1 DMA Attacks

**Threat Model**:
```
Malicious peripheral with DMA access
Can read/write physical memory
Bypass CPU protections
```

**Mitigations**:
- IOMMU (VT-d, AMD-Vi, ARM SMMU)
- Kernel DMA Protection
- Device authentication

**Bypass Techniques**:
- Race IOMMU setup at boot
- ATS (Address Translation Services) abuse
- IOMMU misconfiguration

### 7.2 Rowhammer

**Mechanism**:
```
Rapidly access DRAM row
Adjacent rows lose charge (bit flips)
Flip bits in victim data
```

**Exploitation**:
- PTE corruption → arbitrary mapping
- Opcode flipping → code modification
- Credential modification

**Variants**:
- Double-sided hammering
- One-location hammering
- Throttled hammering
- TRRespass (bypass TRR)

### 7.3 Cold Boot Attacks

**Concept**:
```
DRAM retains data briefly after power loss
Freeze chips to extend retention
Transfer to attacker system
Read encryption keys
```

**Mitigations**:
- Memory encryption (AMD SME, Intel TME)
- Secure boot with measured launch
- Memory scrubbing

---

## Part 8: Fuzzing Theory

### 8.1 Coverage-Guided Fuzzing

**Core Loop**:
```
1. Select seed input
2. Mutate input
3. Execute target with input
4. Collect coverage feedback
5. If new coverage: add to corpus
6. Repeat
```

**Coverage Metrics**:
- Edge coverage (AFL)
- Basic block coverage
- Path coverage
- Context-sensitive coverage

### 8.2 Kernel Fuzzing Challenges

**Challenges**:
- State accumulation between inputs
- Crash recovery
- Coverage collection overhead
- Syscall dependencies

**Solutions**:
- VM/container isolation
- Checkpoint/restore
- In-kernel coverage (KCOV)
- Syscall templates (syzlang)

### 8.3 Syzkaller Internals

**Components**:
```
syz-manager: Orchestration, corpus, reproduction
syz-fuzzer: Mutation, minimization
syz-executor: Syscall execution in VM
```

**Syzlang**:
```
# Syscall description
open(file filename, flags flags[open_flags], mode mode) fd
read(fd fd, buf buffer[out], count len[buf])

# Type system for dependencies
resource fd[int32]
```

---

## Part 9: Reverse Engineering Methodology

### 9.1 Binary Analysis Workflow

```
1. Identify binary format (Mach-O, ELF, PE)
2. Load into disassembler
3. Identify entry points, exports
4. Recover function boundaries
5. Apply signatures (FLIRT, function ID)
6. Identify structures and vtables
7. Cross-reference strings
8. Analyze interesting functions
```

### 9.2 Kernelcache Analysis

**iOS Kernelcache**:
```
1. Download IPSW
2. Extract kernelcache (ipsw tool)
3. Decompress (lzfse, lzss)
4. Split kexts (joker, jtool2)
5. Load into IDA/Ghidra
6. Apply KDK symbols if available
```

**Version Diffing**:
```
1. Obtain two kernelcache versions
2. Load both into disassembler
3. Run BinDiff/Diaphora
4. Focus on changed functions
5. Identify security patches
6. Reverse root cause
```

### 9.3 Dynamic Analysis

**Kernel Debugging**:
```
lldb -s /path/to/lldbmacros

(lldb) kdp-remote <target>
(lldb) showallkexts
(lldb) showallzones
(lldb) showtask <task>
(lldb) showproc <proc>
```

**DTrace**:
```
# Trace all syscalls
dtrace -n 'syscall:::entry { @[probefunc] = count(); }'

# Trace specific function
dtrace -n 'fbt::specific_function:entry { stack(); }'
```

---

## Part 10: Exploitation Automation

### 10.1 Automatic Exploit Generation

**Approaches**:
- Symbolic execution to exploitable state
- Constraint solving for exploit inputs
- Machine learning on exploit patterns

**Tools**:
- **AEG**: Automatic Exploit Generation (NDSS)
- **Rex**: angr-based exploit generation
- **FUZE**: Kernel UAF exploit generation

### 10.2 ROP Chain Generation

**angrop**:
```python
import angr
proj = angr.Project('binary')
rop = proj.analyses.ROP()
chain = rop.set_regs(rdi=0x41414141)
chain += rop.call('system')
```

**ROPgadget**:
```bash
ROPgadget --binary kernel --ropchain
```

### 10.3 Payload Generation

**Considerations**:
- Target architecture
- Available primitives (R/W/X)
- Mitigations in place
- Cleanup requirements

---

## References

### Academic Papers

1. Canella et al. "A Systematic Evaluation of Transient Execution Attacks" (USENIX 2019)
2. Wickman et al. "Preventing Use-After-Free with Fast Forward Allocation" (USENIX 2021)
3. SLAKE: Facilitating Slab Manipulation (CCS 2019)
4. HeapHopper (USENIX 2018)
5. POP and PUSH: Mach Port-Oriented Programming (NDSS 2021)

### Books

- *OS Internals (Jonathan Levin) - Volumes I, II, III
- The Art of Exploitation (Jon Erickson)
- A Guide to Kernel Exploitation (Enrico Perla)
- Practical Binary Analysis (Dennis Andriesse)

### Online Resources

- Project Zero Blog: https://projectzero.google
- Apple Security Research: https://security.apple.com/blog
- phrack.org
- papers.put.as

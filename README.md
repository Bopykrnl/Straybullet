## afd.sys — TOCTOU Race Between ProbeForWrite and RtlCopyMemory in AfdGetContext

**Submitter:** Bopykrnl  
**Product:** Windows Ancillary Function Driver (afd.sys)  
**Affected Versions:** Windows 11 25H2 / Windows 11 26H1 (Preview, build 28120.3181)  


---

## Executive Summary

A time-of-check/time-of-use (TOCTOU) vulnerability exists in `afd.sys`'s `AfdGetContext` handler (IOCTL code `0x00012043`, `AFD_GET_CONTEXT`). The handler calls `ProbeForWrite` to validate a user-supplied output buffer, then immediately calls `memcpy` on the same virtual address without re-validating or locking the underlying physical pages via MDL. A racing user-mode thread can remap the virtual address to a different physical backing between the two kernel calls.

**Write Redirect:** Remapping the output virtual address from a decoy section to an attacker-chosen target section causes the kernel's `memcpy` to write up to 64 KB of controlled data (the socket context blob, previously set by the attacker) into the target section — a section the kernel never probed.

This was **done live** under WinDbg kernel debugging on both Windows 11 25H2 and Windows 11 26H1 (Preview, build 28120.3181): a breakpoint one instruction past the `memcpy` call fired from a pure kernel call stack, and the target section was observed to contain the researcher's signature pattern (`shellcodebopykrnl\0and\0claude\0`) — written by the kernel to a page it never validated. On 26H1, PTE inspection at the ProbeForWrite and pre-memcpy breakpoints showed different backing physical frames (PFNs) for the same virtual address during the syscall, consistent with the observed remap.

---

## Affected Component

| Field | Value |
|---|---|
| Binary | `%SystemRoot%\System32\drivers\afd.sys` |
| Device | `\Device\Afd` |
| IOCTL | `0x00012043` (`AFD_GET_CONTEXT`, `METHOD_NEITHER`, Function 16) |
| Vulnerable function | `afd!AfdGetContext` (public symbol resolved through WinDbg) |
**Windows 11 25H2:**

| Field | Value |
|---|---|
| Module range | `fffff804'46ef0000 – fffff804'46fa3000` |
| AfdGetContext entry | `fffff804'46f10e50` (module offset `+0x20e50`) |
| ProbeForWrite call site | `fffff804'46f10ee3` (function offset `+0x93`) |
| memcpy call site | `fffff804'46f10ef3` (function offset `+0xa3`) |
| Post-memcpy bp site | `fffff804'46f10ef8` (function offset `+0xa8`) |
| AfdExceptionFilter | `fffff804'46f207a0` |
| UserBuffer re-read | `mov rcx, qword ptr [rsp+78h]` (stack slot holding probe_va) |
| PDB | `afd.pdb\582DC2B31D185EBE4A3FDD4F872920491\afd.pdb` |

**Windows 11 26H1 (Preview) — build 28120, UBR 3181, afd.sys 10.0.28000.3181:**

| Field | Value |
|---|---|
| Module range | `fffff801'0bc50000 – fffff801'0bd07000` (DateStamp `9b88d2a2`) |
| Build | CurrentBuild 28120, UBR 3181 (DisplayVersion: 26H1) |
| BuildLabEx | `28000.7.amd64fre.br_release_flt.260716-1702` |
| afd.sys version | `10.0.28000.3181` (FileBuildPart 28000, FilePrivatePart 3181) |
| AfdGetContext entry | `fffff801'0bc53040` |
| ProbeForWrite call site | `fffff801'0bc530d3` (function offset `+0x93`) |
| memcpy call site | `fffff801'0bc530e6` (function offset `+0xa6`) |
| Post-memcpy bp site | `fffff801'0bc530eb` (function offset `+0xab`) |
| UserBuffer re-read | `mov rcx, qword ptr [rsp+98h]` (different stack slot from 25H2) |

The absolute addresses slide per ASLR boot; the **function-relative offsets** are stable per binary. Use `lm m afd` to resolve the base at runtime, then `bp afd!AfdGetContext+0x93` etc. Note that on 26H1 the memcpy call is at `+0xa6` (not `+0xa3`), and `+0xa8` falls **inside** the 5-byte CALL encoding — setting a bp there corrupts the call target and causes a system crash (BUGCHECK 0xFC); use `+0xab` instead.

---

## Prerequisite

The attacker must first store a context blob on an AFD socket via `IOCTL_AFD_SET_CONTEXT` (`0x00012047`). This is a standard, unprivileged operation available to any user-mode process that can open `\Device\Afd` (i.e., any process that can create a socket). Without a stored context blob, `AfdGetContext` returns `STATUS_INVALID_PARAMETER` before reaching `ProbeForWrite`.

---

## Root Cause Analysis

### Dispatch Chain

```
NtDeviceIoControlFile(socket, ..., IOCTL=0x12043, UserBuffer, OutputBufferLength)
  → IRP_MJ_DEVICE_CONTROL handler
      func_code = (0x12043 >> 2) & 0x3FF = 16
  → Secondary dispatcher (AfdGetContext)
      IRP->RequestorMode passed as r8 → stored in r12b (1 = UserMode)
```

### Vulnerable Code Sequence

**Windows 11 25H2** (from live WinDbg `uf afd!AfdGetContext`):

```asm
; --- ProbeForWrite (conditional on r12b == UserMode) ---
fffff804`46f10ecf  test r12b, r12b
fffff804`46f10ed2  je   fffff804`46f10ee8          ; skip probe if KernelMode
fffff804`46f10ed4  mov  rcx, qword ptr [rsp+78h]  ; rcx = UserBuffer VA (probe_va)
fffff804`46f10ed9  mov  edx, esi                  ; edx = copy_size
fffff804`46f10edb  mov  r8d, 1                    ; alignment
fffff804`46f10ee1  mov  r10, [afd!_imp_ProbeForWrite]
fffff804`46f10ee3  call nt!ProbeForWrite           ; ← +0x93: validates PTEs for UserBuffer
                                                   ;   TOCTOU window opens here ↓

; --- NO MDL lock, NO re-probe between ProbeForWrite and memcpy ---

; --- memcpy (3 instructions later) ---
fffff804`46f10ee8  mov  r8d, esi                  ; copy_size (same)
fffff804`46f10eeb  mov  rdx, r14                  ; src = pool blob
fffff804`46f10eee  mov  rcx, qword ptr [rsp+78h]  ; rcx = UserBuffer VA (SAME VA, re-read)
fffff804`46f10ef3  call afd!memcpy                ; ← +0xa3: writes without re-checking PTEs
                                                   ;   TOCTOU window closes at +0xa8 ↑
fffff804`46f10ef8  mov  eax, dword ptr [rdi+0E8h] ; ← +0xa8: first post-copy instruction
```

**Windows 11 26H1 (Preview, build 28120.3181)** (from live WinDbg `u afd!AfdGetContext L40`):

```asm
; --- ProbeForWrite ---
fffff801`0bc530c4  mov  rcx, qword ptr [rsp+98h]   ; rcx = UserBuffer VA (probe_va)
fffff801`0bc530cc  mov  r10, [afd!_imp_ProbeForWrite]
fffff801`0bc530d3  call nt!ProbeForWrite            ; ← +0x93: same offset as 25H2
                                                    ;   TOCTOU window opens here ↓

; --- NO MDL lock ---

; --- memcpy (re-reads same [rsp+98h]) ---
fffff801`0bc530d8  mov  r8d, r14d                  ; copy_size
fffff801`0bc530db  mov  rdx, rsi                   ; src = pool blob
fffff801`0bc530de  mov  rcx, qword ptr [rsp+98h]   ; rcx = UserBuffer VA (RE-READ from stack)
fffff801`0bc530e6  call afd!memcpy                 ; ← +0xa6: writes without re-checking PTEs
fffff801`0bc530eb  mov  eax, dword ptr [rdi+0E8h]  ; ← +0xab: first post-copy instruction
```

The vulnerability is structurally identical across both builds: same `ProbeForWrite` → re-read same VA from stack → `memcpy` pattern, same absence of MDL pinning, same `__try/_except` wrapper (catches only AV, not the silent write on a committed remap).

**The race window** is the entire duration of `ProbeForWrite` plus the 3-instruction epilogue. `ProbeForWrite` on a 64 KB buffer must walk PTEs for all 16 pages (~200–800 ns), during which a racing thread on another core can call `UnmapViewOfFile(probe_va)` + `MapViewOfFileEx(sec_target, probe_va)`. A TLB shootdown occurs; `memcpy` uses updated PTEs pointing to the attacker's target section, which IS accessible — no AV, no exception, silent write to the unvalidated mapping.

## Kernel Write Redirect (TOCTOU)

### Mechanism

1. Attacker creates two named page-file-backed sections (`CreateFileMapping(INVALID_HANDLE_VALUE, ...)`):
   - **Decoy section** (`sec_decoy`): stamped with sentinel byte `0xDD`
   - **Target section** (`sec_target`): stamped with sentinel byte `0xBB`; receives the attacker's payload on a win
2. A fixed virtual address (`probe_va`) is initially mapped to the decoy section.
3. Attacker sets an AFD socket context blob containing up to 64 KB of controlled data.
4. Attacker issues `IOCTL_AFD_GET_CONTEXT` with `probe_va` as output buffer.
5. Kernel calls `ProbeForWrite(probe_va, 64KB, 1)` — validates PTEs for the decoy section (sees valid user-mode pages). ✓
6. **Racing thread** (core 0) calls `UnmapViewOfFile(probe_va)` + `MapViewOfFileEx(sec_target, probe_va)` — probe_va PTEs now point to target section.
7. Kernel re-reads `[rsp+78h]` = same `probe_va` → calls `memcpy(probe_va, blob, 64KB)` — writes the blob into the remapped target section rather than the mapping previously validated by ProbeForWrite. ✗

### TOCTOU Confirmation (Live)

The three-sentinel scheme provides unambiguous observations:

| Byte | Meaning |
|---|---|
| `probe_va[0] == 0xDD` (pre-sample) | Decoy was at probe_va when IOCTL was issued — kernel probed decoy |
| `target_view[0] != 0xBB` (post-syscall) | Target section was modified |
| Together → Observations are consistent with the kernel validating the decoy mapping and subsequently writing to the remapped target mapping|

**Kernel-side WinDbg log from confirmed hit (session3, PID 0x04d0):**

Breakpoints:
- `bp afd!AfdGetContext+0x93` — fires when kernel calls `ProbeForWrite(probe_va, ...)` → logs `[PROBE]`
- `bp afd!AfdGetContext+0xa3` — fires when kernel is about to call `memcpy(probe_va, blob, size)` → logs `[COPY]`
- `bp afd!AfdGetContext+0xa8` — fires immediately after memcpy returns; checks if `target_view[0] != 0xBB` → logs `[KERNEL WIN]`

Representative `[KERNEL WIN]` event from log:
```
[KERNEL WIN] TID=10d0 target[0]=73
 # RetAddr                : Call Site
00 fffff804`46ef3318      : afd!AfdGetContext+0xa8       ← fired here, still in kernel
01 fffff804`b251552f      : afd!AfdFastIoDeviceControl+0x1608
02 fffff804`b22e973e      : nt!IopXxxControlFile+0x22bddf  (arg[0]=0xdd = decoy sentinel)
03 fffff804`b20c1d58      : nt!NtDeviceIoControlFile+0x5e
04 00007ff8`6cb40ea4      : nt!KiSystemServiceCopyEnd+0x28
05 00007ff7`b4381fce      : [straybullet.exe syscall site]
```

`target[0] = 0x73` = `'s'` = first byte of `"shellcodebopykrnl\0and\0claude\0"`. The frame 02 argument `0xDD` is the decoy-section sentinel leaking through the call chain, corroborating that the decoy was at `probe_va` when `ProbeForWrite` ran.

The breakpoint fires at `AfdGetContext+0xa8` while execution is still in kernel context — no user-mode code can have modified `target_view` in this window. The write originated from `probe_va`; because `probe_va`'s PTE was remapped to target section's physical frame between `+0x93` and `+0xa3`, the memcpy write landed in that frame, and `target_view` (a stable alias for the same physical page) reads the blob content.

**Target section contents post-win (first 30 bytes):**
```
73 68 65 6C 6C 63 6F 64  65 62 6F 70 79 6B 72 6E
6C 00 61 6E 64 00 63 6C  61 75 64 65 00
```
= `shellcodebopykrnl\0and\0claude\0` — researcher-controlled blob, written by the kernel to a section it never probed.

### Primitive Yielded

The attacker can cause the kernel to write **up to 64 KB of attacker-controlled data** (the AFD context blob) to a **shared-memory section** the attacker also maps in user space. The kernel performs this write as a result of a legitimately structured IOCTL, bypassing all user-mode address validation on the destination.



### Impact

- **Integrity:** Kernel writes attacker-controlled data through a remapped user virtual address into the backing physical page of the remapped section.
- **Confidentiality:** No direct information disclosure from this primitive alone.
- **Escalation path:** With a physical page aliasing primitive, allows the kernel to copy attacker-controlled data into a remapped user-mode section that differs from the mapping validated by ProbeForWrite

---

## Proof of Concept

A working PoC (`straybullet.cpp`) was developed and tested under WinDbg kernel debugging on both Windows 11 25H2 and Windows 11 26H1 (Preview, build 28120.3181). The PoC:

- Implements the three-sentinel TOCTOU confirmation scheme.
- Prints all relevant virtual addresses (probe_va, decoy_view, target_view, PID) and the exact WinDbg breakpoint commands before starting, then pauses for the researcher to set breakpoints.
- On 25H2: produced **10 confirmed TOCTOU wins** (pre_sample=`0xDD`) and **35 ambiguous wins** in 5,000 iterations; kernel-side `[KERNEL WIN]` fired with pure kernel call stack and `target[0]=0x73` on every confirmed win.
- On 26H1: produced **multiple clean KERNEL WIN events** per 10,000-iteration run using corrected offsets (`AfdGetContext+0x8c/+0xa6/+0xab`), with `target[0]=0x73` on every win and no system crash (BSOD was a prior artifact of using the wrong bp offset).
- PoC available upon request under coordinated disclosure terms.

**Build:**
```
cl /EHsc /O2 /W4 /std:c++17 straybullet.cpp /link ntdll.lib
```

---

## Debugging Methodology

### Test Environments

| Field | 25H2 | 26H1 |
|---|---|---|
| OS | Windows 11 25H2 (Canary) | Windows 11 26H1 (Preview), build 28120, UBR 3181 |
| afd.sys range | `fffff804'46ef0000 – fffff804'46fa3000` | `fffff801'0bc50000 – fffff801'0bd07000` |
| DateStamp | — | `9b88d2a2` |
| PDB | `afd.pdb\582DC2B31D185EBE4A3FDD4F872920491\` | (deferred; load with `.reload /f afd.sys`) |
| Debugger | WinDbg KD two-machine | WinDbg KD two-machine |
| ProbeForWrite offset | `+0x93` | `+0x93` |
| memcpy offset | `+0xa3` | `+0xa6` |
| Post-copy offset | `+0xa8` | `+0xab` |

### Raw Offset Calculations (from live WinDbg session)

All offsets are stable for this binary regardless of ASLR slide. Compute absolute addresses from the resolved base:

```windbg
? fffff804`46ef0000 + 0x20e50    ; → fffff804`46f10e50   (afd!AfdGetContext entry)
? fffff804`46ef0000 + 0x20ee3    ; → fffff804`46f10ee3   (ProbeForWrite call, fn offset +0x93)
? fffff804`46ef0000 + 0x20ef3    ; → fffff804`46f10ef3   (memcpy call, fn offset +0xa3)
? fffff804`46ef0000 + 0x20ef8    ; → fffff804`46f10ef8   (post-memcpy bp, fn offset +0xa8)
? fffff804`46ef0000 + 0x207a0    ; → fffff804`46f207a0   (afd!AfdExceptionFilter)
```

Or use symbol-relative syntax directly (no arithmetic required):

```windbg
bp afd!AfdGetContext+0x93    ; ProbeForWrite call site
bp afd!AfdGetContext+0xa3    ; memcpy call site
bp afd!AfdGetContext+0xa8    ; post-memcpy detection site
```

### SEH Structure Verification

The function's exception handler does not affect the TOCTOU. For completeness:

```windbg
.fnent afd!AfdGetContext
; → UNW_FLAG_EHANDLER = 1   (has exception handler)
;   Handler: afd!_C_specific_handler  @ fffff804`46f31d0d
;   Scope table @ fffff804`46f6f04c
;   Scope entry: BeginOffset=00020eca  EndOffset=00020f03
;   Covers ProbeForWrite (+0x20ee3) and memcpy (+0x20ef3) ✓

uf afd!AfdExceptionFilter
; → All paths reach:
;   fffff804`46f20807  mov eax,1   (EXCEPTION_EXECUTE_HANDLER, unconditional)
; This handler only fires on an AV. A successful remap to a committed
; target section causes no AV -- the write completes silently.
```

### TOCTOU Breakpoint Commands

After the PoC prints its address block and waits for Enter, copy these into the WinDbg kernel session. The PoC prints copy-paste–ready versions with the actual addresses and PID already substituted; the templates below use placeholders.

```windbg
; Identify PoC process:
!process 0 0 straybullet.exe
.process /r /p <EPROCESS>

; Baseline PTE state (decoy PFN vs target PFN should differ):
!pte <probe_va>      ; shows decoy PFN when race is at rest
!pte <decoy_view>
!pte <target_view>

; --- 25H2 breakpoints (+0x93 / +0xa3 / +0xa8) ---
bp afd!AfdGetContext+0x93 ".if(@$tpid==<PID>) { .printf \"[PROBE TID=%x]\n\",@$tid; !pte <probe_va> } ; g"
bp afd!AfdGetContext+0xa3 ".if(@$tpid==<PID>) { .printf \"[PRE-COPY TID=%x]\n\",@$tid; !pte <probe_va> } ; g"
bp afd!AfdGetContext+0xa8 ".if(@$tpid==<PID>) { .if(by(<target_view>)!=0xbb) { .printf \"[KERNEL WIN] target[0]=%02x\n\",by(<target_view>); kb 5 } } ; g"

; --- 26H1 breakpoints (+0x93 / +0xa6 / +0xab) ---
; NOTE: on 26H1, +0xa8 falls inside the 5-byte memcpy CALL and must NOT be used.
bp afd!AfdGetContext+0x93 ".if(@$tpid==<PID>) { .printf \"[PROBE TID=%x]\n\",@$tid; !pte <probe_va> } ; g"
bp afd!AfdGetContext+0xa6 ".if(@$tpid==<PID>) { .printf \"[PRE-COPY TID=%x]\n\",@$tid; !pte <probe_va> } ; g"
bp afd!AfdGetContext+0xab ".if(@$tpid==<PID>) { .if(by(<target_view>)!=0xbb) { .printf \"[KERNEL WIN] target[0]=%02x\n\",by(<target_view>); kb 5 } } ; g"
```

The `@$tpid` filter prevents false hits from other processes using AFD sockets; the `!pte <probe_va>` at each bp shows the backing PFN in real time.

### PTE Evidence of the Race (26H1 Session Log)

The following excerpt from the 26H1 KD session captures the PFN change mid-syscall that directly observes the TOCTOU:

```
[PROBE TID=1794]    VA 000000b84bdd0000
  PTE contains C00000017D61A825
  pfn 17d61a    ----A--UR-V          ← decoy PFN, read-only (CoW not yet resolved)

[PRE-COPY TID=1794] VA 000000b84bdd0000
  PTE contains C00000017842A867
  pfn 17842a    ---DA--UW-V          ← DIFFERENT PFN (target section), writable

[KERNEL WIN] target[0]=73            ← 0x73 = 's', first byte of blob; race confirmed
 00 afd!AfdGetContext+0xab
 01 afd!AfdFastIoDeviceControl+0x69d
 02 nt!IopXxxControlFile+0x42c
 03 nt!NtDeviceIoControlFile+0x5e
 04 nt!KiSystemServiceCopyEnd+0x25
```

Between the PROBE bp (`+0x93`, after `ProbeForWrite`) and the PRE-COPY bp (`+0xa6`, before `memcpy`), the PTE for `probe_va` changed from PFN `17d61a` (decoy section physical page) to PFN `17842a` (target section physical page). This flip is performed by the racing user-mode thread calling `UnmapViewOfFile` + `MapViewOfFileEx` while the kernel thread is inside `ProbeForWrite`. The subsequent `memcpy` writes the 64 KB blob to PFN `17842a`, which `target_view` aliases — confirming the kernel wrote to a section it never probed. This sequence repeated consistently across multiple KERNEL WIN events in the same session.

Iterations where the PDE shows `contains 0000000000000000 / not valid` at the PROBE bp are timing artifacts where the swap thread unmapped `probe_va` before `ProbeForWrite` ran; `ProbeForWrite` faults, `AfdExceptionFilter` returns `EXCEPTION_EXECUTE_HANDLER`, and the IOCTL returns `C0000005` to user mode. These are not exploit-relevant.

---

### Ghidra Static Analysis (26H1 Binary, afd.sys 10.0.28000.3181)

Static analysis in Ghidra with the 26H1 PDB loaded confirms the symbol name and the vulnerable stack layout. All addresses below use Ghidra's default preferred load base (`0x140000000`); they map 1-to-1 to the function-relative offsets observed under live kernel debugging.

**Function name (PDB-confirmed):** `AfdGetContext`  
**Entry point:** `0x140003040` (`PUSH RBX`)  
**Dispatch table cross-references (pointer-to-function locations):**
- `0x14007c3e0` — primary IOCTL dispatch table entry
- `0x14008a0d8` — secondary reference
- `0x14009700c` — tertiary reference

**Decompiler-recovered stack parameters (Ghidra prototype):**

```
undefined4 __fastcall AfdGetContext(
    longlong  param_1,   RCX
    undefined8 param_2,  RDX
    char      param_3,   R8B   ← RequestorMode (1 = UserMode)
    undefined8 param_4,  R9
    undefined8 param_5,  Stack[0x28]
    void *    param_6,   Stack[0x30]  ← UserBuffer output VA  ← TOCTOU target
    uint      param_7,   Stack[0x38]  ← copy_size
    ulonglong* param_8   Stack[0x40]
)
```

**Key addresses cross-referenced to live WinDbg offsets:**

| Ghidra address | Fn offset | Instruction | Role |
|---|---|---|---|
| `0x14000308c` | `+0x4c` | load `param_7` (copy_size) | size argument |
| `0x1400030c4` | `+0x84` | `mov rcx, [rsp+98h]` (param_6 first read) | ProbeForWrite arg setup |
| `0x1400030d3` | `+0x93` | `call nt!ProbeForWrite` | **PROBE point — TOCTOU window opens** |
| `0x1400030de` | `+0x9e` | `mov rcx, [rsp+98h]` (param_6 **re-read**) | memcpy arg setup — **same VA, no re-probe** |
| `0x1400030e6` | `+0xa6` | `call afd!memcpy` | **write to unvalidated page — TOCTOU window closes** |
| `0x1400030eb` | `+0xab` | `mov eax, [rdi+0E8h]` | post-copy; WIN bp set here |

The Ghidra XREF list for `param_6` (`Stack[0x30]`) shows exactly two read sites: `0x1400030c4` and `0x1400030de` — the ProbeForWrite load and the memcpy re-read. No write site between them, and no MDL allocation anywhere in the function. This independently confirms the absence of any page-locking between the two uses of the UserBuffer VA.


### debugger limitations
The kernel debugger uses software breakpoints. !pte reflects the translation state at the instant execution stops and does not continuously trace CPU translation. The conclusions are based on multiple correlated observations rather than a single breakpoint.

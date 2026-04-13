# Exam_Review

# CS4653 Reverse Malware Engineering — Exam #2 Ultimate Study Guide

*Compiled from 2016–2025 past exams with fully worked solutions and reasoning*

---

## TABLE OF CONTENTS

1. C Pointer Arrays & Stack Memory
2. x86 Stack Frames — The Function Prologue
3. Reading Memory Dumps (Little-Endian)
4. Instruction Tracing — EIP, Calls, and Returns
5. LEA & Address Calculations
6. Loops in Assembly — Recognizing for/while Patterns
7. Conditional Jumps — Signed vs. Unsigned Clues
8. Relative Offsets for JMP and CALL
9. Non-Standard Calling Conventions (Register Arguments)
10. The PE File — Sections, Alignment, and Addresses
11. Compression, Encryption, & Entropy
12. Steganography & Histograms
13. Networking Fundamentals (OSI, TCP/UDP, DNS/ARP)
14. Malware Concepts (Cryptolocker, Obfuscation, Evasion)
15. Obfuscation Techniques & Anti-Analysis
16. Worked Practice Problems (Full Exam Walkthroughs)

---

## 1. C POINTER ARRAYS & STACK MEMORY

This question type appears on every single 2024 and 2025 exam. You are given a `char*` array and asked about memory layout.

### The Core Concept

When you see `char* array[] = { "1", "-3", "5", "-7", "9", "13579" };`, this is an **array of pointers**, not an array of characters. Each element is a `char*` — a pointer — which is exactly **4 bytes** on a 32-bit system, regardless of how long the string it points to is. The string `"13579"` takes 6 bytes in the `.rdata` section somewhere, but the pointer to it is still just 4 bytes on the stack.

### How to Calculate Stack Memory

Count the number of elements in the array, multiply by 4 (pointer size), then add 4 more bytes for the `ptrsi` pointer variable.

**2025 Exam Q1 Example:**
```c
char* array[] = { "1", "-3", "5", "-7", "9", "13579" };  // 6 elements
char* ptrsi = &array[5];                                   // 1 pointer
```
- Array: 6 elements × 4 bytes = 24 bytes
- ptrsi: 1 pointer × 4 bytes = 4 bytes
- **Total: 28 bytes**

**2025 Exam Q2 Example:**
```c
char* array[] = { "1", "3", "-5", "7", "-9", "13579", "97531" };  // 7 elements
char* ptrsi = &array[4];                                            // 1 pointer
```
- Array: 7 × 4 = 28 bytes
- ptrsi: 4 bytes
- **Total: 32 bytes**

### Which Elements Are Negative?

**None of them.** This is the trick. These are **strings** (character pointers), not integers. The string `"-3"` is the characters `'-'`, `'3'`, `'\0'` — it is a string that happens to contain a minus sign, not a negative number. Since these are `char*` pointers, no element is numerically negative. Every element is a memory address (pointer), and pointers are inherently unsigned.

**Answer: None** — they are all character pointers (addresses), not signed integers.

### Calculating the Address of an Element

Each pointer occupies 4 bytes, so element `[n]` starts at `base_address + (n × 4)`.

**2025 Q1c:** Base = `0x18F530`, find address of `"-7"` (element #3):
```
0x18F530 + (3 × 4) = 0x18F530 + 0xC = 0x18F53C
```

**2025 Q2c:** Base = `0x19F830`, find address of `"-5"` (element #2):
```
0x19F830 + (2 × 4) = 0x19F830 + 0x8 = 0x19F838
```

### What Value Is in ptrsi?

`ptrsi = &array[5]` means ptrsi holds the **address of** element #5, not the value of element #5. Element #5 starts at `base + (5 × 4) = base + 0x14`.

**2025 Q1d:** `ptrsi = &array[5]`, base = `0x18F530`:
```
0x18F530 + 0x14 = 0x18F544
```

**2025 Q2d:** `ptrsi = &array[4]`, base = `0x19F830`:
```
0x19F830 + (4 × 4) = 0x19F830 + 0x10 = 0x19F840
```

---

## 2. x86 STACK FRAMES — THE FUNCTION PROLOGUE

This is the most heavily tested topic across all years. You must be able to reconstruct the entire stack layout from a function prologue and a memory dump.

### The Standard Prologue

```asm
push  ebp          ; save caller's base pointer (4 bytes on stack)
mov   ebp, esp     ; set new base pointer = current stack top
sub   esp, 0x44    ; reserve 0x44 (68) bytes for local variables
push  ebx          ; save callee-saved register (4 bytes)
push  esi          ; save callee-saved register (4 bytes)
push  edi          ; save callee-saved register (4 bytes)
```

### Tracking ESP Step by Step

This is the key skill. Every `push` subtracts 4 from ESP, and `sub esp, N` subtracts N. You must work **backwards** from the final ESP value shown in the exam to figure out what sits where.

**2025 Exam Q5 Walkthrough:**

Given: `esp = 0x0019FDB8` after all code has executed.

The code executes in this order:
1. `push ebp` → ESP decreases by 4
2. `mov ebp, esp` → EBP is set (EBP = ESP at this point)
3. `sub esp, 0x44` → ESP decreases by 0x44 (68 decimal)
4. `push ebx` → ESP decreases by 4
5. `push esi` → ESP decreases by 4
6. `push edi` → ESP decreases by 4

Working **upward** from the final ESP (which points to where EDI was just pushed):

| Address | Content | How we know |
|---------|---------|-------------|
| `0x19FDB8` | EDI (last push) | ESP is here after all code |
| `0x19FDBC` | ESI | pushed before EDI |
| `0x19FDC0` | EBX | pushed before ESI |
| `0x19FDC4` | Start of local vars | top of the 0x44-byte block |
| `0x19FE08` | Saved EBP | `0x19FDC4 + 0x44 = 0x19FE08` |
| `0x19FE0C` | Return Address | just above saved EBP |
| `0x19FE10` | 1st parameter | just above return address |

Now we can confirm: EBP was set right after `push ebp`, so `EBP = ESP` at that moment = `0x19FE08 + 4`... wait, let's recalculate more carefully.

After `push ebp`: ESP points to where EBP was saved. Then `mov ebp, esp` sets EBP to that address. So EBP = address where old EBP is stored = `0x19FE08`. But let me verify: from the bottom up, ESP started somewhere, we pushed EBP (ESP -= 4), then EBP = ESP. Then sub esp, 0x44 (ESP -= 0x44). Then push ebx (ESP -= 4), push esi (ESP -= 4), push edi (ESP -= 4).

So from final ESP to the push ebp location:
- Final ESP = `0x19FDB8` (where EDI is stored)
- EDI at `0x19FDB8`
- ESI at `0x19FDB8 + 4 = 0x19FDBC`
- EBX at `0x19FDBC + 4 = 0x19FDC0`
- Top of local vars at `0x19FDC0 + 4 = 0x19FDC4`
- EBP = bottom of local vars + ... EBP was set AFTER push ebp, so EBP = address where old EBP is on stack.
- Local var space = 0x44 bytes, from `0x19FDC4` to `0x19FDC4 + 0x44 - 1 = 0x19FE07`
- Saved EBP is at `0x19FDC4 + 0x44 = 0x19FE08`
- Therefore **EBP = 0x0019FE08**

Now read the memory dump (little-endian):

```
**0019FDB8  a2 fe 19 00  be 52 8e 00  00 70 3c 00  40 11 83 00
  0019FDC8  40 11 83 00  00 70 3c 00  00 70 3c 00  00 00 00 00
```

**Q5a: How many bytes reserved for local variables?**
Answer: **0x44** (68 decimal). Read directly from `sub esp, 44h`.

**Q5b: What is the HEX value of ESI?**
ESI is at address `0x19FDBC`. Reading 4 bytes in little-endian: `be 52 8e 00` → **0x008E52BE**.

**Q5c: What is the value of EIP after all code executes?**
The last instruction shown is at `0x8379E8` (`push edi`), which is 1 byte. So EIP = **0x008379E9** (the next instruction after the last one shown).

**Q5d: At what stack address is EBP stored?**
Answer: **0x0019FE08** (calculated above).

### The 2024 Exam Version (Q7/Q8)

Same structure, same code, but different memory dump. The technique is identical:

**Q7 (esp = 0x19F9C4):**
- EDI at `0x19F9C4`: read `28 fb 19 00` → **0x0019FB28**... wait, that's EDI. But Q7a asks for ESI.
- ESI at `0x19F9C8`: read `84 40 4d 00` → **0x004D4084**... wait, let me re-examine.

Actually for Q7, the pushes are ebx, esi, edi (in that order). EDI is pushed last, so EDI is at the lowest address (ESP). So:
- `0x19F9C4`: EDI = `28 fb 19 00` → not asked
- `0x19F9C8`: ESI = `84 40 4d 00` → not asked directly
- Q7a asks for ESI: at `0x19F9C8` → little-endian → **0x004D4084**

Wait, Q7a asks for esi value. Let me re-read. Push order is ebx (0x19F9D0), esi (0x19F9CC), edi (0x19F9C8)... actually:

The pushes happen in order: push ebx, push esi, push edi. So ebx is pushed first (highest address), then esi, then edi (lowest address = ESP).
- EDI at `0x19F9C4`
- ESI at `0x19F9C4 + 4 = 0x19F9C8`
- EBX at `0x19F9CC`

Q7a asks for ESI: bytes at `0x19F9C8` are `84 40 4d 00` → **but wait**, let me look at the memory dump more carefully. The dump shows:

```
0x0019F9C4  28 fb 19 00  84 40 4d 00   00 70 24 00  84 ff 49 00
```

So starting at `0x19F9C4`:
- Bytes 0-3 (addr 0x19F9C4): `28 fb 19 00` → this is EDI = `0x0019FB28`
- Bytes 4-7 (addr 0x19F9C8): `84 40 4d 00` → this is ESI

Wait, that's 4 bytes: `84`, `40`, `4d`, `00`. In little-endian: `0x004D4084`. But let me double-check by reading Q8 which has the same code. Q8a asks for EBX. EBX is at `0x19F9CC`: bytes `00 70 24 00` → `0x00247000`.

For Q7:
- **ESI = 0x004D4084**... Hmm, but looking at Q7/Q8 more carefully, Q7 asks "value of esi" and Q8 asks "value of ebx". This seems reasonable.

OK, moving on. The key technique is always the same: track ESP through each instruction, then read the memory dump in little-endian.

**Finding EBP:**
After `push ebp` and `mov ebp, esp`, EBP equals the address where old EBP was saved. From ESP:
- ESP after all pushes = `0x19F9C4`
- Add back: EDI(4) + ESI(4) + EBX(4) + locals(0x44) = 0x50
- Saved EBP is at `0x19F9C4 + 0x50 = 0x19FA14`

Wait, I need to be more careful:
- `0x19F9C4` = ESP (after push edi, the last push)
- `0x19F9C4 + 4` = after push esi
- `0x19F9C8 + 4 = 0x19F9CC` = after push ebx
- `0x19F9CC + 4 = 0x19F9D0` = top of local variable space
- `0x19F9D0 + 0x44 = 0x19FA14` = where saved EBP is stored
- So **EBP = 0x19FA14**

Reading memory at `0x19FA14`: from the dump `0x0019FA14  88 fc 19 00` → EBP = saved prior EBP = `0x0019FC88`. But wait — the value AT 0x19FA14 is the OLD ebp (the one that was pushed). The current EBP equals `0x19FA14` (the address itself).

So:
- **Q7b: Value of EBP = 0x0019FA14**
- **Q7c: Value of prior EBP** = contents at `[0x19FA14]` = `88 fc 19 00` → **0x0019FC88** (Q7) or `84 fd 19 00` → **0x0019FD84** (Q8)
- **Q7d: Return address** = contents at `[EBP + 4]` = `[0x19FA18]` = `08 9f 44 00` → **0x00449F08** (Q7) or `18 93 44 00` → **0x00449318** (Q8)

### Quick Reference — Stack Frame Offsets from EBP

| Offset | Contents |
|--------|----------|
| `[ebp + 0x10]` | 4th parameter |
| `[ebp + 0x0C]` | 3rd parameter |
| `[ebp + 0x08]` | 2nd parameter (1st in cdecl) |
| `[ebp + 0x04]` | Return address |
| `[ebp + 0x00]` | Saved prior EBP |
| `[ebp - 0x04]` | 1st local variable |
| `[ebp - 0x08]` | 2nd local variable |

---

## 3. READING MEMORY DUMPS (LITTLE-ENDIAN)

x86 uses **little-endian** byte ordering: the least significant byte is at the lowest address.

### The Conversion Rule

When memory shows `6d 61 67 69` at address `0x19FED4`, reading this as a DWORD gives you `0x6967616D` (reverse the byte order). However, if you are reading individual bytes or ASCII characters, you read them left-to-right in order.

### Reading ASCII Strings from Memory

Each byte is one character. Read left to right. Use an ASCII table.

**2025 Q3 Memory at 0x19FED4:**
```
6d 61 67 69  63 20 77 61  6e 64 21 00  fa 2e 83 00
```
- `0x6D` = 'm', `0x61` = 'a', `0x67` = 'g', `0x69` = 'i'
- `0x63` = 'c', `0x20` = ' ', `0x77` = 'w', `0x61` = 'a'
- `0x6E` = 'n', `0x64` = 'd', `0x21` = '!', `0x00` = null terminator

The string is **"magic wand!"**

### Reading DWORDs (4-byte values) from Memory

Always reverse the 4 bytes for little-endian.

**At `0x19FEE4`:**
```
04 ff 19 00  e3 81 83 00  04 00 00 00  50 6a 71 00
```
- DWORD at `0x19FEE4`: `04 ff 19 00` → **0x0019FF04** (this is the saved prior EBP)
- DWORD at `0x19FEE8`: `e3 81 83 00` → **0x008381E3** (this is the return address)
- DWORD at `0x19FEEC`: `04 00 00 00` → **0x00000004** (1st parameter)
- DWORD at `0x19FEF0`: `50 6a 71 00` → **0x00716A50** (2nd parameter)

### Key Memory Offsets from EBP

Given `ebp = 0x19FEE4`:
- `[ebp - 4]` = `[0x19FEE0]` = value at `0x19FEE0`
- `[ebp]` = `[0x19FEE4]` = saved EBP = `0x0019FF04`
- `[ebp + 4]` = `[0x19FEE8]` = return address = `0x008381E3`
- `[ebp + 8]` = `[0x19FEEC]` = 1st cdecl parameter = `0x00000004`
- `[ebp + C]` = `[0x19FEF0]` = 2nd cdecl parameter = `0x00716A50`

---

## 4. INSTRUCTION TRACING — EIP, CALLS, AND RETURNS

### What Happens During a CALL

1. The address of the **next instruction** (immediately after the CALL) is pushed onto the stack. This is the **return address**.
2. EIP is loaded with the target address of the call.
3. ESP decreases by 4 (because the return address was pushed).

### What Happens During a RET

1. The value at the top of the stack `[ESP]` is popped into EIP.
2. ESP increases by 4.
3. Execution continues at the popped address (the return address).

### 2025 Exam Q3/Q4 Walkthrough

```asm
eip = 0x837C9F,  ebp = 0x0019FEE4,  esp = 0x0019FE18

**837C9F  6A 10            push  10h          <-- eip
00837CA1  B8 01 00 00 00   mov   eax, 1
00837CA6  C1 E0 03         shl   eax, 3
00837CA9  8D 4C 05 80      lea   ecx, [ebp+eax-80h]
00837CAD  51               push  ecx
00837CAE  FF 55 FC         call  dword ptr [ebp-4]
00837CB1  83 C4 08         add   esp, 8
00837CB4  88 45 DB         mov   byte ptr [ebp-25h], al
```

**Q3a: What is the return address of the call at 0x837CAE?**

The return address is always the address of the instruction immediately AFTER the call. The call is at `0x837CAE` and is 3 bytes long (`FF 55 FC`). So the next instruction is at `0x837CAE + 3 = 0x837CB1`. But even easier — just read the listing. The next instruction shown is at **0x00837CB1**. That is the return address.

**Q3b: What value goes into ECX at 0x837CA9?**

The instruction is `lea ecx, [ebp + eax - 80h]`. We need to know EAX at this point:
- At `0x837CA1`: `mov eax, 1` → EAX = 1
- At `0x837CA6`: `shl eax, 3` → EAX = 1 << 3 = 8

Now calculate: `ebp + eax - 0x80 = 0x19FEE4 + 8 - 0x80 = 0x19FEE4 + 8 - 128`

In hex: `0x19FEE4 + 0x8 = 0x19FEEC`, then `0x19FEEC - 0x80 = 0x19FE6C`.

**ECX = 0x0019FE6C**

Important: LEA does NOT read from memory. It only calculates the address and stores the result in ECX.

**Q3c: At what stack address will the return address be saved?**

We need to track ESP from its initial value through each instruction:
- Start: `ESP = 0x19FE18`
- After `push 10h` (at 0x837C9F): ESP = `0x19FE18 - 4 = 0x19FE14`
- `mov eax, 1` — no stack change
- `shl eax, 3` — no stack change
- `lea ecx, [...]` — no stack change
- After `push ecx` (at 0x837CAD): ESP = `0x19FE14 - 4 = 0x19FE10`
- The `call` instruction pushes the return address: ESP = `0x19FE10 - 4 = 0x19FE0C`

The return address is stored at **0x0019FE0C**.

**Q4a: What is the data type of the return value?**

Look at how the return value is used after the call returns:
```asm
00837CB4  88 45 DB    mov byte ptr [ebp-25h], al
```
The return value is accessed via `AL` (the low 8 bits of EAX) and stored as a `byte ptr`. This means the return type is a **byte** (char). The question notes you can't tell if it's signed or unsigned from this alone.

**Q4b: After executing the call at 0x837CAE, what is in EIP?**

The call instruction is `call dword ptr [ebp-4]`. This is an **indirect call** — it reads the target address from memory at `[ebp - 4]`.

`ebp - 4 = 0x19FEE4 - 4 = 0x19FEE0`. Looking at the memory dump:

```
0x0019FED4  6d 61 67 69  63 20 77 61  6e 64 21 00  fa 2e 83 00
```

Address `0x19FEE0` is at offset 12 from `0x19FED4`. That's the last DWORD in this line: `fa 2e 83 00` → little-endian → **0x00832EFA**.

So EIP = **0x00832EFA** after the call executes.

**Q4c: When the function eventually returns, what will be in EIP?**

When the called function executes `ret`, it pops the return address from the stack. The return address is **0x00837CB1** (as calculated in Q3a).

---

## 5. LEA & ADDRESS CALCULATIONS

`LEA` (Load Effective Address) calculates an address but does NOT access memory. It is essentially a math instruction.

### Common Patterns

`lea ecx, [ebp + FFFFFEF0h]` — the hex value `FFFFFEF0h` is negative in 2's complement. `0xFFFFFEF0 = -0x110 = -272 decimal`. So this is `lea ecx, [ebp - 0x110]`.

**2024 Q3 example:**
```asm
lea ecx, [ebp + FFFFFEF0h]
```
This computes `ecx = ebp - 0x110`. If this pointer is passed as the first argument to a function and represents a local array, then the maximum size of that array is `0x110` bytes (272 bytes) — because that's how far it extends from EBP downward before it reaches `ebp - 0x110`. Actually, the max size depends on how much space was allocated for locals. If we see `sub esp, 0x110` or similar, that confirms the size.

For Q3c specifically: the first argument pushed is `ecx` which equals `[ebp - 0x110]`. The next local variable above it might be at `[ebp - 0x10]` (as used later), so the array spans from `[ebp - 0x110]` to `[ebp - 0x11]` = `0x100` bytes = **256 bytes** (`0x100` = 256). This comes from the push `100h` which is the second argument — likely the buffer size.

---

## 6. LOOPS IN ASSEMBLY — RECOGNIZING FOR/WHILE PATTERNS

This appears on the 2024 and 2025 exams. You're given three "sets" of assembly and asked to identify the loop construct.

### The Standard for-loop Pattern

```c
for (int cats = 0; cats < parameter; cats++) { ... }
```

Translates to three blocks:

**SET #1 — Initialization + jump to condition:**
```asm
mov dword ptr [ebp-4], 0    ; cats = 0  (initialization)
jmp condition_check          ; jump to the condition (skip increment on first pass)
```

**SET #2 — Increment:**
```asm
mov eax, dword ptr [ebp-4]  ; load cats
add eax, 1                  ; cats + 1
mov dword ptr [ebp-4], eax  ; store back → this is "cats++;"
```
In C: **`cats++;`** (or equivalently `cats = cats + 1;`)

**SET #3 — Condition check:**
```asm
mov eax, dword ptr [ebp-4]  ; load cats
cmp eax, dword ptr [ebp+8]  ; compare cats to 1st parameter
jge exit_loop                ; if cats >= param, exit
```

### 2025 Exam Q6 Walkthrough

**Q6a: Value of XX (relative offset for jmp at 0x8379F0)?**

The jmp at `0x8379F0` is `EB XX` (a short jump, 2 bytes total). The target is `0x8379FB`. The relative offset is calculated from the address of the NEXT instruction after the jmp:

Next instruction = `0x8379F0 + 2 = 0x8379F2`
Offset = target - next = `0x8379FB - 0x8379F2 = 0x09`

**XX = 09**

**Q6b: Brief comment for mov at 0x8379E9?**

`mov dword ptr [ebp-4], 0` — this **initializes the loop counter (variable at ebp-4) to zero**. In C terms: `cats = 0;`

**Q6c: Convert the 3 instructions at 0x8379F2–0x8379F8 to C code:**

```asm
mov eax, dword ptr [ebp-4]   ; load cats into eax
add eax, 1                   ; add 1
mov dword ptr [ebp-4], eax   ; store back
```

In C: **`cats++;`** (or `cats = cats + 1;`)

**Q6d: What clue suggests ebp-4 is signed?**

The conditional jump used is **`jge`** (Jump if Greater or Equal). The `jge` instruction is used for **signed** comparisons. If the variable were unsigned, the compiler would use `jae` (Jump if Above or Equal). The use of `jge` is the definitive clue that the variable is signed.

**Q6e: Destination address for jge at 0x837A01?**

The instruction is `7D 28` at address `0x837A01`. `7D` is the opcode for `jge` (short jump), and `0x28` is the relative offset. The next instruction is at `0x837A01 + 2 = 0x837A03`. The destination is:

`0x837A03 + 0x28 = 0x837A2B`

**hhhhhhhh = 0x00837A2B**

**Q6f: Which parameter determines if jge is taken?**

The `cmp` at `0x8379FE` compares `eax` (the loop counter) with `dword ptr [ebp+0Ch]`. The offset `ebp + 0xC` corresponds to the **2nd parameter** in `__cdecl` convention (`ebp+8` = 1st, `ebp+C` = 2nd).

**Answer: b. 2nd parameter**

---

## 7. CONDITIONAL JUMPS — SIGNED VS. UNSIGNED CLUES

### Signed Jump Instructions

These use the Sign (SF) and Overflow (OF) flags:
- `jg` / `jge` — Jump if Greater / Greater-or-Equal (signed)
- `jl` / `jle` — Jump if Less / Less-or-Equal (signed)

### Unsigned Jump Instructions

These use the Carry (CF) and Zero (ZF) flags:
- `ja` / `jae` — Jump if Above / Above-or-Equal (unsigned)
- `jb` / `jbe` — Jump if Below / Below-or-Equal (unsigned)

### Neutral Jump Instructions (work for both)

- `je` / `jz` — Jump if Equal / Zero
- `jne` / `jnz` — Jump if Not Equal / Not Zero

### The test-then-jne Pattern

`test ecx, ecx` performs bitwise AND of ecx with itself. The result is ecx itself, but only the flags are set. If ecx = 0, the Zero Flag is set. `jne` (Jump if Not Equal) jumps when the Zero Flag is NOT set — meaning it jumps when ecx ≠ 0.

**2025 Q7c:** If ecx = 0, then `test ecx, ecx` sets ZF = 1. `jne` checks ZF: since ZF = 1, the jump is NOT taken. EIP advances to the next instruction: `0x837C7D + 2 = 0x837C7F`. **EIP = 0x00837C7F**.

### MOVSX as a Signed Clue

If you see `movsx` (Move with Sign Extension), the compiler is treating the source as a signed value. `movzx` (Move with Zero Extension) indicates unsigned.

---

## 8. RELATIVE OFFSETS FOR JMP AND CALL

### Short Jumps (2 bytes: opcode + 1-byte offset)

Format: `EB XX` (jmp), `7D XX` (jge), `75 XX` (jne), etc.

**Formula:** `destination = address_of_next_instruction + signed_offset`

The "next instruction" is the instruction immediately after the jump, at address `jump_address + 2`.

### Near Calls (5 bytes: opcode + 4-byte offset)

Format: `E8 XX XX XX XX`

**Formula:** `destination = address_of_next_instruction + signed_32bit_offset`

The "next instruction" is at `call_address + 5`.

**2024 Q4 — Call at 0x449F03:**
```asm
00449F03  E8 6A 6F FF FF   call 00440E72
```
Relative offset bytes: `6A 6F FF FF` → little-endian → `0xFFFF6F6A`
Next instruction: `0x449F03 + 5 = 0x449F08`
Destination: `0x449F08 + 0xFFFF6F6A = 0x440E72` (the addition wraps around in 32-bit arithmetic)

To verify: `0x440E72 - 0x449F08 = -0x9096 = 0xFFFF6F6A` in 2's complement. Checks out.

**Calculating the offset yourself (2017 Q27):**
```
relative_offset = destination - address_of_next_instruction
relative_offset = 0x4116F7 - 0x41175E = -0x67 → as 32-bit: 0xFFFFFF99
```
The machine code bytes (little-endian) would be: `99 FF FF FF`.

---

## 9. NON-STANDARD CALLING CONVENTIONS (REGISTER ARGUMENTS)

### 2025 Exam Q8 — The Big One

This question explicitly warns: "This code does NOT follow __cdecl." Some arguments are passed in registers (ecx, edi) and some are on the stack.

```asm
00807AF4  56           push  esi
00807AF5  53           push  ebx
00807AF6  55           push  ebp
00807AF7  8B EC        mov   ebp, esp
**807AF9  8B 75 10     mov   esi, dword ptr [ebp+10h]   <-- eip
00807AFC  8A 5D 14     mov   bl, byte ptr [ebp+14h]
```

**Q8a: How do you know ecx and edi are register arguments?**

They are **used before being set** by any instruction in the function. The function reads from `[esi+ecx]` and writes to `[edi+ecx]`, but neither ecx nor edi is loaded from memory or set by any instruction within the function. They must have been set by the caller — making them register-passed arguments.

**Q8b: At eip (0x807AF9), what is the value of ESP?**

At this point, the following has already executed:
1. `push esi` → ESP -= 4
2. `push ebx` → ESP -= 4
3. `push ebp` → ESP -= 4
4. `mov ebp, esp` → EBP = ESP (no change to ESP)

We know `ebp = 0x0018FCCC` (from the memory dump header). Since `mov ebp, esp` was just executed, **ESP = EBP = 0x0018FCCC**.

**Q8c: Value of the second stack parameter?**

The stack layout at the call site (before esi/ebx/ebp were pushed):
- `[ebp + 0x04]` = saved EBP (before this function's push ebp... wait, this is non-standard)

Actually in this non-standard convention, the pushes before `mov ebp, esp` are: push esi, push ebx, push ebp. So the stack at `mov ebp, esp` looks like:

| Offset from EBP | Content |
|-----------------|---------|
| `[ebp]` | saved EBP |
| `[ebp + 4]` | saved EBX |
| `[ebp + 8]` | saved ESI |
| `[ebp + C]` | return address |
| `[ebp + 10]` | 1st stack parameter |
| `[ebp + 14]` | 2nd stack parameter |

Wait — reread: push esi, push ebx, push ebp, then mov ebp, esp. So at the point where ebp is captured:
- `[ebp]` = value of old EBP (from push ebp)
- `[ebp + 4]` = value of EBX (from push ebx, which was before push ebp)
- `[ebp + 8]` = value of ESI (from push esi, which was first)
- `[ebp + C]` = return address (what was on stack before any pushes)
- `[ebp + 10]` = 1st stack parameter
- `[ebp + 14]` = 2nd stack parameter

The code reads `dword ptr [ebp+10h]` into ESI (1st stack param) and `byte ptr [ebp+14h]` into BL (2nd stack param).

From memory at `ebp + 0x14 = 0x18FCCC + 0x14 = 0x18FCE0`:
```
0x0018FCDC  00 30 8d 00  7c 00 00 00   DE AD F0 0D  CA FE BE EF
```

Wait, `0x18FCE0` is at offset 4 from the start of the `0x18FCDC` row. That's `7c 00 00 00` → `0x0000007C`. But the instruction reads `byte ptr`, so it only takes the first byte: `0x7C`. However, the question asks for "the value of the second parameter passed on the stack," which is the full value — **0x7C** (since it's accessed as a byte).

Actually, I think we need to look more carefully. `0x18FCDC` + 4 = `0x18FCE0`. The bytes at `0x18FCE0`: `7c 00 00 00`. As a byte: **0x7C**. As a dword: `0x0000007C`. The parameter was pushed as a dword (all pushes are 4 bytes), so the value of the second parameter is **0x0000007C**, or simply **0x7C**.

**Q8d: Return address?**

Return address is at `[ebp + 0x0C]` = `0x18FCCC + 0xC = 0x18FCD8`.

From memory:
```
0x0018FCCC  3c fd 18 00  00 e0 fd 7e   00 00 00 00  c3 9c 80 00
```

`0x18FCD8` (offset 0xC from 0x18FCCC) = bytes: `c3 9c 80 00` → little-endian → **0x00809CC3**.

Wait, let me recount. `0x18FCCC` is the start. +0 = `3c fd 18 00`, +4 = `00 e0 fd 7e`, +8 = `00 00 00 00`, +C = `c3 9c 80 00`. So return address = **0x00809CC3**.

**Q8e: If ecx = 8, at what address will bh be stored?**

The instruction is `mov byte ptr [edi+ecx], bh`. Given edi = `0x9A934C` and ecx = 8:

`0x9A934C + 8 = 0x9A9354`

**bh is stored at 0x009A9354**.

---

## 10. THE PE FILE — SECTIONS, ALIGNMENT, AND ADDRESSES

### Key Concepts

**Image Base:** The base virtual address where the PE file is loaded in memory (e.g., `0x400000`).

**RVA (Relative Virtual Address):** An offset from the image base. To get the actual virtual address: `VA = Image Base + RVA`.

**Section Alignment:** Sections in memory are padded to this boundary (e.g., `0x1000` = 4K). If a section's virtual size is `0x551CA`, it occupies `ceil(0x551CA / 0x1000) * 0x1000 = 0x56000` bytes of virtual address space.

**File Alignment:** Sections on disk are padded to this boundary (e.g., `0x200` = 512 bytes).

### 2025 Exam PE Dump Questions

The PE dump shows:
```
entrypoint RVA:    0x57145
image base:        0x400000
section align:     0x1000
file align:        0x200
stack reserve:     0x100000
stack commit:      0x1000
```

**Q9a: In which section will the entrypoint code execute?**

Entrypoint RVA = `0x57145`. Look at which section's virtual address range contains this RVA:
- Section 01 `.textbss`: VirtAddr `0x1000`, VirtSize `0x551CA` → covers `0x1000` to `0x551C9 + 0x1000 = 0x561C9`... actually the range is `0x1000` to `0x1000 + 0x551CA - 1 = 0x561C9`
- Section 02 `.text`: VirtAddr `0x57000`, VirtSize `0xB66B5` → covers `0x57000` to `0x57000 + 0xB66B5 - 1`

`0x57145` falls within `.text` (section 02) since `0x57000 ≤ 0x57145 < 0x57000 + 0xB66B5`.

**Answer: .text (section 02)**

**Q9b: At what virtual address does .idata begin?**

.idata VirtAddr = `0x138000`. The actual virtual address = Image Base + VirtAddr RVA = `0x400000 + 0x138000 = 0x538000`.

**Answer: 0x00538000**

**Q9c: How many bytes of virtual memory are unused by .rdata?**

.rdata has VirtSize `0x26D1C`. With section alignment of `0x1000`, the allocated virtual space is:
`ceil(0x26D1C / 0x1000) * 0x1000 = 0x27 * 0x1000 = 0x27000`

Unused = `0x27000 - 0x26D1C = 0x2E4` = **740 bytes** (or just **0x2E4**).

**Q10a: Which section most likely has global variables?**

Global variables are in the `.data` section (section 04). It has `INITIALIZED_DATA, READ, WRITE` flags — the WRITE flag is the key indicator since global variables need to be writable.

**Answer: .data (section 04)**

**Q10b: If esp = 0x380000, what is the top of reserved stack space?**

The stack grows downward. The stack reserve size is `0x100000`. The stack starts at ESP and can grow down by the reserve size:

Bottom of reserved stack = `0x380000 - 0x100000 = 0x280000`

The **last address** that can be pushed to without exceeding bounds = **0x00280000**. (Actually, a push decrements ESP by 4 first and then writes, so the last valid push would write at address `0x280000`, making the last safe ESP value `0x280004`... but typically the answer expected is simply the bottom boundary.)

**Answer: 0x00280000**

**Q10c: If a 9th section existed, at what disk offset would it begin?**

Look at the last section (08 .rsrc): raw data offset `0xDFA00`, raw data size `0x600`. The next section would start at:

`0xDFA00 + 0x600 = 0xE0000`

But we need to check file alignment. File align = `0x200`. `0xE0000` is already aligned to `0x200` (since `0xE0000 / 0x200 = 0x700`, a whole number).

**Answer: 0x000E0000**

### 2024 PE Dump Questions

```
entrypoint RVA:    0x1F8E0
image base:        0x6B800000
section align:     0x10000   (note: 64K, not 4K!)
file align:        0x1000
stack reserve:     0x40000
```

**Q5a: First address CPU executes?**
`Image Base + Entrypoint RVA = 0x6B800000 + 0x1F8E0 = 0x6B81F8E0`

**Q5b: .text section size on disk?**
Section 01 raw data size: **0x65000** (read directly from the dump).

**Q5c: Virtual address of .rdata (section 02)?**
Section 01 VirtAddr = `0x10000`, VirtSize = `0x64172`. With section alignment `0x10000`:
`ceil(0x64172 / 0x10000) * 0x10000 = 7 * 0x10000 = 0x70000`
Section 02 starts at: `0x10000 + 0x70000 = 0x80000`
Or you can verify: the exam shows section 02 VirtAddr as `xxxxxxxx` (to be calculated) and section 03 at `0xB0000`. Section 02 VirtSize = `0x2A078`, aligned: `ceil(0x2A078 / 0x10000) * 0x10000 = 3 * 0x10000 = 0x30000`. And `0x80000 + 0x30000 = 0xB0000` ✓.

**Answer: 0x80000** (the RVA). Full VA = `0x6B800000 + 0x80000 = 0x6B880000`.

**Q5d: Which section has literal strings?**
Literal strings are read-only initialized data → section 02 (.rdata). **Answer: b. 02**

**Q5e: Smallest address before stack overflow?**
ESP = `0x1C0000`, stack reserve = `0x40000`.
`0x1C0000 - 0x40000 = 0x180000`

**Answer: 0x00180000**

---

## 11. COMPRESSION, ENCRYPTION, & ENTROPY

### Compression Before Encryption — Always

When you need both, **compress first, then encrypt**. Compression works by finding patterns and redundancy in data. Encryption makes data appear random, destroying all patterns. If you encrypt first, the compressed output will be nearly the same size as the input because the compressor can't find any patterns to exploit. Compressing first reduces the file size, and then encrypting the smaller file is also faster.

**Answer: a. compress, encrypt**

### Entropy

Entropy measures the randomness/unpredictability of data. Maximum entropy for 8-bit data is 8.0 bits per byte.

- **High entropy (7.6+):** Indicates the data is likely **compressed or encrypted**. Both produce output that appears very random.
- **Low entropy:** Indicates uncompressed, unencrypted data with patterns.
- **How to distinguish compressed from encrypted at high entropy:** If the entropy is very close to 8.0 (like 7.99), it is more likely encrypted. Compressed data typically has slightly lower entropy because compression algorithms leave some structural markers (headers, etc.).

### Run-Length Compression (2021 Exam)

Given a sequence like `222#######A++@@@@`:
- Group consecutive identical symbols: `222` (3×'2'), `#######` (7×'#'), `A` (1×'A'), `++` (2×'+'), `@@@@` (4×'@')
- Counts: **3, 7, 1, 2, 4**
- Uncompressed: **17 bytes** (one byte per character)
- Compressed: 5 groups × 2 bytes (count + symbol) = **10 bytes**
- With 8 bits for count, max count = 255. So **256** consecutive symbols would exceed the count (you need two entries for 256 identical symbols).

### Huffman Compression

Huffman assigns **shorter codes to more frequent symbols** and **longer codes to less frequent symbols**. This is the fundamental principle.

---

## 12. STEGANOGRAPHY & HISTOGRAMS

### LSB Steganography

Data is hidden by replacing the Least Significant Bit(s) of pixel color values with hidden data bits.

- **1-bit embedding:** Replaces the last bit of each color channel. Very hard to detect visually. Histogram shows pairs of adjacent values (0-1, 2-3, 4-5) becoming roughly equal in frequency.
- **2-bit embedding:** More capacity but groups of 4 values flatten out in the histogram.
- **3-bit:** Groups of 8 flatten. Replaces 3/8 of the data, but only `3/8 × (1/2^3)` = approximately 1/256 of the information significance.
- **4-bit:** Groups of 16 flatten. Obviously visible distortion. Half the data is replaced, but the information significance of the replaced bits is `1/2 × (1/2^4)` of the total.

### How to Read Histograms

When comparing original vs. modified histograms, look for regions where the histogram becomes "flattened" or "smoothed out." The flattened region indicates where embedding occurred. If only the lower values (darker colors) are affected, the embedding targeted darker portions of the image.

### Detection

Steganography can be detected through histogram analysis and entropy analysis. This is **True** — these are valid detection methods.

---

## 13. NETWORKING FUNDAMENTALS

### Protocols

| Protocol | Type | Reliability | Best For |
|----------|------|-------------|----------|
| TCP | Connection-oriented | Reliable | File transfer, web browsing, email |
| UDP | Connectionless | Unreliable | Streaming video, VoIP, DNS queries |
| IP | Connectionless | Unreliable | Routing packets between networks |

### TCP vs UDP Key Differences

TCP is reliable because it uses sequence numbers, acknowledgments, retransmissions for lost packets, flow control, and error checking. UDP simply sends datagrams with no guarantee of delivery, ordering, or duplicate protection — but it is faster and has lower overhead, making it ideal for real-time applications where a dropped packet is better than a delayed one.

### Key Protocol Mappings

- **DNS:** Maps a URL (domain name) to an **IP address** (NOT a MAC address — this is a common trick question)
- **ARP:** Maps an IP address to a **MAC address**
- **DHCP:** Assigns IP addresses dynamically (does NOT map URLs)

### Protocols that pass through firewalls

**HTTP (port 80)** and **HTTPS (port 443)** are universally allowed through firewalls.

### OSI Model — Data Link Layer

The **Data Link layer** is responsible for getting data from one directly connected node to another error-free. It uses mechanisms like CRC (Cyclic Redundancy Check) or checksums to ensure error-free transmission between directly connected physical devices.

---

## 14. MALWARE CONCEPTS — CRYPTOLOCKER

### Defensive Features of Cryptolocker

1. **Dual process watchdog:** Ran two processes simultaneously — if one was killed, the other would immediately relaunch it.
2. **Registry persistence:** Set a registry key (in `HKCU\...\Run`) to restart Cryptolocker upon reboot/restart.
3. **Safe mode persistence:** Would restart even if the system was booted in safe mode.
4. **Multi-user persistence:** Set registry keys for ALL existing user accounts, not just the current one.

### Mitigations Against Ransomware (excluding backups and AV)

1. **Software Restriction Policies (SRP) / AppLocker:** Whitelist approved applications and block unauthorized executables from running, especially from temp directories and user folders.
2. **Email filtering and link scanning:** Block malicious attachments and phishing emails before they reach users.
3. **Network segmentation:** Limit the spread of ransomware by isolating network segments.
4. **Principle of least privilege:** Run user accounts without admin rights so malware cannot modify system files.
5. **Disable macros** in Office documents by default.

---

## 15. OBFUSCATION TECHNIQUES & ANTI-ANALYSIS

### What Malware Can Detect and Evade

Three types of analysis tools that sophisticated malware tries to detect:
1. **Debuggers** (e.g., OllyDbg, WinDbg, x64dbg)
2. **Virtual machines** (e.g., VMware, VirtualBox — checking for VM-specific hardware IDs, registry keys, or processes)
3. **Disassemblers** are harder to detect at runtime, but malware uses anti-disassembly tricks.

**Answer for exam: e. a & c** (debuggers and virtual machines) — though some versions list "all of the above."

### What Gets Obfuscated

Beyond obfuscating assembly code, an obfuscator also obfuscates **strings** (literal text data). String constants like URLs, file paths, registry keys, and command-and-control server addresses are critical targets because they immediately reveal the malware's purpose to an analyst.

### PE File Header Encryption

Malware can encrypt the PE header as an obfuscation technique. This is **True**.

### PE File Section Names

Any 8 characters or fewer are valid section names in a PE file. There are no restrictions on what characters can be used. So names like `.rdata`, `.text`, `#$*_A !@`, `BILGATES`, and `~~code~~` are all technically valid. However, names longer than 8 characters like `.textdata` and section names truncated to 8 characters would need careful evaluation. In practice, `.textdata` is 9 characters and would be **invalid** (exceeds the 8-byte limit). Others like `#$*_A !@` (8 chars with special characters) are valid. `BILGATES` (8 chars) is valid. `~~code~~` (8 chars) is valid.

### Software Breakpoint Instruction

The hex byte `0xCC` is the `int 3` instruction — a software breakpoint used by debuggers. The general software interrupt instruction is `0xCD` followed by the interrupt number (e.g., `CD 80` for `int 0x80`).

---

## 16. ADDITIONAL WORKED PROBLEMS

### Reading Complex Memory — 2025 Q7

```asm
eip = 0x837C7D, ebp = 0x19FEE4

00837C73  mov  eax, dword ptr [ebp-14h]
00837C76  movsx ecx, byte ptr [ebp+eax-70h]
00837C7B  test ecx, ecx
**837C7D  jne  00837C92
```

**Q7a: Value put into EAX by mov at 0x837C73?**

`[ebp - 0x14]` = `[0x19FEE4 - 0x14]` = `[0x19FED0]`

From memory:
```
0x0019FEC4  fe 70 89 00  74 c1 90 00  e0 fe 19 00  64 00 00 00
0x0019FED4  00 00 00 00  ...
```

Address `0x19FED0` is at offset 0xC from `0x19FEC4`. That's the 4th DWORD: `64 00 00 00` → **0x00000064**.

Wait, let me recount. `0x19FEC4` + 0 = `fe 70 89 00`, +4 = `74 c1 90 00`, +8 = `e0 fe 19 00`, +C = `64 00 00 00`. So `0x19FEC4 + 0xC = 0x19FED0`. Value: `64 00 00 00` → **0x00000064**.

**EAX = 0x00000064**

**Q7b: Value put into ECX by movsx at 0x837C76?**

`movsx ecx, byte ptr [ebp + eax - 70h]` = `[0x19FEE4 + 0x64 - 0x70]` = `[0x19FEE4 - 0x0C]` = `[0x19FED8]`

From memory at `0x19FED4`: `00 00 00 00  e8 00 00 00`
Address `0x19FED8` = offset 4 from `0x19FED4` = first byte of `e8 00 00 00` = byte value `0xE8`.

Now `movsx` sign-extends this byte. `0xE8` in binary = `11101000`. The high bit is 1 (negative), so sign extension fills with 1s: `0xFFFFFFE8`.

**ECX = 0xFFFFFFE8**

**Q7d: Value of the first cdecl parameter?**

`[ebp + 8]` = `[0x19FEE4 + 8]` = `[0x19FEEC]`

From memory:
```
**0019FEE4  04 ff 19 00  e3 81 83 00  04 00 00 00  50 6a 00 00
```

`0x19FEEC` = offset 8 from `0x19FEE4` = `04 00 00 00` → **0x00000004**.

### 2024 Q1 — Machine Code Inconsistency

```asm
00449E36  C7 05 78 3F 4D 00 00 00 00 00  mov dword ptr ds:[004D3F78h], 0x0DF0AD0B
```

**Q1a: Address of next instruction?**
The instruction starts at `0x449E36`. The opcode `C7 05` = 2 bytes, address `78 3F 4D 00` = 4 bytes, immediate `00 00 00 00` = 4 bytes. Total = 10 bytes = `0x0A`. Next instruction: `0x449E36 + 0x0A = 0x449E40`.

**Q1b: The value is stored in a ___?**
The destination `ds:[004D3F78h]` uses a direct memory address (not ebp-relative), so it's a **global variable**. Answer: **a. global variable**

**Q1c: Corrected machine code?**
The assembly says the value is `0x0DF0AD0B`, but the machine code shows `00 00 00 00` as the immediate. The corrected bytes at `0x449E3C` (where the immediate starts) should be `0x0DF0AD0B` in little-endian: **0B AD F0 0D**.

### 2024 Q2 — je Displacement Calculation

```asm
**449E71  0F 84 B9 00 00 00    je  00hhhhhh
```

**Q2d: Decimal value of displacement?**
The displacement bytes are `B9 00 00 00` → little-endian → `0x000000B9` = **185 decimal**.

**Q2e: What address does CPU add displacement to?**
The CPU adds the displacement to the address of the NEXT instruction: `0x449E71 + 6 = 0x449E77`.
So destination = `0x449E77 + 0xB9 = 0x449F30`. The answer to "what address" is **0x00449E77**.

### 2024 Q4 — rep movs and Stack Arguments

```asm
00449EEF  81 EC 0C 01 00 00    sub  esp, 10Ch     ; allocate 0x10C bytes
00449EF5  B9 43 00 00 00       mov  ecx, 43h      ; counter = 0x43
00449EFA  BE 78 3F 4D 00       mov  esi, 4D3F78h  ; source address
00449EFF  8B FC                mov  edi, esp       ; destination = stack
00449F01  F3 A5                rep movs dword ptr es:[edi], dword ptr [esi]
00449F03  E8 6A 6F FF FF       call 00440E72
00449F08  81 C4 10 01 00 00    add  esp, 110h
```

**Q4a: Stack space for arguments?**
The `add esp, 110h` after the call cleans up `0x110` bytes. But one of those was the `push eax` before `sub esp, 10Ch`. So: `0x10C + 4 = 0x110` bytes total. **Answer: 0x110 bytes** (or 272 bytes).

**Q4b: Bytes copied by rep movs?**
ECX = `0x43` = 67 decimal. `rep movsd` copies ECX dwords = `67 × 4 = 268 bytes = 0x10C bytes`.

**Q4c/d: Accessing arguments inside the called function?**
Arguments were pushed in this order: first the `push eax` (which becomes the LAST argument since stack is LIFO), then `sub esp, 10Ch` copies an object. The rep movs copies data starting at ESP, which is the "first" thing on the stack. Inside the called function with standard cdecl prologue:
- `[ebp + 8]` = first argument (the copied object at the top of the argument block)
- The `push eax` value would be at `[ebp + 8 + 0x10C]` = `[ebp + 0x114]`

Actually, for this question: the first argument of the function call (not first pushed to stack) starts at `[ebp + 8]`. The second argument (the eax that was pushed first before sub esp) is at `[ebp + 8 + 0x10C]` = **`[ebp + 0x114]`**.

### 2024 Q9 — thiscall Convention Cleanup

```asm
00449DA9  B9 2B 72 4D 00    mov  ecx, 4D722Bh
00449DAE  E8 C1 78 FF FF    call 00441674
```

**What value should be added to ESP upon return?**

The `mov ecx` passes `this` pointer in ECX — this is the **`__thiscall`** convention. In `__thiscall`, the callee cleans the stack. Since only ECX was used (no pushes for arguments), **nothing (0)** needs to be added to ESP by the caller. The absence of an `add esp, N` after the call confirms this.

**Answer: 0** (nothing added to ESP)

### 2021 Q5 — call $+5 Trick

```asm
FUNC #1:
401013  E8 00 00 00 00    call  $+5
401018  80 04 24 05       add   byte ptr [esp], 8
40101C  C3                ret
```

**Q5a: What does call $+5 call?**
`$+5` means "current address + 5" = `0x401013 + 5 = 0x401018`. But the actual call destination is calculated as: next_instruction + offset = `0x401018 + 0x00000000 = 0x401018`. **It calls 0x401018** — the very next instruction. The purpose is to push the return address (`0x401018`) onto the stack.

**Q5b: Return address pushed by call $+5?**
The return address = address of next instruction after call = **0x401018**.

**Q5c: When FUNC #1 returns, where does it go?**
After the call, `[esp]` = `0x401018`. Then `add byte ptr [esp], 8` adds 8 to the lowest byte: `0x18 + 0x08 = 0x20`. So `[esp]` becomes `0x401020`. The `ret` pops this into EIP. **Returns to 0x401020** — which is inside FUNC #2 (skipping its prologue!).

**Q5d: FUNC #2 with argument = 2?**
`imul eax, 2Ah` → `2 × 0x2A = 2 × 42 = 84 = 0x54`. **Return value: 0x54**.

### Static Variables vs. Local Variables — Storage

- **Static variables** are stored in **program memory** (`.data` section), NOT on the stack. They persist across function calls.
- **Local variables** are stored on the **stack**. They exist only during the function's execution.
- **Global variables** are stored in **program memory** (`.data` section), same as statics.
- **Dynamic allocations** (`malloc`/`new`) are stored on the **heap**.

### 2021 Q16 — Disk Storage of Variables

```c
char *gWords[] = { "good luck", "good night", "good bye", "good riddance", "good dog" };
int func(char *ptr, int length) {
    static short int count = -1;
    int ii = 0;
    ...
    return -1;
}
```

**Q16a: Bytes on disk for gWords?**
5 pointers × 4 bytes = **20 bytes**. (The strings themselves are also on disk in `.rdata`, but gWords itself is just the pointer array.)

**Q16b: Bytes on disk for static variable count?**
`short int` = 2 bytes. Static variables are initialized and stored in `.data`. **Answer: 2 bytes.**

**Q16c: Bytes on disk for local variable ii?**
Local variables are NOT stored on disk — they only exist on the stack at runtime. **Answer: 0 bytes.**

**Q16d: Hex value in EAX before returning -1?**
`return -1` → EAX = -1 = **0xFFFFFFFF** in 32-bit 2's complement.

### Instructions Not Followed by Executable Code

Out of `jmp, push, mov, call, ret, jne`:
- **`jmp`** and **`ret`** are unconditional transfers of control. The bytes immediately following them are NOT necessarily executable code (they could be data, or the target of another jump).
- `push`, `mov`, `call`, `jne` — all of these ARE followed by executable code (call returns to the next instruction; jne either jumps or falls through to the next instruction).

---

## QUICK REFERENCE CHEAT SHEET

### Hex Math Shortcuts
- `0x10` = 16, `0x20` = 32, `0x40` = 64, `0x44` = 68, `0x80` = 128
- `0x100` = 256, `0x110` = 272, `0x200` = 512, `0x400` = 1024
- `0x1000` = 4096 (4K), `0x10000` = 65536 (64K)

### Common ASCII Values
- `0x00` = NULL, `0x20` = space, `0x21` = '!', `0x30-0x39` = '0'-'9'
- `0x41-0x5A` = 'A'-'Z', `0x61-0x7A` = 'a'-'z'

### Register Sizes
- EAX (32-bit) → AX (16-bit) → AH (high 8) + AL (low 8)
- Same pattern for EBX/BX/BH/BL, ECX/CX/CH/CL, EDX/DX/DH/DL

### PE Section Quick ID
- `.text` → executable code (entrypoint lives here)
- `.rdata` → read-only data (strings, constants)
- `.data` → read-write data (global/static variables)
- `.idata` → import directory (DLL imports)
- `.rsrc` → resources (icons, version info)
- `.textbss` → uninitialized code/data section
- `.reloc` → relocation table

### XOR Patterns
- `XOR EAX, EAX` → sets EAX to 0 (faster than `mov eax, 0`)
- `XOR reg, 0xFF` followed by `ADD reg, 1` → equivalent to `NEG reg`

### Key Formulas
- **Relative offset** = `destination - address_of_next_instruction`
- **Virtual Address** = `Image Base + RVA`
- **Array element address** = `base + (index × element_size)`
- **Aligned size** = `ceil(actual_size / alignment) × alignment`
- **Unused virtual space** = `aligned_size - actual_size`
- **Stack parameter n** (cdecl) = `[ebp + 4 + (n × 4)]` where n starts at 1

---

*Good luck on Wednesday, J. You've got this.*

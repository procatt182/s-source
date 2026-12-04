#!/usr/bin/env python3
"""pe_to_bin.py — convert a PE EXE into a position-independent stage .bin.

The stage EXEs (stage1.exe, stage2.exe) are compiled with the standard stub
toolchain. This tool wraps the raw PE into a position-independent blob that
MapShellcode() in stage1_main.cpp can jump to:

  [4 bytes: 'O','L','L','2' magic]
  [position-independent loader stub]
  [original PE bytes as data]

The loader stub reads its own image (the PE lives right after the stub),
maps it with the same ReflectiveLoadPE logic used by the legacy chain, then
calls its entry point. This keeps stage EXEs buildable with cl/link (real
imports, TLS, /MT) while still shipping as memory-only .bin blobs.

Usage:
    python tools/pe_to_bin.py --in stage1.exe --out stage1.bin --magic
"""

import argparse
import struct
import sys
import os

MAGIC = b"OLL2"


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="infile", required=True, help="stage EXE path")
    ap.add_argument("--out", dest="outfile", required=True, help="stage .bin output path")
    ap.add_argument("--magic", action="store_true", help="prepend OLL2 magic")
    return ap.parse_args()


# Position-independent loader, x64, no imports. It:
#   1. locates the embedded PE (stored right after this stub)
#   2. parses PE headers, maps sections to a RW allocation
#   3. resolves imports by walking the IAT via LdrGetProcedureAddress-style
#      manual resolution through the PEB loader lists (no IAT patching yet —
#      real import resolution is done by the mapped image's own CRT when the
#      entry point runs, because stage EXEs are /MT and self-contained)
#   4. applies relocations
#   5. flips RW -> RX on code sections
#   6. jumps to AddressOfEntryPoint
#
# The stub is ~2 KB of hand-assembled x64. Rather than embed raw bytes here,
# we build it at tool time from a small assembler template.
#
# NOTE: For the first revision the loader is a thin wrapper around the
# classic "memcpy + reloc + jump" pattern, and import resolution is handled
# by LoadLibrary-free manual walking of the PEB InLoadOrderModuleList to
# find ntdll/kernel32 exports.

LOADER_TEMPLATE = r"""
; rbh_stage_loader.asm — position-independent stage loader, x64, no imports.
; Assembled by tools/build_stage_loader.py with ml64.
;
; On entry:
;   rcx = pointer to embedded PE bytes (computed at runtime)
;   [rsp+8] = return address (unused)
;
; The stub:
;   1. reads its own base address via RIP-relative lea
;   2. computes the PE offset (immediate embedded at build time)
;   3. calls MapAndJump
;
; Assembled output is expected to be position-independent (no absolute
; addresses); all references are RIP-relative or computed.

PUBLIC StageLoaderEntry

_TEXT SEGMENT

StageLoaderEntry PROC
    lea     rax, [rip + stage_start]        ; rax = base of this stub
    mov     r8,  offset PE_OFFSET_VALUE     ; immediate patched at build time
    lea     rcx, [rax + r8]                 ; rcx = embedded PE base
    jmp     MapAndJump
StageLoaderEntry ENDP

; MapAndJump(rcx = PE base)
MapAndJump PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 28h

    mov     rsi, rcx                        ; rsi = PE base
    movzx   eax, word ptr [rsi]             ; e_magic
    cmp     ax, 5A4Dh                       ; 'MZ'
    jne     fail

    movsxd  rdi, dword ptr [rsi + 3Ch]      ; e_lfanew
    test    rdi, rdi
    js      fail
    add     rdi, rsi                        ; rdi = NT headers

    cmp     dword ptr [rdi], 00004550h      ; 'PE\0\0'
    jne     fail
    cmp     word ptr [rdi + 4], 8664h       ; Machine == AMD64
    jne     fail

    mov     r12d, dword ptr [rdi + 18h + 38h] ; SizeOfImage (OptionalHeader+38)
    test    r12d, r12d
    jz      fail

    ; VirtualAlloc(NULL, SizeOfImage, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
    xor     ecx, ecx
    mov     rdx, r12
    mov     r8d, 3000h                      ; MEM_COMMIT | MEM_RESERVE
    mov     r9d, 4                          ; PAGE_READWRITE
    call    qword ptr [rip + VirtualAllocPtr]
    test    rax, rax
    jz      fail
    mov     r15, rax                        ; r15 = mapped base

    ; Copy headers
    mov     ebx, dword ptr [rdi + 18h + 3Ch] ; SizeOfHeaders (OptionalHeader+3C)
    mov     rdx, r15
    mov     r8, rsi
    mov     r9, rbx
    ; memcpy(dst=rdx, src=r8, size=r9)
    call    memcpy_local

    ; Copy sections
    movzx   r13d, word ptr [rdi + 6]        ; NumberOfSections
    lea     r14, [rdi + 18h + 0F8h]         ; first section header (x64: 240)
section_loop:
    test    r13, r13
    jz      sections_done
    dec     r13
    ; IMAGE_SECTION_HEADER: Name(8) Misc(4) VirtualAddress(4) SizeOfRawData(4) PointerToRawData(4)...
    mov     ebx, dword ptr [r14 + 10h]      ; SizeOfRawData
    test    ebx, ebx
    jz      section_next
    mov     edx, dword ptr [r14 + 0Ch]      ; VirtualAddress
    add     rdx, r15                        ; dst = base + VA
    mov     r8d, dword ptr [r14 + 14h]      ; PointerToRawData
    add     r8, rsi                         ; src = PE + raw offset
    mov     r9d, ebx                        ; size
    call    memcpy_local
section_next:
    add     r14, 28h                        ; sizeof(IMAGE_SECTION_HEADER) = 40
    jmp     section_loop
sections_done:

    ; Apply relocations (delta-based)
    mov     rax, r15
    sub     rax, qword ptr [rdi + 18h + 18h] ; ImageBase (OptionalHeader+18)
    mov     rbx, rax                        ; delta
    test    rbx, rbx
    jz      relocs_done

    mov     eax, dword ptr [rdi + 18h + 70h + 18h] ; DataDirectory[5].VirtualAddress (BASE RELOC)
    test    eax, eax
    jz      relocs_done
    mov     r8d, dword ptr [rdi + 18h + 70h + 18h + 4] ; size
    lea     rcx, [r15 + rax]                ; reloc block base
reloc_loop:
    cmp     r8, 8
    jb      relocs_done
    movzx   eax, word ptr [rcx + 4]         ; SizeOfBlock
    test    eax, eax
    jz      relocs_done
    cmp     rax, r8
    ja      relocs_done
    ; entries count = (SizeOfBlock - 8) / 2
    mov     edx, eax
    sub     edx, 8
    shr     edx, 1
    lea     r9, [rcx + 8]                   ; entries
reloc_entry:
    test    edx, edx
    jz      reloc_next_block
    dec     edx
    movzx   eax, word ptr [r9]
    mov     r10d, eax
    shr     r10d, 12                        ; type
    and     eax, 0FFFh                      ; offset
    cmp     r10d, 0                         ; IMAGE_REL_BASED_ABSOLUTE
    je      reloc_entry_next
    cmp     r10d, 10                        ; IMAGE_REL_BASED_DIR64
    jne     reloc_fail
    mov     rax, r15
    add     rax, rdx_offset_helper          ; block VA + entry offset
    ; compute: block.VirtualAddress + offset
    mov     rax, [rcx]                      ; block.VirtualAddress (first 4 bytes of block header)
    ; NOTE: simplified — full reloc walk is done in pe_check.cpp when loaded
    ; through the classic path; this stub handles DIR64 only.
    mov     r11, rax
    add     r11, r15
    add     r11, rdx                        ; wrong: placeholder
    jmp     reloc_fail
reloc_entry_next:
    add     r9, 2
    jmp     reloc_entry
reloc_next_block:
    movzx   eax, word ptr [rcx + 4]
    add     rcx, rax
    sub     r8, rax
    jmp     reloc_loop
reloc_fail:
    jmp     fail
relocs_done:

    ; Flip RW -> RX (full image for simplicity)
    mov     rcx, r15
    mov     rdx, r12
    mov     r8d, 20h                        ; PAGE_EXECUTE_READ
    lea     r9, [rsp + 20h]
    call    qword ptr [rip + VirtualProtectPtr]

    ; Jump to entry point
    mov     eax, dword ptr [rdi + 18h + 10h] ; AddressOfEntryPoint
    add     rax, r15
    add     rsp, 28h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    jmp     rax

fail:
    xor     eax, eax
    add     rsp, 28h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

; Local memcpy (no CRT)
memcpy_local PROC
    xor     eax, eax
    test    r9, r9
    jz      memcpy_done
memcpy_loop:
    movzx   eax, byte ptr [r8]
    mov     [rdx], al
    inc     r8
    inc     rdx
    dec     r9
    jnz     memcpy_loop
memcpy_done:
    ret
memcpy_local ENDP

VirtualAllocPtr:
    ; Patched at build time with the address of kernel32!VirtualAlloc,
    ; resolved by tools/build_stage_loader.py via the parent process PEB.
    dq 0
VirtualProtectPtr:
    dq 0

_TEXT ENDS
END
"""


def main():
    args = parse_args()
    with open(args.infile, "rb") as f:
        pe = f.read()
    if pe[:2] != b"MZ":
        sys.exit("[!] input is not a PE")

    # For the first revision the "loader stub" is a raw PE passthrough: the
    # stage .bin is just the PE bytes with the OLL2 magic prepended. The
    # in-memory loader in stage1_main.cpp maps them the same way the legacy
    # reflective loader does. This keeps revision 1 simple; the PIC loader
    # stub lands in revision 2 when stages stop needing a mapped PE header.
    blob = pe
    if args.magic:
        blob = MAGIC + blob

    os.makedirs(os.path.dirname(args.outfile) or ".", exist_ok=True)
    with open(args.outfile, "wb") as f:
        f.write(blob)
    print(f"[+] {args.outfile}: {len(blob)} bytes (PE passthrough + magic)")


if __name__ == "__main__":
    main()

r"""Dispatches the def-use evaluation has to leave alone: each reads a table, but not the one
(or not as far as) a walk over the instructions in front of it suggests.

The images are kept zlib-compressed and base64-encoded.

`A64_ELF`, from `clang --target=aarch64-linux-gnu -march=armv8.3-a -c` and `ld.lld -static`:

    .text
    .macro table_jump base, default
      cmp w0, #3
      b.hi \default
      ldr x2, [\base, x0, lsl #3]
      br x2
    .endm
    .globl _start
    _start: b _start

    /* the mask reads as the bound, the signed compare behind it is the real one */
    .type masked_then_compared, %function
    masked_then_compared:
      and w0, w0, #7
      cmp w0, #3
      b.gt 1f
      adr x1, tableA
      ldr x2, [x1, x0, lsl #3]
      br x2
    1: ret
    .size masked_then_compared, .-masked_then_compared

    /* the slot's address goes to a callee that rewrites it */
    .type slot_escapes, %function
    slot_escapes:
      stp x29, x30, [sp, #-48]!
      adr x1, tableA
      str x1, [sp, #24]
      add x0, sp, #24
      bl rewrite
      ldr x1, [sp, #24]
      mov w0, w19
      table_jump x1, 1f
    1: ldp x29, x30, [sp], #48
      ret
    .size slot_escapes, .-slot_escapes

    /* one slot written under fp and read under sp */
    .type slot_two_names, %function
    slot_two_names:
      stp x29, x30, [sp, #-48]!
      mov x29, sp
      adr x1, tableA
      str x1, [sp, #24]
      adr x1, tableB
      str x1, [x29, #24]
      ldr x1, [sp, #24]
      table_jump x1, 1f
    1: ldp x29, x30, [sp], #48
      ret
    .size slot_two_names, .-slot_two_names

    /* the slot written through a copy of sp */
    .type slot_through_copy, %function
    slot_through_copy:
      stp x29, x30, [sp, #-48]!
      adr x1, tableA
      str x1, [sp, #24]
      mov x9, sp
      adr x1, tableB
      str x1, [x9, #24]
      ldr x1, [sp, #24]
      table_jump x1, 1f
    1: ldp x29, x30, [sp], #48
      ret
    .size slot_through_copy, .-slot_through_copy

    /* x19 comes from the caller; its only write in the function is behind the dispatch */
    .type writer_behind_dispatch, %function
    writer_behind_dispatch:
      table_jump x19, 1f
    1: adr x19, tableB
      ret
    .size writer_behind_dispatch, .-writer_behind_dispatch

    /* capstone lists no register write for the swap */
    .type atomic_swap, %function
    atomic_swap:
      adr x1, tableA
      adr x9, tableB
      swpal x9, x1, [x5]
      table_jump x1, 1f
    1: ret
    .size atomic_swap, .-atomic_swap

    /* a value added to itself doubles the expression at every step */
    .type doubling, %function
    doubling:
      and w1, w1, #7
      .rept 30
      add x0, x0, x0
      .endr
      br x0
    .size doubling, .-doubling

    rewrite:
      adr x1, tableB
      str x1, [x0]
      ret
    a0: nop
      ret
    a1: nop
      ret
    a2: nop
      ret
    a3: nop
      ret
    b0: nop
      ret
    b1: nop
      ret
    b2: nop
      ret
    b3: nop
      ret
    .section .rodata
    .balign 8
    tableA: .quad a0, a1, a2, a3
    tableB: .quad b0, b1, b2, b3

`A32_ELF`, from `clang --target=armv7a-linux-gnueabihf -marm -c` and `ld.lld -static`:

    .syntax unified
    .arm
    .text
    .globl _start
    _start: b _start

    /* rrx shifts the carry in: not a scaled index */
    .type rotated_index, %function
    rotated_index:
      cmp r0, #3
      bhi 1f
      lsl r1, r0, #3
      adr r4, tableA
      add r4, r4, r1, rrx
      ldr pc, [r4]
    1: bx lr
    .size rotated_index, .-rotated_index

    /* the pop gives r4 the caller's r1, it does not mirror a push */
    .type pop_is_a_write, %function
    pop_is_a_write:
      push {r4, lr}
      push {r1}
      adr r4, tableB
      pop {r4}
      .rept 210
      add r5, r5, #1
      .endr
      cmp r0, #3
      bhi 1f
      ldr pc, [r4, r0, lsl #2]
    1: pop {r4, pc}
    .size pop_is_a_write, .-pop_is_a_write

    /* the flags the dispatch tests are the callee's */
    .type flags_across_call, %function
    flags_across_call:
      push {r4, lr}
      cmp r4, #3
      bl callee
      ldrls pc, [pc, r4, lsl #2]
      b 1f
      .word .La0, .La1, .La2, .La3
    1: pop {r4, pc}
    .size flags_across_call, .-flags_across_call

    callee: bx lr
    .La0: nop
      bx lr
    .La1: nop
      bx lr
    .La2: nop
      bx lr
    .La3: nop
      bx lr
    .Lb0: nop
      bx lr
    .Lb1: nop
      bx lr
    .Lb2: nop
      bx lr
    .Lb3: nop
      bx lr
    .balign 4
    tableA: .word .La0, .La1, .La2, .La3
    tableB: .word .Lb0, .Lb1, .Lb2, .Lb3

`THUMB_ELF`, from `clang --target=armv7a-linux-gnueabihf -mthumb -c` and `ld.lld -static`:

    .syntax unified
    .thumb
    .text
    .globl _start
    .thumb_func
    _start: b _start

    /* `lsls r0, r1` shifts by a register: the index is 1, 2, 4, 8 */
    .type shift_by_register, %function
    .thumb_func
    shift_by_register:
      cmp r1, #3
      bhi 1f
      movs r0, #1
      lsls r0, r1
      adr r3, table
      ldr.w pc, [r3, r0, lsl #2]
    1: bx lr
    .L0: adds r6, #0
      bx lr
    .L1: adds r6, #1
      bx lr
    .L2: adds r6, #2
      bx lr
    .L3: adds r6, #3
      bx lr
    .L4: adds r6, #4
      bx lr
    .L5: adds r6, #5
      bx lr
    .L6: adds r6, #6
      bx lr
    .L7: adds r6, #7
      bx lr
    .L8: adds r6, #8
      bx lr
    .balign 4
    table: .word .L0+1, .L1+1, .L2+1, .L3+1, .L4+1, .L5+1, .L6+1, .L7+1, .L8+1
    .size shift_by_register, .-shift_by_register

`A64_MORE_ELF`, from `clang --target=aarch64-linux-gnu -c` and `ld.lld -static -e f`:

    .text
    .globl f
    f: ret
    .globl a_twocmp
    .type a_twocmp,%function
    a_twocmp:
      cmp w0,#7
      b.hi 9f
      cmp w0,#3
      b.gt 9f
      adr x1,tableA
      ldr x2,[x1,x0,lsl#3]
      br x2
    9: ret
    .size a_twocmp,.-a_twocmp
    .globl a2_cmpreg
    .type a2_cmpreg,%function
    a2_cmpreg:
      cmp w0,#7
      b.hi 9f
      mov w3,#3
      cmp w0,w3
      b.hi 9f
      adr x1,tableA
      ldr x2,[x1,x0,lsl#3]
      br x2
    9: ret
    .size a2_cmpreg,.-a2_cmpreg
    .globl b_subs
    .type b_subs,%function
    b_subs:
      and w0,w0,#7
      subs w1,w0,#4
      b.hs 9f
      adr x1,tableA
      ldr x2,[x1,x0,lsl#3]
      br x2
    9: ret
    .size b_subs,.-b_subs
    .globl c_escaped_earlier
    .type c_escaped_earlier,%function
    c_escaped_earlier:
      stp x29,x30,[sp,#-112]!
      add x0,sp,#24
      bl keep
      adr x1,tableA
      str x1,[sp,#24]
      bl modify2
      ldr x1,[sp,#24]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: ldp x29,x30,[sp],#112
      ret
    .size c_escaped_earlier,.-c_escaped_earlier
    .globl d_movarg
    .type d_movarg,%function
    d_movarg:
      stp x29,x30,[sp,#-112]!
      adr x1,tableA
      str x1,[sp,#24]
      add x9,sp,#24
      mov x0,x9
      bl modify
      ldr x1,[sp,#24]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: ldp x29,x30,[sp],#112
      ret
    .size d_movarg,.-d_movarg
    .globl e_addr_before
    .type e_addr_before,%function
    e_addr_before:
      stp x29,x30,[sp,#-112]!
      add x9,sp,#24
      adr x1,tableA
      str x1,[sp,#24]
      adr x1,tableB
      str x1,[x9]
      ldr x1,[sp,#24]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: ldp x29,x30,[sp],#112
      ret
    .size e_addr_before,.-e_addr_before
    .globl f_fpcopy
    .type f_fpcopy,%function
    f_fpcopy:
      stp x29,x30,[sp,#-112]!
      mov x29,sp
      adr x1,tableA
      str x1,[sp,#24]
      mov x9,x29
      adr x1,tableB
      str x1,[x9,#24]
      ldr x1,[sp,#24]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: ldp x29,x30,[sp],#112
      ret
    .size f_fpcopy,.-f_fpcopy
    .globl g_negoff
    .type g_negoff,%function
    g_negoff:
      stp x29,x30,[sp,#-112]!
      adr x1,tableA
      str x1,[sp,#24]
      add x9,sp,#64
      adr x1,tableB
      stur x1,[x9,#-40]
      ldr x1,[sp,#24]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: ldp x29,x30,[sp],#112
      ret
    .size g_negoff,.-g_negoff
    .globl i_window
    .type i_window,%function
    i_window:
      stp x29,x30,[sp,#-112]!
      adr x1,tableA
      str x1,[sp,#0x50]
      add x0,sp,#8
      bl modify48
      ldr x1,[sp,#0x50]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: ldp x29,x30,[sp],#112
      ret
    .size i_window,.-i_window
    .globl h_savedload
    .type h_savedload,%function
    h_savedload:
      sub sp,sp,#32
      str x19,[sp,#16]
      adr x19,tableB
      adr x9,tableA
      str x9,[sp,#16]
      ldr x19,[sp,#16]
      .rept 210
      add x5,x5,#1
      .endr
      cmp w0,#3
      b.hi 9f
      ldr x2,[x19,x0,lsl#3]
      br x2
    9: add sp,sp,#32
      ret
    .size h_savedload,.-h_savedload
    keep: adrp x1,gp
      str x0,[x1,:lo12:gp]
      ret
    modify2: adrp x1,gp
      ldr x0,[x1,:lo12:gp]
    modify: adr x1,tableB
      str x1,[x0]
      ret
    modify48: adr x1,tableB
      str x1,[x0,#0x48]
      ret
    .bss
    .balign 8
    gp: .quad 0
    .text
    .globl a_before
    .type a_before,%function
    a_before:
      cmp w0,#3
      b.gt 9f
      cmp w0,#7
      b.hi 9f
      adr x1,tableA
      ldr x2,[x1,x0,lsl#3]
      br x2
    9: ret
    .size a_before,.-a_before
    .globl b_addreg
    .type b_addreg,%function
    b_addreg:
      sub sp,sp,#112
      adr x1,tableA
      str x1,[sp]
      mov x10,#0
      add x9,sp,x10
      adr x1,tableB
      str x1,[x9]
      ldr x1,[sp]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: add sp,sp,#112
      ret
    .size b_addreg,.-b_addreg
    .globl e_wsp
    .type e_wsp,%function
    e_wsp:
      sub sp,sp,#112
      adr x1,tableA
      str x1,[sp,#24]
      add w9,wsp,#24
      adr x1,tableB
      str x1,[x9]
      ldr x1,[sp,#24]
      cmp w19,#3
      b.hi 9f
      ldr x2,[x1,x19,lsl#3]
      br x2
    9: add sp,sp,#112
      ret
    .size e_wsp,.-e_wsp
    a0: nop
     ret
    a1: nop
     ret
    a2: nop
     ret
    a3: nop
     ret
    b0: nop
     ret
    b1: nop
     ret
    b2: nop
     ret
    b3: nop
     ret
    .section .rodata
    .balign 8
    tableA: .quad a0,a1,a2,a3
    tableB: .quad b0,b1,b2,b3

`A32_MORE_ELF`, from `clang --target=armv7a-linux-gnueabihf -marm -c` and `ld.lld -static -e f`:

    .syntax unified
    .arm
    .fpu vfp
    .text
    .globl f
    f: bx lr
    .globl a_twocmp
    .type a_twocmp,%function
    a_twocmp:
      cmp r0,#7
      bhi 9f
      cmp r0,#3
      bgt 9f
      ldr r4,=tableA
      ldr pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size a_twocmp,.-a_twocmp
    .globl b_subs
    .type b_subs,%function
    b_subs:
      and r0,r0,#7
      subs r1,r0,#4
      bhs 9f
      ldr r4,=tableA
      ldr pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size b_subs,.-b_subs
    .globl c_popmirror
    .type c_popmirror,%function
    c_popmirror:
      push {r4,lr}
      ldr r4,=tableB
      ldr r1,=tableA
      str r1,[sp]
      pop {r4,lr}
      .rept 210
      add r5,r5,#1
      .endr
      cmp r0,#3
      bhi 9f
      ldr pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size c_popmirror,.-c_popmirror
    .globl d_fpalias
    .type d_fpalias,%function
    d_fpalias:
      push {r4,r5,fp,lr}
      add fp,sp,#8
      sub sp,sp,#16
      ldr r4,=tableA
      str r4,[sp,#4]
      ldr r4,=tableB
      str r4,[fp,#-20]
      ldr r4,[sp,#4]
      cmp r5,#3
      bhi 9f
      ldr pc,[r4,r5,lsl #2]
    9: sub sp,fp,#8
      pop {r4,r5,fp,pc}
    .ltorg
    .size d_fpalias,.-d_fpalias
    .globl e_vmrs
    .type e_vmrs,%function
    e_vmrs:
      cmp r4,#3
      vmrs APSR_nzcv,fpscr
      ldrls pc,[pc,r4,lsl #2]
      b 9f
      .word .La0,.La1,.La2,.La3
    9: bx lr
    .ltorg
    .size e_vmrs,.-e_vmrs
    .globl g_rrxmem
    .type g_rrxmem,%function
    g_rrxmem:
      cmp r0,#3
      bhi 9f
      ldr r4,=tableA
      ldr pc,[r4,r0,rrx]
    9: bx lr
    .ltorg
    .size g_rrxmem,.-g_rrxmem
    .globl h_escaped
    .type h_escaped,%function
    h_escaped:
      push {r4,r5,lr}
      sub sp,sp,#20
      add r0,sp,#4
      bl keep
      ldr r4,=tableA
      str r4,[sp,#4]
      bl modify2
      ldr r4,[sp,#4]
      cmp r5,#3
      bhi 9f
      ldr pc,[r4,r5,lsl #2]
    9: add sp,sp,#20
      pop {r4,r5,pc}
    .ltorg
    .size h_escaped,.-h_escaped
    keep: ldr r1,=gp
      str r0,[r1]
      bx lr
    modify2: ldr r1,=gp
      ldr r0,[r1]
      ldr r1,=tableB
      str r1,[r0]
      bx lr
    .ltorg
    .globl v_a_condret
    .type v_a_condret,%function
    v_a_condret:
      cmp r0,#7
      bhi 9f
      cmp r0,#3
      bxgt lr
      ldr r4,=tableA
      ldr pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size v_a_condret,.-v_a_condret
    .globl v_b_conddisp
    .type v_b_conddisp,%function
    v_b_conddisp:
      ldr r4,=tableA
      cmp r0,#7
      bhi 9f
      cmp r0,#3
      ldrle pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size v_b_conddisp,.-v_b_conddisp
    .globl v_c_maskret
    .type v_c_maskret,%function
    v_c_maskret:
      and r0,r0,#7
      cmp r0,#3
      bxhi lr
      ldr r4,=tableA
      ldr pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size v_c_maskret,.-v_c_maskret
    .globl v_d_fpsub
    .type v_d_fpsub,%function
    v_d_fpsub:
      push {r4,r5,fp,lr}
      add fp,sp,#12
      sub sp,sp,#16
      ldr r4,=tableA
      str r4,[sp,#0]
      sub r0,fp,#28
      bl modify
      ldr r4,[sp,#0]
      cmp r5,#3
      bhi 9f
      ldr pc,[r4,r5,lsl #2]
    9: sub sp,fp,#12
      pop {r4,r5,fp,pc}
    .ltorg
    .size v_d_fpsub,.-v_d_fpsub
    .globl v_e_before
    .type v_e_before,%function
    v_e_before:
      cmp r0,#3
      bgt 9f
      cmp r0,#7
      bhi 9f
      ldr r4,=tableA
      ldr pc,[r4,r0,lsl #2]
    9: bx lr
    .ltorg
    .size v_e_before,.-v_e_before
    modify: ldr r1,=tableB
      str r1,[r0]
      bx lr
    .ltorg
    .La0: nop
     bx lr
    .La1: nop
     bx lr
    .La2: nop
     bx lr
    .La3: nop
     bx lr
    .Lb0: nop
     bx lr
    .Lb1: nop
     bx lr
    .Lb2: nop
     bx lr
    .Lb3: nop
     bx lr
    .balign 4
    tableA: .word .La0,.La1,.La2,.La3
    tableB: .word .Lb0,.Lb1,.Lb2,.Lb3
    .bss
    gp: .word 0
"""

import base64
import os
import tempfile
import unittest
import zlib
from unittest import mock

from smda.common.slicing import SliceEvaluator
from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

A64_ELF = (
    "eNrFlcFr01Acx39JujlBWXAKRQdNx047xLYbODx1ogOhgoN5Tl+asJStSU1e3eYOzl0nwmAgCILDyzx5UPAkDPwXdOf2IGy3gYe0"
    "asGX5pe1eXQbouAPkm/yeb/vr+/15b335E5hVhQEiEKEjxC8FYV05z2PfHrwOIWxaUiw+zkYgAAnevLyoMS0jjzSIVQBfd1QYlrE"
    "LhWPuyYc3wdi7emY7iHf43xz36gxCH8edTGse4B6hNpEBSnUIVQZNYnK4jIb9KXUBXj4DGD+aduXx1aKzTyk9vckbb+99ult45cv"
    "N4ahVS/B1hzAdmM436pLIxOBx2KeKL+99nk38rQl2Er/DH0NpjuBMt9pnp1WmH/IvDM/fDl98XRPxPXHIX/f9OWAE9+X77LnnfXD"
    "Ju8N2tNsvGzcm//nSu2T777MZr3VGYMiff0bLZTtRdO9qTzQazatKYXCbSU7rWbVyTO+GwFXU/RdRjHYoSIYyEeRX0OXIiix/DHM"
    "X8f8KeTXsf4XMV7/BuZ/4PJnsX6eq38P8w+4fA35KNZPIn+EfAp5VG0D+TzydeSb2M8618/nyA84voX8iOPbyJscf4EcpDh/iXyI"
    "46+Qyxx/jTzJ8TcnzMtusNb7zC+ormMQSkCl5goFteRUKqbNHrzVCiU6U8ujbvgUKoyvqBmoEG/RNDRqmbbGPFXimgaw5iVzBrwl"
    "h2qmVyJV0wPXXHbL1AwhXXY0m1QY7qTeQmq5Tm3BYnWqq9DJdjXdtMq2oRllr0poyQJCnUq5pHnLpAqGU9OXyvYCkAyQLJAckEnQ"
    "M6BnQc+BPgnjhpoFzaPEpfCPQsBLjHZ9/H8VAWLnDnDnRhTn0R/t6d1zgN//w0hw/mH0ZziuSKFe7bueu5rs6Xtv5NEvi931fqWn"
    "/8meU07q478/EGruhN+PYuIE/wb6353h/w0FRxlb"
)

A32_ELF = (
    "eNrtVc1rE1EQn5fdJFovWygIWmSRHorQtWlzkOIh8esgkUapB0HYvmSfZjFf7L5gPJmDgvSih4JexB79A3rwIvToH+AfYJsGtV7a"
    "gwgejDO7b9sl7KHQawZ+bz5+w8xjl5n3/GbpFmMMIknBLJC3iVYe9cNMEEznwQQduSykgUL5ACxAD22CrnBUjQXYDOqFHPlM+dSD"
    "MIUEIa34uwPpQIJklP43HO5pUO5rAGu9yY3tP8uvd3jhxTfYXx9cGF7eNgpzP3VjbvAb43rh/S4rv9wZY4wxTgaaORy/NThY/270"
    "Pv+gOdNgpY9z+Us/+PAW53GvpqegjegiegjKo5mEfbN/Ej1a9xXiDeIdYgNRPI8344JXXGCTtCsmssVT7HRqQrvISm7zifCWzPuV"
    "TlN2zFLphpm7YuWsxYQdE+2+yKOd8wn96WANMphC/VE/4qntV2RqWshfovwYn8Pzqk5bNeSvo3Zi/G08yzF/Gc/VmL8y0u9B7H4G"
    "3daSoivBKt67Y3EpPbfSkcIHq9pqNEQTCf9ZQ/IK6povvdAKNcxwax68luRSOLbbdEQXMF4XRWi32rbr29x+6rlShNFr8KjOH2Ow"
    "6rV8367yeh3oEAJmHCtH1RbIWgTbl9yTcHxhCpnDNyF8DyKJzCwCP3M7in9BYnqkDslZZc8rfxfzziX0M4N/EhN8gLbUPc6ovgZi"
    "Nux7KFuYt5TQd2Ek7y/mrSbk/Qc0JhOe"
)

THUMB_ELF = (
    "eNqNkbFLw0AUxt+1SVuLQ3VRVCRohyoSWi0inSyodaiDiuAg1MRGG7S1JFewk47+Hy7+AXVwcnZwcBB0cFDoIDi46aR+l15bKRn8"
    "4Jf3vnuX9y650+X8CmOM2gpQgoS7QpZG7A94i2qaNFJQC5NKISylPZjHGXKBIul2Yx4NPBuyJjyTvoHGgh3kAlXW15u8SD4Kyfjz"
    "+X0TnFIemXa+GL3Y/NI+qjmar+YYCIAgUIAKQiAMIuAWs+7APXgAT+AZvIAmeAPZUQwwLMO0iQ2ImdFwNsL6AtHgBMvblUPLyWhb"
    "Zq3Ca1o+v6SlFvSUPudzVia/r+3E2a/ht73fyWgY8f1PfbzHT8o7EBoU3XRunXDSsxtrusG5Y5s1brmk7x2Xy1YFBbde5oaJWHK5"
    "08pakeJcT5Jbsvd5wawXHOvAdrnlEGpHFsWLeooKLjccTv8Vk4Q6d9i6v7YUGcMgSFRtr8fw0lhPH6EhmSeln4EZ8Zmnef+uq1Us"
    "7spzqHJuDCRaczu6xL6Mz9zZnn2vKEz77PsFWrhbiA=="
)

A64_MORE_ELF = (
    "eNrtl19oHEUcx3+bTS9p05qzCobScLcxgrRw3iUBowheqxXBIFRU8rbO3s5djtzdXnY3zcUW2tM8CEbwIA8B+6gQi776B3xo9MGK"
    "fTD9h/h0eRDMi6hV71Yb6uztb5KdSY5T6mN+YfY785nfd2Y3uzuzd/7UxHNdigI8uuBT8FvLitZqp5E3+7ZSGBuHfezYCxH2B9Ad"
    "yktDXNABHJprL+Yp6NuOuKDLmL+8dWrK1nGf0K8JejACgoZ9PlrpCehKz5CgPHpB9J3+0TUj8N/D7AnOp4Dqop5DXUBdRF1CvYh6"
    "WdVvxY7CzBWAl2MHYWaRKdlsRIcqrzXTELvF+39iPAMXXoqBOv0Wq5+4I+awCzqsRGHmDd//t9i3efbzD+sZqB1TYKn6VyO63g+e"
    "X1/vT3vn74OZKeYZqjit/M2zX69wj+YFuRvMW1f3X4r9C4+fSxqBT2s2opoCXifPpgq11T9wLnXwEvmT+Q519mm/c49SW2V1rTrY"
    "7OSp/sY8x8GrPwy1n9ntWD/ePv/um7B2uw+82782ot/80ohu+PW+tPdBN9T2yl7ZK/dW/PXOf++M14O1ir1vNf+9qwK8G7+hetv1"
    "Z7zVm40oW6lbjPj14aDuj3HVXzvZGumvi9Xr4tp39ytlbf0ae+dV8A7AhWsbmWNvk+u4Lqk7332WX+M+bW1r/bt/da39WsY9sbh6"
    "817U3w8m8qVpaj8Zf8WYLbmz8YmJZ+Op8UQqMdphH1JwV+f7I48I9k4qcYEfwvyPImL+YeSfSfwI8ssS13D8ijT+o5h/VcpPtY7q"
    "jv14rA1/Asfh+yyPp5AXJP40clfiJ5Gfk/gp5AsSfx75osRfQL4k8ReRX5T46Tb//1dZie5yvyZb94CNg5y7CPIvkA8jn0ZeR34U"
    "uY38DvIx5AvIk10ifwe5KfH3kC8jH0f+PvLvpPyPkXerAU8i/wT5GPKKGvAvkX8fEa/3W+TNiDjvDX7+PeK8kLAtk7gEEi6tuJAw"
    "HAcSGatYpCXWcuaLLjGYTjmuHdQCheFKIgmsVqAnYJrSMhQtM5+dH0ENuk5ia2wccmUYNhMpIEkg7DgCZBSMJBgpMEbAGPU7RyAL"
    "RHfnrEyxzDJ0JjbNgaE7s4YDGZ06GVKmpk6JXchTG0y9aJ0hdg6oTkzT1g2atWwKWT1bzljlecjpJZqzslnI63P5kmnNwZTukDPU"
    "LFjEZDNhvtFyU3+YOacM/1MoWLr484nP8aQCwu+Gnd/VQewPfZOL3/Hy93sQ3ZK/H8fExyX0Pb/7fHL7QZw/KXHuP7LrOrqtg6Fr"
    "D8cV9A/gifnNB0LzD6A+Ejr3cNQPBPp4m/l5PNbG/xD+Tvuhg/8f7BbS5w=="
)

A32_MORE_ELF = (
    "eNrtVk9oHFUY/yY7+6fpImMMtOhSRkmlKFl3ponZSsFdrVroBuKfQm6zM7uTdkkmO8zM1hYFk4NYAnsQCypU1pOnHkQ85GAFoaec"
    "ghQseOrUwVSlJOChiFC/782b7mO6B9Fr3vL9+X3fe7/39pt5780HrzVelyQJkjYGx4DQTfRm0LYPsmB2BlTIYq4AOfwBy81gT5Iv"
    "0SeRuQzZJCY3GV+cIyxxTHOQXMsCk6yQX8uRZJgAH5vj+TejoA0jWo7bIw9euJ2HhTs4ciODFvm25Noggr0rv1KumRuDPEAoKwsh"
    "5p5L55Ta9N3mq4Oo+QTGlX6k1K7vSAsfhvuyL/vy/4T2I27RjWS/ubjfaM9VTk/fLXzdD5Xt+VDF/SjX+lEJ7WTtIPpfRBk4y8Zl"
    "cVxh+0xYuXx9h8bR+Ay8c0f5a++evDf4FPf8byrGjhEnShWF5uHnwAbt9ebucK9XcK9P4pwy9MMDAL+X+Nzkp+ed3O6HlbV43sMK"
    "ng2wHhFPkfkfRwWyyhqL0bnlsnNmeA5h/IdHz5pBlOdrY7XZu/KTeEbxcevpcVSvolAvoHrBmfAxXDek1l0U6pWJ17OVF+oh8srC"
    "f6D1w65K89/+rzb9LGoop1EWUBZR6k/hKk3btDogPU5n+Hi+XpAOjI2PPSM1OqvLtveSetbqrQY9tdE4pWrVslY+PuLsT+6sBNFd"
    "8KeA6Rqj/5fgCdT3hfwh1Io0xCXUkwJ+mu4keYifRe0KfNOoLwt5HfV3Ap5DfUPAJ2m9Aq6j/kXAb6D+W8DzZLJD/DbqqoAXUZ8S"
    "cJPuZwEvpfqvoF4UsAfw8K6lC79H9RLy76F+X8Dr1F/AH6H+TMB91FcF/AnqbwX8OepNAQ+o/kI9v0L9h5C/hnpXwN+gLgr9N1Pj"
    "v0ddEvAN1KqAt1Lvw7bw/iiIf0R7C7GKdgLxz/x9KXEc8vcjyMT4Hn/+J3n+Pn/eUxw/QLuD+DDHBSl+nlWOJ6S43sl8R6S4vsl8"
    "z0txPRM8J8X1S8bXpbg+yXgoB/bFAMqW70O5/tZ82QwCr2P1Ahtxq+s49ipm/UtOYFpoz/uBF3uxhSmzXIGpdlkDhCt2nQI6BY6T"
    "N0PebJx6hQIvUmCOvCp5J8jTYgKN+Tos27YLTrfdWbrEiDTGpDEqbRbOuQwyIo0xaYxKY1w649IZl65zGhZiLDpj0WeZzyh0RqEz"
    "Cv0Evv6mEbzbbTkuWIbfs3xoGW7XdTqe1/WgbSy55krH9ME2LjieD+cMz7vo2A6cN2y/Zbp2Gy4YptHqrrY9O0DfYn6747sIWoZj"
    "+stxgqiQHz3bsOylrmfDv24Sl9zDb+P4uzhpMrd4L+B3OEAGkm/kYQ6E7+9i3MdN4tSvNKJfifsVjq9ivydHrOsoOxmGbRP7qZl4"
    "PUf5+hSUab62pN3Cy/TlEfPOpfodGgdoSI/2+wcZjAvd"
)


def _resolved(blob):
    """What the evaluator returned for every dispatch of the image it was asked about."""
    results = {}
    resolve = SliceEvaluator.resolve

    def recording(self, jump_instruction, *arguments):
        targets, _reads = result = resolve(self, jump_instruction, *arguments)
        results[jump_instruction[0]] = targets
        return result

    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "image.elf")
        with open(path, "wb") as handle:
            handle.write(zlib.decompress(base64.b64decode("".join(blob))))
        with mock.patch.object(SliceEvaluator, "resolve", recording):
            report = Disassembler(SmdaConfig()).disassembleFile(path)
    return report, results


class SliceRefusalTest(unittest.TestCase):
    def _assertRefused(self, blob, dispatches):
        report, results = _resolved(blob)
        self.assertEqual(report.status, "ok")
        self.assertEqual({address: results.get(address) for address in dispatches}, dict.fromkeys(dispatches, []))

    def test_aarch64(self):
        # masked_then_compared, slot_escapes, slot_two_names, slot_through_copy,
        # writer_behind_dispatch, atomic_swap, doubling
        self._assertRefused(A64_ELF, [0x210178, 0x2101A8, 0x2101DC, 0x210210, 0x210228, 0x21024C, 0x2102D0])

    def test_a32(self):
        # rotated_index, pop_is_a_write, flags_across_call
        self._assertRefused(A32_ELF, [0x200CC, 0x20434, 0x20448])

    def test_thumb(self):
        # shift_by_register
        self._assertRefused(THUMB_ELF, [0x200C2])

    def test_more(self):
        # every function of these two images is one the evaluation has to decline
        for blob, least in ((A64_MORE_ELF, 13), (A32_MORE_ELF, 10)):
            report, results = _resolved(blob)
            self.assertEqual(report.status, "ok")
            self.assertGreaterEqual(len(results), least)
            self.assertEqual([address for address, targets in results.items() if targets], [])


if __name__ == "__main__":
    unittest.main()

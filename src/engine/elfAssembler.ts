export type ElfAbi = 'arm64-v8a' | 'armeabi-v7a' | 'x86_64';

export type VReg =
  | 'v0'
  | 'v1'
  | 'v2'
  | 'v3'
  | 'v4'
  | 'rv'
  | 's0'
  | 's1'
  | 'a0'
  | 'a1'
  | 'a2'
  | 'a3'
  | 'a4';

export type CmpCond =
  | 'eq'
  | 'ne'
  | 'lt'
  | 'le'
  | 'gt'
  | 'ge'
  | 'ult'
  | 'ule'
  | 'ugt'
  | 'uge';

interface RodataEntry {
  name: string;
  align: number;
  bytes: Uint8Array;
}

interface Fixup {
  offset: number;
  kind:
    | 'x64_rel32_code'
    | 'x64_rel32_rodata'
    | 'x64_rel32_bss'
    | 'x64_rel32_got'
    | 'arm64_b26'
    | 'arm64_b19'
    | 'arm64_adrp_add_rodata'
    | 'arm64_adrp_add_code'
    | 'arm64_adrp_add_bss'
    | 'arm64_adrp_ldr_got'
    | 'arm32_b24'
    | 'arm32_pcword_rodata'
    | 'arm32_pcword_code'
    | 'arm32_pcword_bss'
    | 'arm32_pcword_got';
  target: string | number;
  reg?: number;
}

const ARM_COND_CODE: Record<CmpCond, number> = {
  eq: 0,
  ne: 1,
  uge: 2,
  ult: 3,
  ugt: 8,
  ule: 9,
  ge: 10,
  lt: 11,
  gt: 12,
  le: 13,
};

const X64_JCC_OP2: Record<CmpCond, number> = {
  eq: 0x84,
  ne: 0x85,
  ult: 0x82,
  uge: 0x83,
  ule: 0x86,
  ugt: 0x87,
  lt: 0x8c,
  ge: 0x8d,
  le: 0x8e,
  gt: 0x8f,
};

function alignUp(n: number, align: number): number {
  return (n + align - 1) & ~(align - 1);
}

/**
 * Multi-ABI Machine Code Assembler & Self-Contained ELF64/ELF32 Shared Library Linker.
 * Supports arm64-v8a (AArch64), armeabi-v7a (ARMv7 A32), and x86_64 (System V AMD64).
 */
export class ElfAssembler {
  readonly abi: ElfAbi;
  readonly ptrSize: 4 | 8;
  readonly is64: boolean;

  private code: number[] = [];
  private labels = new Map<string, number>();
  private rodataMap = new Map<string, RodataEntry & { offset: number }>();
  private rodataList: (RodataEntry & { offset: number })[] = [];
  private rodataSize = 0;
  private bssSize = 0;
  private bssMap = new Map<string, number>();
  private gotSymbols: string[] = [];
  private gotIndexMap = new Map<string, number>();
  private fixups: Fixup[] = [];
  private anonSeq = 0;

  // Frame state for the current function
  private curFrameStackBytes = 0;
  private curFrameAllocTotal = 0;

  constructor(abi: ElfAbi) {
    this.abi = abi;
    this.is64 = abi !== 'armeabi-v7a';
    this.ptrSize = this.is64 ? 8 : 4;
  }

  newLabel(prefix = 'L'): string {
    return `${prefix}_${this.anonSeq++}`;
  }

  // Register mappings per ABI
  // Note: internal scratch `ip` is NOT part of VReg:
  //   x86_64: r11 is s1, so we reserve rax/rcx/r10/r11 cleanly (scratch: s0=r10, s1=r11, ip=rax when not returning, or handle carefully)
  //   Better: keep a dedicated internal scratch register NOT in VReg:
  //     x86_64: v0=rbx(3), v1=r12(12), v2=r13(13), v3=r14(14), v4=r15(15), rv=rax(0), s0=r10(10), s1=r11(11), ip=r9(9)!
  //             Wait: System V x86_64 6th arg is r9, and we only pass max 5 args (rdi,rsi,rdx,rcx,r8)! So r9 is FREE as internal ip!
  //     arm64:  v0=x19, v1=x20, v2=x21, v3=x22, v4=x23, rv=x0, s0=x9, s1=x10, ip=x16!
  //             arg0..arg4 = x0..x4
  //     arm32:  v0=r4, v1=r5, v2=r6, v3=r7, v4=r8, rv=r0, s0=r9, s1=r10, ip=r12!
  //             arg0..arg3 = r0..r3; arg4 passed on stack [sp, #0] or resolved inside call helpers!
  private regId(r: VReg): number {
    if (this.abi === 'x86_64') {
      switch (r) {
        case 'v0': return 3;  // rbx
        case 'v1': return 12; // r12
        case 'v2': return 13; // r13
        case 'v3': return 14; // r14
        case 'v4': return 15; // r15
        case 'rv': return 0;  // rax
        case 's0': return 10; // r10
        case 's1': return 11; // r11
        case 'a0': return 7;  // rdi
        case 'a1': return 6;  // rsi
        case 'a2': return 2;  // rdx
        case 'a3': return 1;  // rcx
        case 'a4': return 8;  // r8
      }
    } else if (this.abi === 'arm64-v8a') {
      switch (r) {
        case 'v0': return 19;
        case 'v1': return 20;
        case 'v2': return 21;
        case 'v3': return 22;
        case 'v4': return 23;
        case 'rv': return 0;
        case 's0': return 9;
        case 's1': return 10;
        case 'a0': return 0;
        case 'a1': return 1;
        case 'a2': return 2;
        case 'a3': return 3;
        case 'a4': return 4;
      }
    } else {
      switch (r) {
        case 'v0': return 4;
        case 'v1': return 5;
        case 'v2': return 6;
        case 'v3': return 7;
        case 'v4': return 8;
        case 'rv': return 0;
        case 's0': return 9;
        case 's1': return 10;
        case 'a0': return 0;
        case 'a1': return 1;
        case 'a2': return 2;
        case 'a3': return 3;
        case 'a4': throw new Error('arm32 has no 5th arg register a4');
      }
    }
  }

  private get ipReg(): number {
    if (this.abi === 'x86_64') return 9; // r9
    if (this.abi === 'arm64-v8a') return 16; // x16
    return 12; // r12
  }

  private get spReg(): number {
    if (this.abi === 'x86_64') return 4;
    if (this.abi === 'arm64-v8a') return 31;
    return 13;
  }

  private get fpReg(): number {
    if (this.abi === 'x86_64') return 5; // rbp
    if (this.abi === 'arm64-v8a') return 29; // x29
    return 11; // r11
  }

  // --- Data / BSS / GOT Management ---

  addRodataBytes(name: string, bytes: Uint8Array, align = 8): string {
    if (this.rodataMap.has(name)) return name;
    const off = alignUp(this.rodataSize, align);
    const entry = { name, align, bytes: new Uint8Array(bytes), offset: off };
    this.rodataSize = off + bytes.length;
    this.rodataMap.set(name, entry);
    this.rodataList.push(entry);
    return name;
  }

  addRodataString(name: string, text: string): string {
    const encoded = new TextEncoder().encode(text);
    const z = new Uint8Array(encoded.length + 1);
    z.set(encoded, 0);
    return this.addRodataBytes(name, z, 1);
  }

  addBss(name: string, size: number, align = 8): string {
    if (this.bssMap.has(name)) return name;
    const off = alignUp(this.bssSize, align);
    this.bssMap.set(name, off);
    this.bssSize = off + size;
    return name;
  }

  private ensureGotSymbol(sym: string): number {
    const existing = this.gotIndexMap.get(sym);
    if (existing !== undefined) return existing;
    const idx = this.gotSymbols.length;
    this.gotSymbols.push(sym);
    this.gotIndexMap.set(sym, idx);
    return idx;
  }

  // --- Raw Emit Helpers ---

  private emit8(b: number) {
    this.code.push(b & 0xff);
  }

  private emit32(v: number) {
    this.code.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
  }

  private emit64(v: bigint) {
    const lo = Number(v & 0xffffffffn);
    const hi = Number((v >> 32n) & 0xffffffffn);
    this.emit32(lo);
    this.emit32(hi);
  }

  private emitArmWord(insn: number) {
    this.emit32(insn >>> 0);
  }

  label(name: string) {
    if (this.abi !== 'x86_64') {
      while (this.code.length % 4 !== 0) this.emit8(0);
    }
    this.labels.set(name, this.code.length);
  }

  alignCode(align: number) {
    while (this.code.length % align !== 0) {
      this.emit8(this.abi === 'x86_64' ? 0x90 : 0x00);
    }
  }

  // --- X64 Low-Level ModRM/REX Helpers ---

  private x64Rex(w: number, reg: number, rm: number) {
    const rex = 0x40 | (w ? 8 : 0) | (reg >= 8 ? 4 : 0) | (rm >= 8 ? 1 : 0);
    if (rex !== 0x40) this.emit8(rex);
  }

  private x64RexIdx(w: number, reg: number, idx: number, base: number) {
    const rex =
      0x40 | (w ? 8 : 0) | (reg >= 8 ? 4 : 0) | (idx >= 8 ? 2 : 0) | (base >= 8 ? 1 : 0);
    if (rex !== 0x40) this.emit8(rex);
  }

  private x64ModRmReg(reg: number, rm: number) {
    this.emit8(0xc0 | ((reg & 7) << 3) | (rm & 7));
  }

  private x64ModRmDisp(reg: number, base: number, disp: number) {
    const b3 = base & 7;
    const r3 = (reg & 7) << 3;
    const needSib = b3 === 4; // rsp / r12
    if (disp === 0 && b3 !== 5) {
      // rbp / r13 requires disp8=0
      this.emit8(0x00 | r3 | b3);
      if (needSib) this.emit8(0x24);
    } else if (disp >= -128 && disp <= 127) {
      this.emit8(0x40 | r3 | b3);
      if (needSib) this.emit8(0x24);
      this.emit8(disp & 0xff);
    } else {
      this.emit8(0x80 | r3 | b3);
      if (needSib) this.emit8(0x24);
      this.emit32(disp);
    }
  }

  private x64ModRmIdx(reg: number, base: number, idx: number) {
    const b3 = base & 7;
    const i3 = idx & 7;
    if (idx === 4) throw new Error('x64 index register cannot be rsp');
    const r3 = (reg & 7) << 3;
    const sib = (i3 << 3) | b3;
    if (b3 === 5) {
      this.emit8(0x44 | r3);
      this.emit8(sib);
      this.emit8(0x00);
    } else {
      this.emit8(0x04 | r3);
      this.emit8(sib);
    }
  }

  // --- Low-Level Physical-Register Primitives (used internally & by VReg ops) ---

  private movPhys(dst: number, src: number) {
    if (dst === src) return;
    if (this.abi === 'x86_64') {
      this.x64Rex(1, src, dst);
      this.emit8(0x89);
      this.x64ModRmReg(src, dst);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0xaa0003e0 | (src << 16) | dst);
    } else {
      this.emitArmWord(0xe1a00000 | (dst << 12) | src);
    }
  }

  private movImmPhys32(dst: number, u32Val: number) {
    const u = u32Val >>> 0;
    if (this.abi === 'x86_64') {
      if (u === 0) {
        this.x64Rex(0, dst, dst);
        this.emit8(0x31);
        this.x64ModRmReg(dst, dst);
      } else {
        if (dst >= 8) this.emit8(0x41);
        this.emit8(0xb8 + (dst & 7));
        this.emit32(u);
      }
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x52800000 | ((u & 0xffff) << 5) | dst);
      const hi = (u >>> 16) & 0xffff;
      if (hi !== 0) {
        this.emitArmWord(0x72a00000 | (hi << 5) | dst);
      }
    } else {
      this.emitArmWord(0xe3000000 | (((u >>> 12) & 0xf) << 16) | (dst << 12) | (u & 0xfff));
      const hi = (u >>> 16) & 0xffff;
      if (hi !== 0) {
        this.emitArmWord(0xe3400000 | (((hi >>> 12) & 0xf) << 16) | (dst << 12) | (hi & 0xfff));
      }
    }
  }

  private get ip1Reg(): number {
    if (this.abi === 'arm64-v8a') return 17; // x17 (AAPCS64 IP1, unused by VReg)
    return 12;
  }

  private emitArm32AddSubImmChunks(isSub: boolean, dst: number, src: number, immVal: number) {
    let rem = immVal >>> 0;
    let curSrc = src;
    let emitted = false;
    // Decompose into non-overlapping 8-bit chunks aligned to even bit positions (0, 8, 16, 24).
    // ARM rotated imm12 encoding: ror_field = (32 - shift) / 2 mod 16.
    for (const shift of [24, 16, 8, 0]) {
      const byte = (rem >>> shift) & 0xff;
      if (byte === 0) continue;
      const rot = shift === 0 ? 0 : (32 - shift) >>> 1;
      const base = isSub ? 0xe2400000 : 0xe2800000;
      this.emitArmWord(base | (curSrc << 16) | (dst << 12) | (rot << 8) | byte);
      curSrc = dst;
      emitted = true;
    }
    if (!emitted) {
      this.movPhys(dst, src);
    }
  }

  private emitArm64AddSubImm(isSub: boolean, dst: number, src: number, immVal: number) {
    const u = immVal >>> 0;
    const base = isSub ? 0xd1000000 : 0x91000000;
    if (u <= 0xfff) {
      this.emitArmWord(base | (u << 10) | (src << 5) | dst);
    } else if (u <= 0xffffff) {
      const hi = (u >>> 12) & 0xfff;
      const lo = u & 0xfff;
      // ADD/SUB immediate with shift=1 (lsl #12) handles up to 16 MB with ZERO temp registers
      this.emitArmWord(base | 0x00400000 | (hi << 10) | (src << 5) | dst);
      if (lo !== 0) {
        this.emitArmWord(base | (lo << 10) | (dst << 5) | dst);
      }
    } else {
      const tmp = dst === this.ipReg ? this.ip1Reg : this.ipReg;
      this.movImmPhys32(tmp, u);
      const extOp = isSub ? 0xcb206000 : 0x8b206000;
      const regOp = isSub ? 0xcb000000 : 0x8b000000;
      if (src === 31 || dst === 31) {
        this.emitArmWord(extOp | (tmp << 16) | (src << 5) | dst);
      } else {
        this.emitArmWord(regOp | (tmp << 16) | (src << 5) | dst);
      }
    }
  }

  private addImmPhys(dst: number, src: number, immVal: number) {
    if (immVal === 0) {
      this.movPhys(dst, src);
      return;
    }
    if (immVal < 0) {
      this.subImmPhys(dst, src, -immVal);
      return;
    }
    if (this.abi === 'x86_64') {
      this.movPhys(dst, src);
      if (immVal <= 127) {
        this.x64Rex(1, 0, dst);
        this.emit8(0x83);
        this.x64ModRmReg(0, dst);
        this.emit8(immVal & 0xff);
      } else {
        this.x64Rex(1, 0, dst);
        this.emit8(0x81);
        this.x64ModRmReg(0, dst);
        this.emit32(immVal);
      }
    } else if (this.abi === 'arm64-v8a') {
      this.emitArm64AddSubImm(false, dst, src, immVal);
    } else {
      this.emitArm32AddSubImmChunks(false, dst, src, immVal);
    }
  }

  private subImmPhys(dst: number, src: number, immVal: number) {
    if (immVal === 0) {
      this.movPhys(dst, src);
      return;
    }
    if (immVal < 0) {
      this.addImmPhys(dst, src, -immVal);
      return;
    }
    if (this.abi === 'x86_64') {
      this.movPhys(dst, src);
      if (immVal <= 127) {
        this.x64Rex(1, 5, dst);
        this.emit8(0x83);
        this.x64ModRmReg(5, dst);
        this.emit8(immVal & 0xff);
      } else {
        this.x64Rex(1, 5, dst);
        this.emit8(0x81);
        this.x64ModRmReg(5, dst);
        this.emit32(immVal);
      }
    } else if (this.abi === 'arm64-v8a') {
      this.emitArm64AddSubImm(true, dst, src, immVal);
    } else {
      this.emitArm32AddSubImmChunks(true, dst, src, immVal);
    }
  }

  private loadPtrPhysOff(dst: number, base: number, off: number) {
    if (this.abi === 'x86_64') {
      this.x64Rex(1, dst, base);
      this.emit8(0x8b);
      this.x64ModRmDisp(dst, base, off);
    } else if (this.abi === 'arm64-v8a') {
      if (off >= 0 && off % 8 === 0 && off / 8 <= 0xfff) {
        this.emitArmWord(0xf9400000 | ((off / 8) << 10) | (base << 5) | dst);
      } else if (off >= -256 && off <= 255) {
        this.emitArmWord(0xf8400000 | ((off & 0x1ff) << 12) | (base << 5) | dst);
      } else {
        const tmp = base === this.ipReg ? this.ip1Reg : this.ipReg;
        this.addImmPhys(tmp, base, off);
        this.emitArmWord(0xf9400000 | (tmp << 5) | dst);
      }
    } else {
      if (off >= -4095 && off <= 4095) {
        const u = off >= 0 ? 0x00800000 : 0;
        const abs = Math.abs(off);
        this.emitArmWord(0xe5100000 | u | (base << 16) | (dst << 12) | abs);
      } else {
        const tmp = base === this.ipReg ? dst : this.ipReg;
        this.addImmPhys(tmp, base, off);
        this.emitArmWord(0xe5900000 | (tmp << 16) | (dst << 12));
      }
    }
  }

  private storePtrPhysOff(base: number, off: number, src: number) {
    if (this.abi === 'x86_64') {
      this.x64Rex(1, src, base);
      this.emit8(0x89);
      this.x64ModRmDisp(src, base, off);
    } else if (this.abi === 'arm64-v8a') {
      if (off >= 0 && off % 8 === 0 && off / 8 <= 0xfff) {
        this.emitArmWord(0xf9000000 | ((off / 8) << 10) | (base << 5) | src);
      } else if (off >= -256 && off <= 255) {
        this.emitArmWord(0xf8000000 | ((off & 0x1ff) << 12) | (base << 5) | src);
      } else {
        const tmp = src === this.ipReg || base === this.ipReg ? this.ip1Reg : this.ipReg;
        this.addImmPhys(tmp, base, off);
        this.emitArmWord(0xf9000000 | (tmp << 5) | src);
      }
    } else {
      if (off >= -4095 && off <= 4095) {
        const u = off >= 0 ? 0x00800000 : 0;
        const abs = Math.abs(off);
        this.emitArmWord(0xe5000000 | u | (base << 16) | (src << 12) | abs);
      } else {
        const tmp = src === this.ipReg || base === this.ipReg ? 10 : this.ipReg;
        if (tmp === 10) this.emitArmWord(0xe52da004); // push {r10}
        this.addImmPhys(tmp, base, off);
        this.emitArmWord(0xe5800000 | (tmp << 16) | (src << 12));
        if (tmp === 10) this.emitArmWord(0xe49da004); // pop {r10}
      }
    }
  }

  private load32PhysOff(dst: number, base: number, off: number) {
    if (this.abi === 'x86_64') {
      this.x64Rex(0, dst, base);
      this.emit8(0x8b);
      this.x64ModRmDisp(dst, base, off);
    } else if (this.abi === 'arm64-v8a') {
      if (off >= 0 && off % 4 === 0 && off / 4 <= 0xfff) {
        this.emitArmWord(0xb9400000 | ((off / 4) << 10) | (base << 5) | dst);
      } else if (off >= -256 && off <= 255) {
        this.emitArmWord(0xb8400000 | ((off & 0x1ff) << 12) | (base << 5) | dst);
      } else {
        const tmp = base === this.ipReg ? this.ip1Reg : this.ipReg;
        this.addImmPhys(tmp, base, off);
        this.emitArmWord(0xb9400000 | (tmp << 5) | dst);
      }
    } else {
      this.loadPtrPhysOff(dst, base, off);
    }
  }

  private store32PhysOff(base: number, off: number, src: number) {
    if (this.abi === 'x86_64') {
      this.x64Rex(0, src, base);
      this.emit8(0x89);
      this.x64ModRmDisp(src, base, off);
    } else if (this.abi === 'arm64-v8a') {
      if (off >= 0 && off % 4 === 0 && off / 4 <= 0xfff) {
        this.emitArmWord(0xb9000000 | ((off / 4) << 10) | (base << 5) | src);
      } else if (off >= -256 && off <= 255) {
        this.emitArmWord(0xb8000000 | ((off & 0x1ff) << 12) | (base << 5) | src);
      } else {
        const tmp = src === this.ipReg || base === this.ipReg ? this.ip1Reg : this.ipReg;
        this.addImmPhys(tmp, base, off);
        this.emitArmWord(0xb9000000 | (tmp << 5) | src);
      }
    } else {
      this.storePtrPhysOff(base, off, src);
    }
  }

  // --- Function Prologue / Epilogue & Frame Slots ---
  // Layout below FP:
  //   x86_64:  saved 5 callee regs at [rbp - 8 .. rbp - 40] (40B + 8B pad = 48B), frame locals [rbp - 48 - frameBytes .. rbp - 48)
  //   arm64:   x29/x30 at [sp], x19..x24 at [sp+16..56] (64B saved), frame locals [x29 - frameBytes .. x29)
  //   arm32:   {r3, r4..r11, lr} pushed (40B -> r11 points to old r3!), frame locals [r11 - frameBytes .. r11)
  //            Bottom 8 bytes [sp..sp+7] reserved for outgoing 5th arg!

  fnBegin(name: string, stackBytes: number) {
    this.alignCode(16);
    this.label(name);
    this.curFrameStackBytes = alignUp(Math.max(16, stackBytes), 16);

    if (this.abi === 'x86_64') {
      // push rbp
      this.emit8(0x55);
      // mov rbp, rsp
      this.emit8(0x48);
      this.emit8(0x89);
      this.emit8(0xe5);
      // reserve 48 + stackBytes (caller's call pushed 8B retaddr, push rbp pushed 8B -> rsp is 16-aligned!)
      this.curFrameAllocTotal = 48 + this.curFrameStackBytes;
      this.subImmPhys(this.spReg, this.spReg, this.curFrameAllocTotal);
      this.storePtrPhysOff(this.fpReg, -8, 3); // rbx
      this.storePtrPhysOff(this.fpReg, -16, 12); // r12
      this.storePtrPhysOff(this.fpReg, -24, 13); // r13
      this.storePtrPhysOff(this.fpReg, -32, 14); // r14
      this.storePtrPhysOff(this.fpReg, -40, 15); // r15
    } else if (this.abi === 'arm64-v8a') {
      // stp x29, x30, [sp, #-64]!
      this.emitArmWord(0xa9bc7bfd);
      // stp x19, x20, [sp, #16]
      this.emitArmWord(0xa90153f3);
      // stp x21, x22, [sp, #32]
      this.emitArmWord(0xa9025bf5);
      // stp x23, x24, [sp, #48]
      this.emitArmWord(0xa90363f7);
      // mov x29, sp (add x29, sp, #0)
      this.emitArmWord(0x910003fd);
      this.curFrameAllocTotal = this.curFrameStackBytes;
      this.subImmPhys(this.spReg, this.spReg, this.curFrameAllocTotal);
    } else {
      // push {r3, r4-r11, lr} -> 10 regs = 40 bytes, sp remains 8-aligned!
      this.emitArmWord(0xe92d4ff8);
      // mov r11, sp
      this.movPhys(11, 13);
      // reserve 16 + stackBytes (bottom 16 bytes usable as outgoing arg4 stack slot)
      this.curFrameAllocTotal = 16 + this.curFrameStackBytes;
      this.subImmPhys(this.spReg, this.spReg, this.curFrameAllocTotal);
    }
  }

  private frameSlotFpOffset(localOff: number): number {
    if (this.abi === 'x86_64') {
      return -(48 + this.curFrameStackBytes) + localOff;
    }
    return -this.curFrameStackBytes + localOff;
  }

  ret() {
    if (this.abi === 'x86_64') {
      this.loadPtrPhysOff(3, this.fpReg, -8);
      this.loadPtrPhysOff(12, this.fpReg, -16);
      this.loadPtrPhysOff(13, this.fpReg, -24);
      this.loadPtrPhysOff(14, this.fpReg, -32);
      this.loadPtrPhysOff(15, this.fpReg, -40);
      // mov rsp, rbp; pop rbp; ret
      this.emit8(0x48);
      this.emit8(0x89);
      this.emit8(0xec);
      this.emit8(0x5d);
      this.emit8(0xc3);
    } else if (this.abi === 'arm64-v8a') {
      // mov sp, x29 (add sp, x29, #0)
      this.emitArmWord(0x910003bf);
      // ldp x23, x24, [sp, #48]
      this.emitArmWord(0xa94363f7);
      // ldp x21, x22, [sp, #32]
      this.emitArmWord(0xa9425bf5);
      // ldp x19, x20, [sp, #16]
      this.emitArmWord(0xa94153f3);
      // ldp x29, x30, [sp], #64
      this.emitArmWord(0xa8c47bfd);
      // ret
      this.emitArmWord(0xd65f03c0);
    } else {
      // mov sp, r11
      this.movPhys(13, 11);
      // pop {r3, r4-r11, pc}
      this.emitArmWord(0xe8bd8ff8);
    }
  }

  // --- High-Level Portable Operations ---

  movReg(dst: VReg, src: VReg) {
    this.movPhys(this.regId(dst), this.regId(src));
  }

  movImm32(dst: VReg, val: number) {
    this.movImmPhys32(this.regId(dst), val);
  }

  movZeroExt32(dst: VReg, src: VReg) {
    const d = this.regId(dst);
    const s = this.regId(src);
    if (this.abi === 'x86_64') {
      this.x64Rex(0, s, d);
      this.emit8(0x89);
      this.x64ModRmReg(s, d);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x2a0003e0 | (s << 16) | d); // mov Wd, Ws zero-extends to Xd
    } else {
      this.movPhys(d, s);
    }
  }

  addReg(dst: VReg, a: VReg, b: VReg) {
    const d = this.regId(dst), ra = this.regId(a), rb = this.regId(b);
    if (this.abi === 'x86_64') {
      if (d === ra) {
        this.x64Rex(1, rb, d);
        this.emit8(0x01);
        this.x64ModRmReg(rb, d);
      } else if (d === rb) {
        this.x64Rex(1, ra, d);
        this.emit8(0x01);
        this.x64ModRmReg(ra, d);
      } else {
        this.movPhys(d, ra);
        this.x64Rex(1, rb, d);
        this.emit8(0x01);
        this.x64ModRmReg(rb, d);
      }
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x8b000000 | (rb << 16) | (ra << 5) | d);
    } else {
      this.emitArmWord(0xe0800000 | (ra << 16) | (d << 12) | rb);
    }
  }

  add32Reg(dst: VReg, a: VReg, b: VReg) {
    const d = this.regId(dst), ra = this.regId(a), rb = this.regId(b);
    if (this.abi === 'x86_64') {
      if (d === ra) {
        this.x64Rex(0, rb, d);
        this.emit8(0x01);
        this.x64ModRmReg(rb, d);
      } else if (d === rb) {
        this.x64Rex(0, ra, d);
        this.emit8(0x01);
        this.x64ModRmReg(ra, d);
      } else {
        this.x64Rex(0, ra, d);
        this.emit8(0x89);
        this.x64ModRmReg(ra, d);
        this.x64Rex(0, rb, d);
        this.emit8(0x01);
        this.x64ModRmReg(rb, d);
      }
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x0b000000 | (rb << 16) | (ra << 5) | d);
    } else {
      this.emitArmWord(0xe0800000 | (ra << 16) | (d << 12) | rb);
    }
  }

  subReg(dst: VReg, a: VReg, b: VReg) {
    const d = this.regId(dst), ra = this.regId(a), rb = this.regId(b);
    if (this.abi === 'x86_64') {
      if (d === ra) {
        this.x64Rex(1, rb, d);
        this.emit8(0x29);
        this.x64ModRmReg(rb, d);
      } else if (d === rb) {
        this.movPhys(this.ipReg, rb);
        this.movPhys(d, ra);
        this.x64Rex(1, this.ipReg, d);
        this.emit8(0x29);
        this.x64ModRmReg(this.ipReg, d);
      } else {
        this.movPhys(d, ra);
        this.x64Rex(1, rb, d);
        this.emit8(0x29);
        this.x64ModRmReg(rb, d);
      }
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0xcb000000 | (rb << 16) | (ra << 5) | d);
    } else {
      this.emitArmWord(0xe0400000 | (ra << 16) | (d << 12) | rb);
    }
  }

  addImm(dst: VReg, src: VReg, imm: number) {
    this.addImmPhys(this.regId(dst), this.regId(src), imm);
  }

  subImm(dst: VReg, src: VReg, imm: number) {
    this.subImmPhys(this.regId(dst), this.regId(src), imm);
  }

  private alu32Reg(op: 'and' | 'or' | 'xor', dst: VReg, a: VReg, b: VReg) {
    const d = this.regId(dst), ra = this.regId(a), rb = this.regId(b);
    if (this.abi === 'x86_64') {
      const opcode = op === 'and' ? 0x21 : op === 'or' ? 0x09 : 0x31;
      if (d === ra) {
        this.x64Rex(0, rb, d);
        this.emit8(opcode);
        this.x64ModRmReg(rb, d);
      } else if (d === rb) {
        this.x64Rex(0, ra, d);
        this.emit8(opcode);
        this.x64ModRmReg(ra, d);
      } else {
        this.x64Rex(0, ra, d);
        this.emit8(0x89);
        this.x64ModRmReg(ra, d);
        this.x64Rex(0, rb, d);
        this.emit8(opcode);
        this.x64ModRmReg(rb, d);
      }
    } else if (this.abi === 'arm64-v8a') {
      const base = op === 'and' ? 0x0a000000 : op === 'or' ? 0x2a000000 : 0x4a000000;
      this.emitArmWord(base | (rb << 16) | (ra << 5) | d);
    } else {
      const cop = op === 'and' ? 0 : op === 'or' ? 12 : 1;
      this.emitArmWord(0xe0000000 | (cop << 21) | (ra << 16) | (d << 12) | rb);
    }
  }

  and32Reg(dst: VReg, a: VReg, b: VReg) { this.alu32Reg('and', dst, a, b); }
  or32Reg(dst: VReg, a: VReg, b: VReg) { this.alu32Reg('or', dst, a, b); }
  xor32Reg(dst: VReg, a: VReg, b: VReg) { this.alu32Reg('xor', dst, a, b); }

  not32(dst: VReg, src: VReg) {
    const d = this.regId(dst), s = this.regId(src);
    if (this.abi === 'x86_64') {
      if (d !== s) {
        this.x64Rex(0, s, d);
        this.emit8(0x89);
        this.x64ModRmReg(s, d);
      }
      this.x64Rex(0, 2, d);
      this.emit8(0xf7);
      this.x64ModRmReg(2, d);
    } else if (this.abi === 'arm64-v8a') {
      // ORN Wd, WZR, Ws
      this.emitArmWord(0x2a2003e0 | (s << 16) | d);
    } else {
      // MVN Rd, Rs
      this.emitArmWord(0xe1e00000 | (d << 12) | s);
    }
  }

  and32Imm(dst: VReg, src: VReg, mask: number) {
    this.movImmPhys32(this.ipReg, mask);
    const d = this.regId(dst), s = this.regId(src);
    if (this.abi === 'x86_64') {
      if (d !== s) {
        this.x64Rex(0, s, d);
        this.emit8(0x89);
        this.x64ModRmReg(s, d);
      }
      this.x64Rex(0, this.ipReg, d);
      this.emit8(0x21);
      this.x64ModRmReg(this.ipReg, d);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x0a000000 | (this.ipReg << 16) | (s << 5) | d);
    } else {
      this.emitArmWord(0xe0000000 | (0 << 21) | (s << 16) | (d << 12) | this.ipReg);
    }
  }

  shl32Imm(dst: VReg, src: VReg, amt: number) {
    const sh = amt & 31;
    const d = this.regId(dst), s = this.regId(src);
    if (sh === 0) { this.movZeroExt32(dst, src); return; }
    if (this.abi === 'x86_64') {
      if (d !== s) { this.x64Rex(0, s, d); this.emit8(0x89); this.x64ModRmReg(s, d); }
      this.x64Rex(0, 4, d);
      this.emit8(0xc1);
      this.x64ModRmReg(4, d);
      this.emit8(sh);
    } else if (this.abi === 'arm64-v8a') {
      this.movImmPhys32(this.ipReg, sh);
      this.emitArmWord(0x1ac02000 | (this.ipReg << 16) | (s << 5) | d);
    } else {
      this.emitArmWord(0xe1a00000 | (d << 12) | (sh << 7) | s);
    }
  }

  shr32Imm(dst: VReg, src: VReg, amt: number) {
    const sh = amt & 31;
    const d = this.regId(dst), s = this.regId(src);
    if (sh === 0) { this.movZeroExt32(dst, src); return; }
    if (this.abi === 'x86_64') {
      if (d !== s) { this.x64Rex(0, s, d); this.emit8(0x89); this.x64ModRmReg(s, d); }
      this.x64Rex(0, 5, d);
      this.emit8(0xc1);
      this.x64ModRmReg(5, d);
      this.emit8(sh);
    } else if (this.abi === 'arm64-v8a') {
      this.movImmPhys32(this.ipReg, sh);
      this.emitArmWord(0x1ac02400 | (this.ipReg << 16) | (s << 5) | d);
    } else {
      this.emitArmWord(0xe1a00020 | (d << 12) | (sh << 7) | s);
    }
  }

  ror32Imm(dst: VReg, src: VReg, amt: number) {
    const sh = amt & 31;
    const d = this.regId(dst), s = this.regId(src);
    if (sh === 0) { this.movZeroExt32(dst, src); return; }
    if (this.abi === 'x86_64') {
      if (d !== s) { this.x64Rex(0, s, d); this.emit8(0x89); this.x64ModRmReg(s, d); }
      this.x64Rex(0, 1, d);
      this.emit8(0xc1);
      this.x64ModRmReg(1, d);
      this.emit8(sh);
    } else if (this.abi === 'arm64-v8a') {
      this.movImmPhys32(this.ipReg, sh);
      this.emitArmWord(0x1ac02c00 | (this.ipReg << 16) | (s << 5) | d);
    } else {
      this.emitArmWord(0xe1a00060 | (d << 12) | (sh << 7) | s);
    }
  }

  // --- Memory Loads / Stores (base + imm OR base + idxReg) ---

  load8(dst: VReg, base: VReg, offOrIdx: number | VReg) {
    const d = this.regId(dst), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      const off = offOrIdx;
      if (this.abi === 'x86_64') {
        this.x64Rex(0, d, b);
        this.emit8(0x0f);
        this.emit8(0xb6);
        this.x64ModRmDisp(d, b, off);
      } else if (this.abi === 'arm64-v8a') {
        if (off >= 0 && off <= 0xfff) {
          this.emitArmWord(0x39400000 | (off << 10) | (b << 5) | d);
        } else {
          this.addImmPhys(this.ipReg, b, off);
          this.emitArmWord(0x39400000 | (this.ipReg << 5) | d);
        }
      } else {
        if (off >= -4095 && off <= 4095) {
          const u = off >= 0 ? 0x00800000 : 0;
          this.emitArmWord(0xe5500000 | u | (b << 16) | (d << 12) | Math.abs(off));
        } else {
          this.addImmPhys(this.ipReg, b, off);
          this.emitArmWord(0xe5d00000 | (this.ipReg << 16) | (d << 12));
        }
      }
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        this.x64RexIdx(0, d, idx, b);
        this.emit8(0x0f);
        this.emit8(0xb6);
        this.x64ModRmIdx(d, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0x38606800 | (idx << 16) | (b << 5) | d);
      } else {
        this.emitArmWord(0xe7d00000 | (b << 16) | (d << 12) | idx);
      }
    }
  }

  store8(base: VReg, offOrIdx: number | VReg, src: VReg) {
    const s = this.regId(src), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      const off = offOrIdx;
      if (this.abi === 'x86_64') {
        // Force REX if src is sil/dil (4..7) or r8b..r15b (8..15)
        const rex = 0x40 | (s >= 8 ? 4 : 0) | (b >= 8 ? 1 : 0);
        if (rex !== 0x40 || (s & 7) >= 4) this.emit8(rex);
        this.emit8(0x88);
        this.x64ModRmDisp(s, b, off);
      } else if (this.abi === 'arm64-v8a') {
        if (off >= 0 && off <= 0xfff) {
          this.emitArmWord(0x39000000 | (off << 10) | (b << 5) | s);
        } else {
          this.addImmPhys(this.ipReg, b, off);
          this.emitArmWord(0x39000000 | (this.ipReg << 5) | s);
        }
      } else {
        if (off >= -4095 && off <= 4095) {
          const u = off >= 0 ? 0x00800000 : 0;
          this.emitArmWord(0xe5400000 | u | (b << 16) | (s << 12) | Math.abs(off));
        } else {
          this.addImmPhys(this.ipReg, b, off);
          this.emitArmWord(0xe5c00000 | (this.ipReg << 16) | (s << 12));
        }
      }
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        const rex = 0x40 | (s >= 8 ? 4 : 0) | (idx >= 8 ? 2 : 0) | (b >= 8 ? 1 : 0);
        if (rex !== 0x40 || (s & 7) >= 4) this.emit8(rex);
        this.emit8(0x88);
        this.x64ModRmIdx(s, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0x38206800 | (idx << 16) | (b << 5) | s);
      } else {
        this.emitArmWord(0xe7c00000 | (b << 16) | (s << 12) | idx);
      }
    }
  }

  load16(dst: VReg, base: VReg, offOrIdx: number | VReg) {
    const d = this.regId(dst), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      const off = offOrIdx;
      if (this.abi === 'x86_64') {
        this.x64Rex(0, d, b);
        this.emit8(0x0f);
        this.emit8(0xb7);
        this.x64ModRmDisp(d, b, off);
      } else if (this.abi === 'arm64-v8a') {
        if (off >= 0 && off % 2 === 0 && off / 2 <= 0xfff) {
          this.emitArmWord(0x79400000 | ((off / 2) << 10) | (b << 5) | d);
        } else {
          this.addImmPhys(this.ipReg, b, off);
          this.emitArmWord(0x79400000 | (this.ipReg << 5) | d);
        }
      } else {
        if (off >= -255 && off <= 255) {
          const u = off >= 0 ? 0x00800000 : 0;
          const a = Math.abs(off);
          this.emitArmWord(0xe15000b0 | u | (b << 16) | (d << 12) | ((a >>> 4) << 8) | (a & 0xf));
        } else {
          this.addImmPhys(this.ipReg, b, off);
          this.emitArmWord(0xe1d000b0 | (this.ipReg << 16) | (d << 12));
        }
      }
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        this.x64RexIdx(0, d, idx, b);
        this.emit8(0x0f);
        this.emit8(0xb7);
        this.x64ModRmIdx(d, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0x78606800 | (idx << 16) | (b << 5) | d);
      } else {
        this.emitArmWord(0xe19000b0 | (b << 16) | (d << 12) | idx);
      }
    }
  }

  load32(dst: VReg, base: VReg, offOrIdx: number | VReg) {
    const d = this.regId(dst), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      this.load32PhysOff(d, b, offOrIdx);
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        this.x64RexIdx(0, d, idx, b);
        this.emit8(0x8b);
        this.x64ModRmIdx(d, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0xb8606800 | (idx << 16) | (b << 5) | d);
      } else {
        this.emitArmWord(0xe7900000 | (b << 16) | (d << 12) | idx);
      }
    }
  }

  store32(base: VReg, offOrIdx: number | VReg, src: VReg) {
    const s = this.regId(src), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      this.store32PhysOff(b, offOrIdx, s);
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        this.x64RexIdx(0, s, idx, b);
        this.emit8(0x89);
        this.x64ModRmIdx(s, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0xb8206800 | (idx << 16) | (b << 5) | s);
      } else {
        this.emitArmWord(0xe7800000 | (b << 16) | (s << 12) | idx);
      }
    }
  }

  loadPtr(dst: VReg, base: VReg, offOrIdx: number | VReg) {
    const d = this.regId(dst), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      this.loadPtrPhysOff(d, b, offOrIdx);
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        this.x64RexIdx(1, d, idx, b);
        this.emit8(0x8b);
        this.x64ModRmIdx(d, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0xf8606800 | (idx << 16) | (b << 5) | d);
      } else {
        this.emitArmWord(0xe7900000 | (b << 16) | (d << 12) | idx);
      }
    }
  }

  storePtr(base: VReg, offOrIdx: number | VReg, src: VReg) {
    const s = this.regId(src), b = this.regId(base);
    if (typeof offOrIdx === 'number') {
      this.storePtrPhysOff(b, offOrIdx, s);
    } else {
      const idx = this.regId(offOrIdx);
      if (this.abi === 'x86_64') {
        this.x64RexIdx(1, s, idx, b);
        this.emit8(0x89);
        this.x64ModRmIdx(s, b, idx);
      } else if (this.abi === 'arm64-v8a') {
        this.emitArmWord(0xf8206800 | (idx << 16) | (b << 5) | s);
      } else {
        this.emitArmWord(0xe7800000 | (b << 16) | (s << 12) | idx);
      }
    }
  }

  // Stack Frame Helpers (relative to local frame area [0 .. curFrameStackBytes))

  frameAddr(dst: VReg, localOff: number) {
    this.addImmPhys(this.regId(dst), this.fpReg, this.frameSlotFpOffset(localOff));
  }

  loadFramePtr(dst: VReg, localOff: number) {
    this.loadPtrPhysOff(this.regId(dst), this.fpReg, this.frameSlotFpOffset(localOff));
  }

  storeFramePtr(localOff: number, src: VReg) {
    this.storePtrPhysOff(this.fpReg, this.frameSlotFpOffset(localOff), this.regId(src));
  }

  loadFrame32(dst: VReg, localOff: number) {
    this.load32PhysOff(this.regId(dst), this.fpReg, this.frameSlotFpOffset(localOff));
  }

  storeFrame32(localOff: number, src: VReg) {
    this.store32PhysOff(this.fpReg, this.frameSlotFpOffset(localOff), this.regId(src));
  }

  // --- PIC Address Materialization ---

  private leaFixup(dstPhys: number, targetKind: 'rodata' | 'code' | 'bss', target: string) {
    if (this.abi === 'x86_64') {
      // lea dstPhys, [rip + disp32] (7 bytes max: REX 8D ModRM disp32)
      this.x64Rex(1, dstPhys, 0);
      this.emit8(0x8d);
      this.emit8(0x05 | ((dstPhys & 7) << 3));
      this.fixups.push({
        offset: this.code.length,
        kind:
          targetKind === 'rodata'
            ? 'x64_rel32_rodata'
            : targetKind === 'bss'
            ? 'x64_rel32_bss'
            : 'x64_rel32_code',
        target,
      });
      this.emit32(0);
    } else if (this.abi === 'arm64-v8a') {
      this.fixups.push({
        offset: this.code.length,
        kind:
          targetKind === 'rodata'
            ? 'arm64_adrp_add_rodata'
            : targetKind === 'bss'
            ? 'arm64_adrp_add_bss'
            : 'arm64_adrp_add_code',
        target,
        reg: dstPhys,
      });
      this.emitArmWord(0x90000000 | dstPhys);
      this.emitArmWord(0x91000000 | (dstPhys << 5) | dstPhys);
    } else {
      // ldr Rd, [pc, #0]; b +0 (to +12); .word (target - (A+20)); add Rd, pc, Rd
      this.emitArmWord(0xe59f0000 | (dstPhys << 12));
      this.emitArmWord(0xea000000);
      this.fixups.push({
        offset: this.code.length,
        kind:
          targetKind === 'rodata'
            ? 'arm32_pcword_rodata'
            : targetKind === 'bss'
            ? 'arm32_pcword_bss'
            : 'arm32_pcword_code',
        target,
      });
      this.emit32(0);
      this.emitArmWord(0xe08f0000 | (dstPhys << 12) | dstPhys);
    }
  }

  leaData(dst: VReg, roName: string) {
    if (!this.rodataMap.has(roName)) throw new Error(`Unknown rodata: ${roName}`);
    this.leaFixup(this.regId(dst), 'rodata', roName);
  }

  leaCode(dst: VReg, codeLabel: string) {
    this.leaFixup(this.regId(dst), 'code', codeLabel);
  }

  leaBss(dst: VReg, bssName: string) {
    if (!this.bssMap.has(bssName)) throw new Error(`Unknown bss: ${bssName}`);
    this.leaFixup(this.regId(dst), 'bss', bssName);
  }

  loadGot(dst: VReg, sym: string) {
    const idx = this.ensureGotSymbol(sym);
    const d = this.regId(dst);
    if (this.abi === 'x86_64') {
      this.x64Rex(1, d, 0);
      this.emit8(0x8b);
      this.emit8(0x05 | ((d & 7) << 3));
      this.fixups.push({ offset: this.code.length, kind: 'x64_rel32_got', target: idx });
      this.emit32(0);
    } else if (this.abi === 'arm64-v8a') {
      this.fixups.push({
        offset: this.code.length,
        kind: 'arm64_adrp_ldr_got',
        target: idx,
        reg: d,
      });
      this.emitArmWord(0x90000000 | d);
      this.emitArmWord(0xf9400000 | (d << 5) | d);
    } else {
      this.emitArmWord(0xe59f0000 | (d << 12));
      this.emitArmWord(0xea000000);
      this.fixups.push({ offset: this.code.length, kind: 'arm32_pcword_got', target: idx });
      this.emit32(0);
      this.emitArmWord(0xe08f0000 | (d << 12) | d);
      this.emitArmWord(0xe5900000 | (d << 16) | (d << 12));
    }
  }

  // --- Comparisons & Branches ---

  jmp(label: string) {
    if (this.abi === 'x86_64') {
      this.emit8(0xe9);
      this.fixups.push({ offset: this.code.length, kind: 'x64_rel32_code', target: label });
      this.emit32(0);
    } else if (this.abi === 'arm64-v8a') {
      this.fixups.push({ offset: this.code.length, kind: 'arm64_b26', target: label });
      this.emitArmWord(0x14000000);
    } else {
      this.fixups.push({ offset: this.code.length, kind: 'arm32_b24', target: label });
      this.emitArmWord(0xea000000);
    }
  }

  private emitJcc(cc: CmpCond, label: string) {
    if (this.abi === 'x86_64') {
      this.emit8(0x0f);
      this.emit8(X64_JCC_OP2[cc]);
      this.fixups.push({ offset: this.code.length, kind: 'x64_rel32_code', target: label });
      this.emit32(0);
    } else if (this.abi === 'arm64-v8a') {
      // ARM64 b.cond imm19 is +/- 1MB (more than plenty for our code)
      this.fixups.push({ offset: this.code.length, kind: 'arm64_b19', target: label });
      this.emitArmWord(0x54000000 | ARM_COND_CODE[cc]);
    } else {
      this.fixups.push({ offset: this.code.length, kind: 'arm32_b24', target: label });
      this.emitArmWord((ARM_COND_CODE[cc] << 28) | 0x0a000000);
    }
  }

  cmpPtrJmp(cc: CmpCond, a: VReg, b: VReg, label: string) {
    const ra = this.regId(a), rb = this.regId(b);
    if (this.abi === 'x86_64') {
      this.x64Rex(1, rb, ra);
      this.emit8(0x39);
      this.x64ModRmReg(rb, ra);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0xeb00001f | (rb << 16) | (ra << 5));
    } else {
      this.emitArmWord(0xe1500000 | (ra << 16) | rb);
    }
    this.emitJcc(cc, label);
  }

  cmp32Jmp(cc: CmpCond, a: VReg, b: VReg, label: string) {
    const ra = this.regId(a), rb = this.regId(b);
    if (this.abi === 'x86_64') {
      this.x64Rex(0, rb, ra);
      this.emit8(0x39);
      this.x64ModRmReg(rb, ra);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x6b00001f | (rb << 16) | (ra << 5));
    } else {
      this.emitArmWord(0xe1500000 | (ra << 16) | rb);
    }
    this.emitJcc(cc, label);
  }

  cmpPtrImmJmp(cc: CmpCond, a: VReg, imm: number, label: string) {
    this.movImmPhys32(this.ipReg, imm);
    const ra = this.regId(a);
    if (this.abi === 'x86_64') {
      this.x64Rex(1, this.ipReg, ra);
      this.emit8(0x39);
      this.x64ModRmReg(this.ipReg, ra);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0xeb00001f | (this.ipReg << 16) | (ra << 5));
    } else {
      this.emitArmWord(0xe1500000 | (ra << 16) | this.ipReg);
    }
    this.emitJcc(cc, label);
  }

  cmp32ImmJmp(cc: CmpCond, a: VReg, imm: number, label: string) {
    this.movImmPhys32(this.ipReg, imm);
    const ra = this.regId(a);
    if (this.abi === 'x86_64') {
      this.x64Rex(0, this.ipReg, ra);
      this.emit8(0x39);
      this.x64ModRmReg(this.ipReg, ra);
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0x6b00001f | (this.ipReg << 16) | (ra << 5));
    } else {
      this.emitArmWord(0xe1500000 | (ra << 16) | this.ipReg);
    }
    this.emitJcc(cc, label);
  }

  // --- Calls ---

  private argPhys(idx: number): number {
    if (this.abi === 'x86_64') return [7, 6, 2, 1, 8][idx]; // rdi, rsi, rdx, rcx, r8
    if (this.abi === 'arm64-v8a') return idx; // x0..x4
    return idx; // r0..r3 (idx 4 handled via [sp, #0])
  }

  private stageCallArg(idx: number, val: VReg | number) {
    if (this.abi === 'armeabi-v7a' && idx === 4) {
      if (typeof val === 'number') {
        this.movImmPhys32(this.ipReg, val);
        this.storePtrPhysOff(this.spReg, 0, this.ipReg);
      } else {
        this.storePtrPhysOff(this.spReg, 0, this.regId(val));
      }
      return;
    }
    const targetReg = this.argPhys(idx);
    if (typeof val === 'number') {
      this.movImmPhys32(targetReg, val);
    } else {
      this.movPhys(targetReg, this.regId(val));
    }
  }

  private emitCallPhys(fnReg: number) {
    if (this.abi === 'x86_64') {
      if (fnReg >= 8) this.emit8(0x41);
      this.emit8(0xff);
      this.emit8(0xd0 | (fnReg & 7));
    } else if (this.abi === 'arm64-v8a') {
      this.emitArmWord(0xd63f0000 | (fnReg << 5));
    } else {
      this.emitArmWord(0xe12fff30 | fnReg);
    }
  }

  /**
   * Calls an external libc/libandroid/libz function via GOT with 0..5 args (safe order: args shouldn't overlap arg regs except in non-clobbered order, best to pass v0..v4 or immediates).
   */
  callGot(sym: string, args: (VReg | number)[]) {
    // Stage arg4..arg0 backwards so lower arg registers aren't clobbered early
    for (let i = args.length - 1; i >= 0; i--) {
      this.stageCallArg(i, args[i]);
    }
    const idx = this.ensureGotSymbol(sym);
    const fnReg = this.ipReg;
    if (this.abi === 'x86_64') {
      this.x64Rex(1, fnReg, 0);
      this.emit8(0x8b);
      this.emit8(0x05 | ((fnReg & 7) << 3));
      this.fixups.push({ offset: this.code.length, kind: 'x64_rel32_got', target: idx });
      this.emit32(0);
    } else if (this.abi === 'arm64-v8a') {
      this.fixups.push({ offset: this.code.length, kind: 'arm64_adrp_ldr_got', target: idx, reg: fnReg });
      this.emitArmWord(0x90000000 | fnReg);
      this.emitArmWord(0xf9400000 | (fnReg << 5) | fnReg);
    } else {
      this.emitArmWord(0xe59f0000 | (fnReg << 12));
      this.emitArmWord(0xea000000);
      this.fixups.push({ offset: this.code.length, kind: 'arm32_pcword_got', target: idx });
      this.emit32(0);
      this.emitArmWord(0xe08f0000 | (fnReg << 12) | fnReg);
      this.emitArmWord(0xe5900000 | (fnReg << 16) | (fnReg << 12));
    }
    this.emitCallPhys(fnReg);
  }

  /**
   * Calls an internal function label with 0..5 args.
   */
  callLocal(fnLabel: string, args: (VReg | number)[]) {
    for (let i = args.length - 1; i >= 0; i--) {
      this.stageCallArg(i, args[i]);
    }
    if (this.abi === 'x86_64') {
      this.emit8(0xe8);
      this.fixups.push({ offset: this.code.length, kind: 'x64_rel32_code', target: fnLabel });
      this.emit32(0);
    } else if (this.abi === 'arm64-v8a') {
      this.fixups.push({ offset: this.code.length, kind: 'arm64_b26', target: fnLabel });
      this.emitArmWord(0x94000000);
    } else {
      this.fixups.push({ offset: this.code.length, kind: 'arm32_b24', target: fnLabel });
      this.emitArmWord(0xeb000000);
    }
  }

  /**
   * Invokes *( *(tableObjReg) + vtableIdx * ptrSize ) with [tableObjReg, ...restArgs] (max 5 total args).
   */
  callVtable(tableObj: VReg, vtableIdx: number, restArgs: (VReg | number)[]) {
    if (restArgs.length > 4) throw new Error('callVtable supports up to 4 extra args (5 total)');
    // Resolve function pointer into ipReg BEFORE staging args (or after, since ipReg isn't an arg reg!)
    // Actually load fnPtr into ipReg first while tableObj is untouched!
    const objPhys = this.regId(tableObj);
    this.loadPtrPhysOff(this.ipReg, objPhys, 0);
    this.loadPtrPhysOff(this.ipReg, this.ipReg, vtableIdx * this.ptrSize);
    for (let i = restArgs.length - 1; i >= 0; i--) {
      this.stageCallArg(i + 1, restArgs[i]);
    }
    this.movPhys(this.argPhys(0), objPhys);
    this.emitCallPhys(this.ipReg);
  }

  /**
   * Special helper for ARM32 AAPCS jlong alignment in env->NewDirectByteBuffer(env, addr, (jlong)size).
   */
  callNewDirectByteBuffer(env: VReg, addr: VReg, sizeReg: VReg) {
    // Index 229: arg0=env, arg1=addr, arg2=cap (on ARM32: r2=low32, r3=0!)
    const envP = this.regId(env);
    this.loadPtrPhysOff(this.ipReg, envP, 0);
    this.loadPtrPhysOff(this.ipReg, this.ipReg, 229 * this.ptrSize);
    if (this.abi === 'armeabi-v7a') {
      this.movPhys(this.argPhys(2), this.regId(sizeReg));
      this.movImmPhys32(this.argPhys(3), 0);
      this.movPhys(this.argPhys(1), this.regId(addr));
      this.movPhys(this.argPhys(0), envP);
    } else {
      this.movPhys(this.argPhys(2), this.regId(sizeReg));
      this.movPhys(this.argPhys(1), this.regId(addr));
      this.movPhys(this.argPhys(0), envP);
    }
    this.emitCallPhys(this.ipReg);
  }

  trapNull() {
    if (this.abi === 'x86_64') {
      // xor eax, eax; mov dword ptr [rax], 0xDEAD
      this.emit8(0x31);
      this.emit8(0xc0);
      this.emit8(0xc7);
      this.emit8(0x00);
      this.emit32(0xdead);
    } else if (this.abi === 'arm64-v8a') {
      // mov x9, #0; str wzr, [x9]
      this.movImmPhys32(9, 0);
      this.emitArmWord(0xb900013f);
    } else {
      // mov r9, #0; str r9, [r9]
      this.movImmPhys32(9, 0);
      this.emitArmWord(0xe5899000);
    }
  }

  // --- ELF Linker (produces valid Android Bionic & GNU/Linux shared library .so) ---

  linkSharedObject(
    libBaseName: string,
    exportedSymbol = 'JNI_OnLoad',
    neededLibs: string[] = ['libc.so']
  ): Uint8Array {
    const pageAlign = 0x4000; // 16 KB page alignment (compatible with Android 4K & 16K pages + zipalign)
    const is64 = this.is64;
    const ehdrSize = is64 ? 64 : 52;
    const phdrSize = is64 ? 56 : 32;
    const shdrSize = is64 ? 64 : 40;
    const phdrCount = 4; // PT_LOAD (RX), PT_LOAD (RW), PT_DYNAMIC, PT_GNU_STACK

    const soName = `lib${libBaseName}.so`;

    // 1. Build .dynstr & .dynsym
    // Index 0: STN_UNDEF
    // Index 1: exportedSymbol (JNI_OnLoad)
    // Index 2..N: imported GOT symbols
    const dynstrParts: number[] = [0];
    const addDynStr = (s: string) => {
      const off = dynstrParts.length;
      const bytes = new TextEncoder().encode(s);
      for (const b of bytes) dynstrParts.push(b);
      dynstrParts.push(0);
      return off;
    };

    const neededNameOffs = neededLibs.map((n) => addDynStr(n));
    const soNameOff = addDynStr(soName);
    const expNameOff = addDynStr(exportedSymbol);
    const impNameOffs = this.gotSymbols.map((s) => addDynStr(s));

    const totalDynSyms = 2 + this.gotSymbols.length;
    const symSize = is64 ? 24 : 16;
    const dynsymBytes = new Uint8Array(totalDynSyms * symSize);

    // 2. SysV .hash table (nbucket, nchain, buckets[nbucket], chains[nchain])
    const elfHash = (name: string): number => {
      let h = 0;
      for (let i = 0; i < name.length; i++) {
        h = ((h << 4) + name.charCodeAt(i)) >>> 0;
        const g = h & 0xf0000000;
        if (g !== 0) h = (h ^ (g >>> 24)) >>> 0;
        h = (h & ~g) >>> 0;
      }
      return h >>> 0;
    };
    const nbuckets = Math.max(3, totalDynSyms | 1);
    const hashBytes = new Uint8Array(8 + nbuckets * 4 + totalDynSyms * 4);
    const hashView = new DataView(hashBytes.buffer);
    hashView.setUint32(0, nbuckets, true);
    hashView.setUint32(4, totalDynSyms, true);
    const buckets = new Int32Array(nbuckets); // 0 = STN_UNDEF
    const chains = new Int32Array(totalDynSyms);
    const symNames = ['', exportedSymbol, ...this.gotSymbols];
    for (let s = 1; s < totalDynSyms; s++) {
      const h = elfHash(symNames[s]) % nbuckets;
      chains[s] = buckets[h];
      buckets[h] = s;
    }
    for (let b = 0; b < nbuckets; b++) hashView.setUint32(8 + b * 4, buckets[b] >>> 0, true);
    for (let s = 0; s < totalDynSyms; s++)
      hashView.setUint32(8 + nbuckets * 4 + s * 4, chains[s] >>> 0, true);

    const dynstrBytes = new Uint8Array(dynstrParts);
    const relEntSize = is64 ? 24 : 8; // Elf64_Rela vs Elf32_Rel
    const relDynBytes = new Uint8Array(this.gotSymbols.length * relEntSize);

    // 3. Compute exact RX segment layout starting at vaddr 0, fileOff 0
    let rxCursor = ehdrSize + phdrSize * phdrCount;
    const dynsymOff = alignUp(rxCursor, 8);
    rxCursor = dynsymOff + dynsymBytes.length;

    const dynstrOff = rxCursor;
    rxCursor = dynstrOff + dynstrBytes.length;

    const hashOff = alignUp(rxCursor, 4);
    rxCursor = hashOff + hashBytes.length;

    const relDynOff = alignUp(rxCursor, 8);
    rxCursor = relDynOff + relDynBytes.length;

    const rodataOff = alignUp(rxCursor, 16);
    const rodataBytes = new Uint8Array(this.rodataSize);
    for (const entry of this.rodataList) {
      rodataBytes.set(entry.bytes, entry.offset);
    }
    rxCursor = rodataOff + rodataBytes.length;

    const textOff = alignUp(rxCursor, 16);
    const textBytes = new Uint8Array(this.code);
    rxCursor = textOff + textBytes.length;

    const rxFileEnd = rxCursor;

    // 4. Compute exact RW segment layout on next 16 KB page boundary
    const rwOff = alignUp(rxFileEnd, pageAlign);
    const rwVaddr = rwOff;
    let rwCursor = rwVaddr;

    // .dynamic entries: N needed + soname + hash + strtab + symtab + strsz + syment + rela/rel + relasz/sz + relaent/ent + flags + flags_1 + null
    const dynCount = neededNameOffs.length + 12;
    const dynEntSize = is64 ? 16 : 8;
    const dynamicVaddr = rwCursor;
    const dynamicBytes = new Uint8Array(dynCount * dynEntSize);
    rwCursor += dynamicBytes.length;

    const gotVaddr = alignUp(rwCursor, this.ptrSize);
    const gotBytes = new Uint8Array(this.gotSymbols.length * this.ptrSize);
    rwCursor = gotVaddr + gotBytes.length;

    const rwFileEnd = rwCursor;
    const bssVaddr = alignUp(rwCursor, 16);
    const bssSizeAligned = Math.max(16, alignUp(this.bssSize, 16));
    const rwMemEnd = bssVaddr + bssSizeAligned;

    // 5. Fill .dynsym now that textOff + label offsets are known
    const expCodeRel = this.labels.get(exportedSymbol);
    if (expCodeRel === undefined) {
      throw new Error(`Missing exported function label: ${exportedSymbol}`);
    }
    const expVaddr = textOff + expCodeRel;
    const dynsymView = new DataView(dynsymBytes.buffer);
    const shndxText = 6; // section 6 = .text (see section order below)

    if (is64) {
      // Sym 1: JNI_OnLoad -> STB_GLOBAL(1)<<4 | STT_FUNC(2) = 0x12
      const o = 1 * 24;
      dynsymView.setUint32(o + 0, expNameOff, true);
      dynsymView.setUint8(o + 4, 0x12);
      dynsymView.setUint8(o + 5, 0);
      dynsymView.setUint16(o + 6, shndxText, true);
      dynsymView.setBigUint64(o + 8, BigInt(expVaddr), true);
      dynsymView.setBigUint64(o + 16, 64n, true);

      for (let i = 0; i < this.gotSymbols.length; i++) {
        const so = (2 + i) * 24;
        dynsymView.setUint32(so + 0, impNameOffs[i], true);
        dynsymView.setUint8(so + 4, 0x12); // STB_GLOBAL | STT_FUNC
        dynsymView.setUint8(so + 5, 0);
        dynsymView.setUint16(so + 6, 0, true); // SHN_UNDEF
      }
    } else {
      const o = 1 * 16;
      dynsymView.setUint32(o + 0, expNameOff, true);
      dynsymView.setUint32(o + 4, expVaddr >>> 0, true);
      dynsymView.setUint32(o + 8, 64, true);
      dynsymView.setUint8(o + 12, 0x12);
      dynsymView.setUint8(o + 13, 0);
      dynsymView.setUint16(o + 14, shndxText, true);

      for (let i = 0; i < this.gotSymbols.length; i++) {
        const so = (2 + i) * 16;
        dynsymView.setUint32(so + 0, impNameOffs[i], true);
        dynsymView.setUint32(so + 4, 0, true);
        dynsymView.setUint32(so + 8, 0, true);
        dynsymView.setUint8(so + 12, 0x12);
        dynsymView.setUint8(so + 13, 0);
        dynsymView.setUint16(so + 14, 0, true);
      }
    }

    // 6. Fill .rela.dyn / .rel.dyn
    const relType =
      this.abi === 'x86_64' ? 6 : this.abi === 'arm64-v8a' ? 1025 : 21; // R_*_GLOB_DAT
    const relView = new DataView(relDynBytes.buffer);
    for (let i = 0; i < this.gotSymbols.length; i++) {
      const slotVaddr = gotVaddr + i * this.ptrSize;
      const symIdx = 2 + i;
      if (is64) {
        const r = i * 24;
        relView.setBigUint64(r + 0, BigInt(slotVaddr), true);
        relView.setBigUint64(r + 8, (BigInt(symIdx) << 32n) | BigInt(relType), true);
        relView.setBigInt64(r + 16, 0n, true);
      } else {
        const r = i * 8;
        relView.setUint32(r + 0, slotVaddr >>> 0, true);
        relView.setUint32(r + 4, ((symIdx << 8) | (relType & 0xff)) >>> 0, true);
      }
    }

    // 7. Fill .dynamic
    const dynView = new DataView(dynamicBytes.buffer);
    const dynList: [number, number][] = [
      ...neededNameOffs.map((off) => [1, off] as [number, number]), // DT_NEEDED
      [14, soNameOff], // DT_SONAME
      [4, hashOff], // DT_HASH
      [5, dynstrOff], // DT_STRTAB
      [6, dynsymOff], // DT_SYMTAB
      [10, dynstrBytes.length], // DT_STRSZ
      [11, symSize], // DT_SYMENT
      [is64 ? 7 : 17, relDynOff], // DT_RELA / DT_REL
      [is64 ? 8 : 18, relDynBytes.length], // DT_RELASZ / DT_RELSZ
      [is64 ? 9 : 19, relEntSize], // DT_RELAENT / DT_RELENT
      [30, 0x8], // DT_FLAGS = DF_BIND_NOW
      [0x6ffffffb, 0x1], // DT_FLAGS_1 = DF_1_NOW
      [0, 0], // DT_NULL
    ];
    for (let i = 0; i < dynList.length; i++) {
      if (is64) {
        dynView.setBigInt64(i * 16, BigInt(dynList[i][0]), true);
        dynView.setBigUint64(i * 16 + 8, BigInt(dynList[i][1] >>> 0), true);
      } else {
        dynView.setInt32(i * 8, dynList[i][0] | 0, true);
        dynView.setUint32(i * 8 + 4, dynList[i][1] >>> 0, true);
      }
    }

    // 8. Apply all Code Fixups on textBytes
    const resolveTargetVaddr = (f: Fixup): number => {
      if (
        f.kind === 'x64_rel32_code' ||
        f.kind === 'arm64_b26' ||
        f.kind === 'arm64_b19' ||
        f.kind === 'arm64_adrp_add_code' ||
        f.kind === 'arm32_b24' ||
        f.kind === 'arm32_pcword_code'
      ) {
        const off = this.labels.get(String(f.target));
        if (off === undefined) throw new Error(`Unresolved code label: ${f.target}`);
        return textOff + off;
      }
      if (
        f.kind === 'x64_rel32_rodata' ||
        f.kind === 'arm64_adrp_add_rodata' ||
        f.kind === 'arm32_pcword_rodata'
      ) {
        const entry = this.rodataMap.get(String(f.target));
        if (!entry) throw new Error(`Unresolved rodata: ${f.target}`);
        return rodataOff + entry.offset;
      }
      if (
        f.kind === 'x64_rel32_bss' ||
        f.kind === 'arm64_adrp_add_bss' ||
        f.kind === 'arm32_pcword_bss'
      ) {
        const off = this.bssMap.get(String(f.target));
        if (off === undefined) throw new Error(`Unresolved bss: ${f.target}`);
        return bssVaddr + off;
      }
      return gotVaddr + Number(f.target) * this.ptrSize;
    };

    const textView = new DataView(textBytes.buffer);
    for (const f of this.fixups) {
      const targetVaddr = resolveTargetVaddr(f);
      const insnVaddr = textOff + f.offset;
      switch (f.kind) {
        case 'x64_rel32_code':
        case 'x64_rel32_rodata':
        case 'x64_rel32_bss':
        case 'x64_rel32_got': {
          const disp = targetVaddr - (insnVaddr + 4);
          textView.setInt32(f.offset, disp, true);
          break;
        }
        case 'arm64_b26': {
          const delta = (targetVaddr - insnVaddr) >> 2;
          const orig = textView.getUint32(f.offset, true);
          textView.setUint32(f.offset, (orig & 0xfc000000) | (delta & 0x3ffffff), true);
          break;
        }
        case 'arm64_b19': {
          const delta = (targetVaddr - insnVaddr) >> 2;
          const orig = textView.getUint32(f.offset, true);
          textView.setUint32(f.offset, (orig & 0xff00001f) | ((delta & 0x7ffff) << 5), true);
          break;
        }
        case 'arm64_adrp_add_rodata':
        case 'arm64_adrp_add_code':
        case 'arm64_adrp_add_bss': {
          const reg = f.reg ?? 0;
          const pageDelta = (targetVaddr >> 12) - (insnVaddr >> 12);
          const immLo = pageDelta & 3;
          const immHi = (pageDelta >> 2) & 0x7ffff;
          textView.setUint32(
            f.offset,
            (0x90000000 | (immLo << 29) | (immHi << 5) | reg) >>> 0,
            true
          );
          const pageOff = targetVaddr & 0xfff;
          textView.setUint32(
            f.offset + 4,
            (0x91000000 | (pageOff << 10) | (reg << 5) | reg) >>> 0,
            true
          );
          break;
        }
        case 'arm64_adrp_ldr_got': {
          const reg = f.reg ?? 16;
          const pageDelta = (targetVaddr >> 12) - (insnVaddr >> 12);
          const immLo = pageDelta & 3;
          const immHi = (pageDelta >> 2) & 0x7ffff;
          textView.setUint32(
            f.offset,
            (0x90000000 | (immLo << 29) | (immHi << 5) | reg) >>> 0,
            true
          );
          const pageOff = targetVaddr & 0xfff;
          textView.setUint32(
            f.offset + 4,
            (0xf9400000 | ((pageOff / 8) << 10) | (reg << 5) | reg) >>> 0,
            true
          );
          break;
        }
        case 'arm32_b24': {
          const delta = (targetVaddr - (insnVaddr + 8)) >> 2;
          const orig = textView.getUint32(f.offset, true);
          textView.setUint32(f.offset, (orig & 0xff000000) | (delta & 0xffffff), true);
          break;
        }
        case 'arm32_pcword_rodata':
        case 'arm32_pcword_code':
        case 'arm32_pcword_bss':
        case 'arm32_pcword_got': {
          // Word sits at A+8; 'add Rd, pc, Rd' sits at A+12 (reads pc = A+20 = insnVaddr + 12)
          const addPcVal = insnVaddr + 12;
          textView.setInt32(f.offset, targetVaddr - addPcVal, true);
          break;
        }
      }
    }

    // 9. Section Header String Table (.shstrtab) & Section Headers
    // 0: NULL, 1: .dynsym, 2: .dynstr, 3: .hash, 4: .rela.dyn/.rel.dyn, 5: .rodata, 6: .text,
    // 7: .dynamic, 8: .got, 9: .bss, 10: .shstrtab
    const shstrParts: number[] = [0];
    const addShName = (s: string) => {
      const off = shstrParts.length;
      const bytes = new TextEncoder().encode(s);
      for (const b of bytes) shstrParts.push(b);
      shstrParts.push(0);
      return off;
    };
    const shNames = [
      0,
      addShName('.dynsym'),
      addShName('.dynstr'),
      addShName('.hash'),
      addShName(is64 ? '.rela.dyn' : '.rel.dyn'),
      addShName('.rodata'),
      addShName('.text'),
      addShName('.dynamic'),
      addShName('.got'),
      addShName('.bss'),
      addShName('.shstrtab'),
    ];
    const shstrtabBytes = new Uint8Array(shstrParts);
    const shstrtabOff = alignUp(rwFileEnd, 4);
    const shoff = alignUp(shstrtabOff + shstrtabBytes.length, 8);
    const shnum = 11;
    const totalFileSize = shoff + shnum * shdrSize;

    const out = new Uint8Array(totalFileSize);
    const view = new DataView(out.buffer);

    // 10. ELF Header
    const eMachine = this.abi === 'x86_64' ? 62 : this.abi === 'arm64-v8a' ? 183 : 40;
    const eFlags = this.abi === 'armeabi-v7a' ? 0x05000000 : 0;
    out.set([0x7f, 0x45, 0x4c, 0x46, is64 ? 2 : 1, 1, 1, 0], 0);
    view.setUint16(16, 3, true); // ET_DYN
    view.setUint16(18, eMachine, true);
    view.setUint32(20, 1, true); // EV_CURRENT
    if (is64) {
      view.setBigUint64(24, BigInt(expVaddr), true);
      view.setBigUint64(32, BigInt(ehdrSize), true); // e_phoff
      view.setBigUint64(40, BigInt(shoff), true);
      view.setUint32(48, eFlags, true);
      view.setUint16(52, ehdrSize, true);
      view.setUint16(54, phdrSize, true);
      view.setUint16(56, phdrCount, true);
      view.setUint16(58, shdrSize, true);
      view.setUint16(60, shnum, true);
      view.setUint16(62, 10, true); // e_shstrndx
    } else {
      view.setUint32(24, expVaddr >>> 0, true);
      view.setUint32(28, ehdrSize, true);
      view.setUint32(32, shoff >>> 0, true);
      view.setUint32(36, eFlags, true);
      view.setUint16(40, ehdrSize, true);
      view.setUint16(42, phdrSize, true);
      view.setUint16(44, phdrCount, true);
      view.setUint16(46, shdrSize, true);
      view.setUint16(48, shnum, true);
      view.setUint16(50, 10, true);
    }

    // 11. Program Headers
    const writePhdr = (
      idx: number,
      type: number,
      flags: number,
      off: number,
      vaddr: number,
      filesz: number,
      memsz: number,
      align: number
    ) => {
      const p = ehdrSize + idx * phdrSize;
      if (is64) {
        view.setUint32(p + 0, type, true);
        view.setUint32(p + 4, flags, true);
        view.setBigUint64(p + 8, BigInt(off), true);
        view.setBigUint64(p + 16, BigInt(vaddr), true);
        view.setBigUint64(p + 24, BigInt(vaddr), true);
        view.setBigUint64(p + 32, BigInt(filesz), true);
        view.setBigUint64(p + 40, BigInt(memsz), true);
        view.setBigUint64(p + 48, BigInt(align), true);
      } else {
        view.setUint32(p + 0, type, true);
        view.setUint32(p + 4, off >>> 0, true);
        view.setUint32(p + 8, vaddr >>> 0, true);
        view.setUint32(p + 12, vaddr >>> 0, true);
        view.setUint32(p + 16, filesz >>> 0, true);
        view.setUint32(p + 20, memsz >>> 0, true);
        view.setUint32(p + 24, flags, true);
        view.setUint32(p + 28, align >>> 0, true);
      }
    };

    writePhdr(0, 1, 5, 0, 0, rxFileEnd, rxFileEnd, pageAlign); // PT_LOAD R+X
    writePhdr(1, 1, 6, rwOff, rwVaddr, rwFileEnd - rwOff, rwMemEnd - rwVaddr, pageAlign); // PT_LOAD R+W
    writePhdr(2, 2, 6, dynamicVaddr, dynamicVaddr, dynamicBytes.length, dynamicBytes.length, this.ptrSize); // PT_DYNAMIC
    writePhdr(3, 0x6474e551, 6, 0, 0, 0, 0, 16); // PT_GNU_STACK R+W

    // 12. Copy Section Payloads
    out.set(dynsymBytes, dynsymOff);
    out.set(dynstrBytes, dynstrOff);
    out.set(hashBytes, hashOff);
    out.set(relDynBytes, relDynOff);
    out.set(rodataBytes, rodataOff);
    out.set(textBytes, textOff);
    out.set(dynamicBytes, dynamicVaddr);
    out.set(gotBytes, gotVaddr);
    out.set(shstrtabBytes, shstrtabOff);

    // 13. Section Headers
    const writeShdr = (
      idx: number,
      nameOff: number,
      type: number,
      flags: number,
      addr: number,
      off: number,
      size: number,
      link: number,
      info: number,
      align: number,
      entsize: number
    ) => {
      const s = shoff + idx * shdrSize;
      if (is64) {
        view.setUint32(s + 0, nameOff, true);
        view.setUint32(s + 4, type, true);
        view.setBigUint64(s + 8, BigInt(flags), true);
        view.setBigUint64(s + 16, BigInt(addr), true);
        view.setBigUint64(s + 24, BigInt(off), true);
        view.setBigUint64(s + 32, BigInt(size), true);
        view.setUint32(s + 40, link, true);
        view.setUint32(s + 44, info, true);
        view.setBigUint64(s + 48, BigInt(align), true);
        view.setBigUint64(s + 56, BigInt(entsize), true);
      } else {
        view.setUint32(s + 0, nameOff, true);
        view.setUint32(s + 4, type, true);
        view.setUint32(s + 8, flags, true);
        view.setUint32(s + 12, addr >>> 0, true);
        view.setUint32(s + 16, off >>> 0, true);
        view.setUint32(s + 20, size >>> 0, true);
        view.setUint32(s + 24, link, true);
        view.setUint32(s + 28, info, true);
        view.setUint32(s + 32, align >>> 0, true);
        view.setUint32(s + 36, entsize >>> 0, true);
      }
    };

    writeShdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    writeShdr(1, shNames[1], 11, 2, dynsymOff, dynsymOff, dynsymBytes.length, 2, 1, 8, symSize);
    writeShdr(2, shNames[2], 3, 2, dynstrOff, dynstrOff, dynstrBytes.length, 0, 0, 1, 0);
    writeShdr(3, shNames[3], 5, 2, hashOff, hashOff, hashBytes.length, 1, 0, 4, 4);
    writeShdr(
      4,
      shNames[4],
      is64 ? 4 : 9,
      2,
      relDynOff,
      relDynOff,
      relDynBytes.length,
      1,
      0,
      8,
      relEntSize
    );
    writeShdr(5, shNames[5], 1, 2, rodataOff, rodataOff, rodataBytes.length, 0, 0, 16, 0);
    writeShdr(6, shNames[6], 1, 6, textOff, textOff, textBytes.length, 0, 0, 16, 0);
    writeShdr(7, shNames[7], 6, 3, dynamicVaddr, dynamicVaddr, dynamicBytes.length, 2, 0, this.ptrSize, dynEntSize);
    writeShdr(8, shNames[8], 1, 3, gotVaddr, gotVaddr, gotBytes.length, 0, 0, this.ptrSize, this.ptrSize);
    writeShdr(9, shNames[9], 8, 3, bssVaddr, rwFileEnd, bssSizeAligned, 0, 0, 16, 0);
    writeShdr(10, shNames[10], 3, 0, 0, shstrtabOff, shstrtabBytes.length, 0, 0, 1, 0);

    return out;
  }
}

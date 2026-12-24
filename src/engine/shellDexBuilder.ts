import {
  ACC_CONSTRUCTOR,
  ACC_FINAL,
  ACC_NATIVE,
  ACC_PRIVATE,
  ACC_PROTECTED,
  ACC_PUBLIC,
  ACC_STATIC,
  ACC_VOLATILE,
  computeAdler32,
  computeSha1,
  writeUleb128,
} from './dexParser';
import { ProtectionConfig } from './types';

function writeSleb128(value: number): number[] {
  const bytes: number[] = [];
  let more = true;
  let v = value | 0;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    bytes.push(b);
  }
  return bytes;
}

function writeU16(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
}

function writeU32(buf: Uint8Array, off: number, val: number) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >> 8) & 0xff;
  buf[off + 2] = (val >> 16) & 0xff;
  buf[off + 3] = (val >> 24) & 0xff;
}

interface FieldSpec {
  cls: string;
  type: string;
  name: string;
  flags: number;
}

interface MethodSpec {
  cls: string;
  name: string;
  ret: string;
  params: string[];
  flags: number;
  isDirect: boolean;
  body?: (ctx: EmitCtx) => void;
}

interface TryCatchSpec {
  startUnit: number;
  endUnit: number;
  handlerUnit: number;
}

interface CodeBlockResult {
  regs: number;
  ins: number;
  outs: number;
  units: number[];
  tries: TryCatchSpec[];
}

class DalvikMethodBuilder {
  private units: number[] = [];
  private labels = new Map<string, number>();
  private fixups: { unitIdx: number; target: string; is32?: boolean }[] = [];
  private tries: TryCatchSpec[] = [];
  private labelSeq = 0;

  constructor(
    private readonly regs: number,
    private readonly ins: number,
    private readonly outs: number,
    private readonly sIdx: (s: string) => number,
    private readonly tIdx: (t: string) => number,
    private readonly fIdx: (cls: string, name: string, type: string) => number,
    private readonly mIdx: (cls: string, name: string, ret: string, params: string[]) => number
  ) {}

  newLabel(prefix = 'L'): string {
    return `${prefix}_${this.labelSeq++}`;
  }

  label(name: string) {
    this.labels.set(name, this.units.length);
  }

  get pc(): number {
    return this.units.length;
  }

  addTryCatch(startUnit: number, endUnit: number, handlerUnit: number) {
    this.tries.push({ startUnit, endUnit, handlerUnit });
  }

  nop() {
    this.units.push(0x0000);
  }

  moveObj(dst: number, src: number) {
    this.units.push(0x0007 | ((dst & 0xf) << 8) | ((src & 0xf) << 12));
  }

  moveResult(dst: number) {
    this.units.push(0x000a | ((dst & 0xff) << 8));
  }

  moveResultObj(dst: number) {
    this.units.push(0x000c | ((dst & 0xff) << 8));
  }

  moveException(dst: number) {
    this.units.push(0x000d | ((dst & 0xff) << 8));
  }

  returnVoid() {
    this.units.push(0x000e);
  }

  returnVal(reg: number) {
    this.units.push(0x000f | ((reg & 0xff) << 8));
  }

  returnObj(reg: number) {
    this.units.push(0x0011 | ((reg & 0xff) << 8));
  }

  const4(reg: number, valSigned4: number) {
    this.units.push(0x0012 | ((reg & 0xf) << 8) | ((valSigned4 & 0xf) << 12));
  }

  const16(reg: number, valSigned16: number) {
    this.units.push(0x0013 | ((reg & 0xff) << 8), valSigned16 & 0xffff);
  }

  const32(reg: number, val32: number) {
    this.units.push(0x0014 | ((reg & 0xff) << 8), val32 & 0xffff, (val32 >>> 16) & 0xffff);
  }

  constString(reg: number, text: string) {
    const id = this.sIdx(text);
    if (id <= 0xffff) {
      this.units.push(0x001a | ((reg & 0xff) << 8), id & 0xffff);
    } else {
      this.units.push(0x001b | ((reg & 0xff) << 8), id & 0xffff, (id >>> 16) & 0xffff);
    }
  }

  constClass(reg: number, desc: string) {
    this.units.push(0x001c | ((reg & 0xff) << 8), this.tIdx(desc) & 0xffff);
  }

  checkCast(reg: number, desc: string) {
    this.units.push(0x001f | ((reg & 0xff) << 8), this.tIdx(desc) & 0xffff);
  }

  newInstance(reg: number, desc: string) {
    this.units.push(0x0022 | ((reg & 0xff) << 8), this.tIdx(desc) & 0xffff);
  }

  goto(target: string) {
    this.fixups.push({ unitIdx: this.units.length, target });
    this.units.push(0x0029, 0x0000); // always use goto/16 (29 00 off16) to support any jump distance
  }

  ifEqz(reg: number, target: string) {
    this.fixups.push({ unitIdx: this.units.length, target });
    this.units.push(0x0038 | ((reg & 0xff) << 8), 0x0000);
  }

  ifNez(reg: number, target: string) {
    this.fixups.push({ unitIdx: this.units.length, target });
    this.units.push(0x0039 | ((reg & 0xff) << 8), 0x0000);
  }

  ifEq(a: number, b: number, target: string) {
    this.fixups.push({ unitIdx: this.units.length, target });
    this.units.push(0x0032 | ((a & 0xf) << 8) | ((b & 0xf) << 12), 0x0000);
  }

  ifNe(a: number, b: number, target: string) {
    this.fixups.push({ unitIdx: this.units.length, target });
    this.units.push(0x0033 | ((a & 0xf) << 8) | ((b & 0xf) << 12), 0x0000);
  }

  iget(op: 0x52 | 0x53 | 0x54, dst: number, obj: number, cls: string, name: string, type: string) {
    this.units.push(op | ((dst & 0xf) << 8) | ((obj & 0xf) << 12), this.fIdx(cls, name, type));
  }

  iput(op: 0x59 | 0x5a | 0x5b, src: number, obj: number, cls: string, name: string, type: string) {
    this.units.push(op | ((src & 0xf) << 8) | ((obj & 0xf) << 12), this.fIdx(cls, name, type));
  }

  sget(op: 0x60 | 0x61 | 0x62 | 0x63, dst: number, cls: string, name: string, type: string) {
    this.units.push(op | ((dst & 0xff) << 8), this.fIdx(cls, name, type));
  }

  sput(op: 0x67 | 0x68 | 0x69 | 0x6a, src: number, cls: string, name: string, type: string) {
    this.units.push(op | ((src & 0xff) << 8), this.fIdx(cls, name, type));
  }

  private invoke35c(
    opcode: number,
    argRegs: number[],
    cls: string,
    name: string,
    ret: string,
    params: string[]
  ) {
    const count = argRegs.length;
    if (count > 5) throw new Error('invoke35c max 5 args');
    const c = argRegs[0] ?? 0;
    const d = argRegs[1] ?? 0;
    const e = argRegs[2] ?? 0;
    const f = argRegs[3] ?? 0;
    const g = argRegs[4] ?? 0;
    const unit0 = (opcode & 0xff) | ((g & 0xf) << 8) | ((count & 0xf) << 12);
    const unit1 = this.mIdx(cls, name, ret, params);
    const unit2 = (c & 0xf) | ((d & 0xf) << 4) | ((e & 0xf) << 8) | ((f & 0xf) << 12);
    this.units.push(unit0, unit1, unit2);
  }

  invokeVirtual(args: number[], cls: string, name: string, ret: string, params: string[]) {
    this.invoke35c(0x6e, args, cls, name, ret, params);
  }

  invokeSuper(args: number[], cls: string, name: string, ret: string, params: string[]) {
    this.invoke35c(0x6f, args, cls, name, ret, params);
  }

  invokeDirect(args: number[], cls: string, name: string, ret: string, params: string[]) {
    this.invoke35c(0x70, args, cls, name, ret, params);
  }

  invokeStatic(args: number[], cls: string, name: string, ret: string, params: string[]) {
    this.invoke35c(0x71, args, cls, name, ret, params);
  }

  invokeInterface(args: number[], cls: string, name: string, ret: string, params: string[]) {
    this.invoke35c(0x72, args, cls, name, ret, params);
  }

  finish(): CodeBlockResult {
    for (const fx of this.fixups) {
      const targetPc = this.labels.get(fx.target);
      if (targetPc === undefined) throw new Error(`Missing Dalvik label: ${fx.target}`);
      const delta = targetPc - fx.unitIdx;
      this.units[fx.unitIdx + 1] = delta & 0xffff;
    }
    return {
      regs: this.regs,
      ins: this.ins,
      outs: this.outs,
      units: this.units,
      tries: this.tries,
    };
  }
}

type EmitCtx = DalvikMethodBuilder;

/**
 * Generates a self-contained, strictly verified Android DEX containing:
 *  1. <pkg>.VanguardBootstrapApp (extends android.app.Application, with ACC_NATIVE
 *     attachBaseContext & onCreate bound from lib<name>.so in JNI_OnLoad)
 *  2. <pkg>.VanguardCrashHandler (UncaughtExceptionHandler catching Java, JNI, & native faults)
 *  3. <pkg>.VanguardCrashActivity (full-screen scrollable Crash Logs UI with Copy & Restart)
 */
export async function buildShellBootstrapDex(config: ProtectionConfig): Promise<Uint8Array> {
  const pkgSlash = (config.packageName || 'com.vaultbank.app').replace(/\./g, '/');
  const bootDesc = `L${config.bootstrapApplicationClass.replace(/\./g, '/')};`;
  const handlerDesc = `L${pkgSlash}/VanguardCrashHandler;`;
  const activityDesc = `L${pkgSlash}/VanguardCrashActivity;`;
  const nativeLibName = config.nativeLibName || 'vanguard_core';

  const T_OBJ = 'Ljava/lang/Object;';
  const T_STR = 'Ljava/lang/String;';
  const T_CS = 'Ljava/lang/CharSequence;';
  const T_CLS = 'Ljava/lang/Class;';
  const T_TH = 'Ljava/lang/Throwable;';
  const T_THD = 'Ljava/lang/Thread;';
  const T_UEH = 'Ljava/lang/Thread$UncaughtExceptionHandler;';
  const T_SYS = 'Ljava/lang/System;';
  const T_PROC = 'Landroid/os/Process;';
  const T_BUILD = 'Landroid/os/Build;';
  const T_BUILD_V = 'Landroid/os/Build$VERSION;';
  const T_SB = 'Ljava/lang/StringBuilder;';
  const T_APP = 'Landroid/app/Application;';
  const T_ACT = 'Landroid/app/Activity;';
  const T_CTX = 'Landroid/content/Context;';
  const T_INTENT = 'Landroid/content/Intent;';
  const T_PM = 'Landroid/content/pm/PackageManager;';
  const T_BUNDLE = 'Landroid/os/Bundle;';
  const T_LOG = 'Landroid/util/Log;';
  const T_VIEW = 'Landroid/view/View;';
  const T_VG = 'Landroid/view/ViewGroup;';
  const T_VLP = 'Landroid/view/ViewGroup$LayoutParams;';
  const T_ONCLICK = 'Landroid/view/View$OnClickListener;';
  const T_LL = 'Landroid/widget/LinearLayout;';
  const T_LLP = 'Landroid/widget/LinearLayout$LayoutParams;';
  const T_SV = 'Landroid/widget/ScrollView;';
  const T_TV = 'Landroid/widget/TextView;';
  const T_BTN = 'Landroid/widget/Button;';
  const T_TF = 'Landroid/graphics/Typeface;';
  const T_TOAST = 'Landroid/widget/Toast;';
  const T_CLIP = 'Landroid/content/ClipboardManager;';
  const T_CLIPDATA = 'Landroid/content/ClipData;';
  const T_FILE = 'Ljava/io/File;';
  const T_FOS = 'Ljava/io/FileOutputStream;';
  const T_ARR_B = '[B';
  const T_VOID = 'V';
  const T_BOOL = 'Z';
  const T_INT = 'I';
  const T_FLOAT = 'F';

  const classes: {
    cls: string;
    superCls: string;
    interfaces: string[];
    fields: FieldSpec[];
    methods: MethodSpec[];
  }[] = [
    // 1. VanguardCrashHandler
    {
      cls: handlerDesc,
      superCls: T_OBJ,
      interfaces: [T_UEH],
      fields: [
        { cls: handlerDesc, name: 'sAppRef', type: T_CTX, flags: ACC_PUBLIC | ACC_STATIC },
        { cls: handlerDesc, name: 'sPendingCrash', type: T_STR, flags: ACC_PUBLIC | ACC_STATIC },
        { cls: handlerDesc, name: 'sNativeTrace', type: T_STR, flags: ACC_PUBLIC | ACC_STATIC },
        {
          cls: handlerDesc,
          name: 'sHandling',
          type: T_BOOL,
          flags: ACC_PUBLIC | ACC_STATIC | ACC_VOLATILE,
        },
      ],
      methods: [
        {
          cls: handlerDesc,
          name: '<init>',
          ret: T_VOID,
          params: [],
          flags: ACC_PUBLIC | ACC_CONSTRUCTOR,
          isDirect: true,
          body: (b) => {
            b.invokeDirect([0], T_OBJ, '<init>', T_VOID, []);
            b.returnVoid();
          },
        },
        {
          cls: handlerDesc,
          name: 'install',
          ret: T_VOID,
          params: [T_CTX],
          flags: ACC_PUBLIC | ACC_STATIC,
          isDirect: true,
          body: (b) => {
            // v1 = ctx arg
            const skipCtx = b.newLabel('skipCtx');
            b.ifEqz(1, skipCtx);
            b.sput(0x69, 1, handlerDesc, 'sAppRef', T_CTX);
            b.label(skipCtx);
            b.newInstance(0, handlerDesc);
            b.invokeDirect([0], handlerDesc, '<init>', T_VOID, []);
            b.invokeStatic([0], T_THD, 'setDefaultUncaughtExceptionHandler', T_VOID, [T_UEH]);
            b.returnVoid();
          },
        },
        {
          cls: handlerDesc,
          name: 'setNativeTrace',
          ret: T_VOID,
          params: [T_STR],
          flags: ACC_PUBLIC | ACC_STATIC,
          isDirect: true,
          body: (b) => {
            b.sput(0x69, 0, handlerDesc, 'sNativeTrace', T_STR);
            b.returnVoid();
          },
        },
        {
          cls: handlerDesc,
          name: 'resolveContext',
          ret: T_CTX,
          params: [],
          flags: ACC_PUBLIC | ACC_STATIC,
          isDirect: true,
          // regs: 5 (v0..v4), ins: 0, outs: 3
          body: (b) => {
            // 1. Check sAppRef if it has a valid mBase (getPackageName() does not throw)
            b.sget(0x62, 0, handlerDesc, 'sAppRef', T_CTX);
            const tryAt = b.newLabel('tryAt');
            b.ifEqz(0, tryAt);
            const t0 = b.pc;
            b.invokeVirtual([0], T_CTX, 'getPackageName', T_STR, []);
            const t1 = b.pc;
            b.returnObj(0);
            b.addTryCatch(t0, t1, b.pc);
            b.moveException(0);

            // 2. Fallback: ActivityThread.currentApplication()
            b.label(tryAt);
            const r0 = b.pc;
            b.constString(1, 'android.app.ActivityThread');
            b.invokeStatic([1], T_CLS, 'forName', T_CLS, [T_STR]);
            b.moveResultObj(1);
            b.constString(2, 'currentApplication');
            b.const4(3, 0);
            b.invokeVirtual([1, 2, 3], T_CLS, 'getMethod', 'Ljava/lang/reflect/Method;', [
              T_STR,
              '[Ljava/lang/Class;',
            ]);
            b.moveResultObj(2);
            b.const4(3, 0);
            b.invokeVirtual([2, 3, 3], 'Ljava/lang/reflect/Method;', 'invoke', T_OBJ, [
              T_OBJ,
              '[Ljava/lang/Object;',
            ]);
            b.moveResultObj(0);
            b.checkCast(0, T_CTX);
            const trySys = b.newLabel('trySys');
            b.ifEqz(0, trySys);
            b.invokeVirtual([0], T_CTX, 'getPackageName', T_STR, []);
            const r1 = b.pc;
            b.returnObj(0);
            b.addTryCatch(r0, r1, b.pc);
            b.moveException(0);

            // 3. Fallback: ActivityThread.currentActivityThread().getSystemContext()
            b.label(trySys);
            const s0 = b.pc;
            b.constString(1, 'android.app.ActivityThread');
            b.invokeStatic([1], T_CLS, 'forName', T_CLS, [T_STR]);
            b.moveResultObj(1);
            b.constString(2, 'currentActivityThread');
            b.const4(3, 0);
            b.invokeVirtual([1, 2, 3], T_CLS, 'getMethod', 'Ljava/lang/reflect/Method;', [
              T_STR,
              '[Ljava/lang/Class;',
            ]);
            b.moveResultObj(2);
            b.const4(3, 0);
            b.invokeVirtual([2, 3, 3], 'Ljava/lang/reflect/Method;', 'invoke', T_OBJ, [
              T_OBJ,
              '[Ljava/lang/Object;',
            ]);
            b.moveResultObj(4); // atObj
            b.constString(2, 'getSystemContext');
            b.const4(3, 0);
            b.invokeVirtual([1, 2, 3], T_CLS, 'getMethod', 'Ljava/lang/reflect/Method;', [
              T_STR,
              '[Ljava/lang/Class;',
            ]);
            b.moveResultObj(2);
            b.const4(3, 0);
            b.invokeVirtual([2, 4, 3], 'Ljava/lang/reflect/Method;', 'invoke', T_OBJ, [
              T_OBJ,
              '[Ljava/lang/Object;',
            ]);
            b.moveResultObj(0);
            b.checkCast(0, T_CTX);
            const s1 = b.pc;
            b.returnObj(0);
            b.addTryCatch(s0, s1, b.pc);
            b.moveException(0);

            b.sget(0x62, 0, handlerDesc, 'sAppRef', T_CTX);
            b.returnObj(0);
          },
        },
        {
          cls: handlerDesc,
          name: 'formatThrowable',
          ret: T_STR,
          params: [T_STR, T_TH],
          flags: ACC_PUBLIC | ACC_STATIC,
          isDirect: true,
          // regs: 6 (v0..v3 local, v4=headline, v5=t), ins: 2, outs: 2
          body: (b) => {
            b.newInstance(0, T_SB);
            b.invokeDirect([0], T_SB, '<init>', T_VOID, []);
            b.constString(1, '=== DexVanguard Crash Logs ===\nReason: ');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.invokeVirtual([0, 4], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, '\nDevice: ');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.sget(0x62, 1, T_BUILD, 'MODEL', T_STR);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, ' | Android ');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.sget(0x62, 1, T_BUILD_V, 'RELEASE', T_STR);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, ' (SDK ');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.sget(0x60, 1, T_BUILD_V, 'SDK_INT', T_INT);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_INT]);
            b.constString(1, ')\nPackage: ');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, config.packageName || 'app');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, '\nNative Engine: lib');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, nativeLibName);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, '.so\n');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);

            const noTrace = b.newLabel('noTrace');
            b.sget(0x62, 2, handlerDesc, 'sNativeTrace', T_STR);
            b.ifEqz(2, noTrace);
            b.constString(1, '\n--- Native Diagnostic Trace ---\n');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.invokeVirtual([0, 2], T_SB, 'append', T_SB, [T_STR]);
            b.constString(1, '\n');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.label(noTrace);

            const noStack = b.newLabel('noStack');
            b.ifEqz(5, noStack);
            b.constString(1, '\n--- Stack Trace ---\n');
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.invokeStatic([5], T_LOG, 'getStackTraceString', T_STR, [T_TH]);
            b.moveResultObj(1);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.label(noStack);

            b.invokeVirtual([0], T_SB, 'toString', T_STR, []);
            b.moveResultObj(0);
            b.returnObj(0);
          },
        },
        {
          cls: handlerDesc,
          name: 'launchCrashUi',
          ret: T_VOID,
          params: [T_CTX, T_STR],
          flags: ACC_PUBLIC | ACC_STATIC,
          isDirect: true,
          // regs: 6 (v0..v3, v4=ctx, v5=report), ins: 2, outs: 3
          body: (b) => {
            // Validate ctx (it may be an Application whose mBase is still null)
            const needResolve = b.newLabel('needResolve');
            const haveCtx = b.newLabel('haveCtx');
            const done = b.newLabel('done');
            b.ifEqz(4, needResolve);
            const v0 = b.pc;
            b.invokeVirtual([4], T_CTX, 'getFilesDir', T_FILE, []);
            b.moveResultObj(0);
            const v1 = b.pc;
            b.ifNez(0, haveCtx);
            b.goto(needResolve);
            b.addTryCatch(v0, v1, b.pc);
            b.moveException(0);

            b.label(needResolve);
            b.invokeStatic([], handlerDesc, 'resolveContext', T_CTX, []);
            b.moveResultObj(4);
            b.ifEqz(4, done);
            b.label(haveCtx);

            // Try saving full log to <filesDir>/vg_crash.log cleanly
            const skipWrite = b.newLabel('skipWrite');
            const t0 = b.pc;
            b.invokeVirtual([4], T_CTX, 'getFilesDir', T_FILE, []);
            b.moveResultObj(0);
            b.ifEqz(0, skipWrite);
            b.newInstance(1, T_FILE);
            b.constString(2, 'vg_crash.log');
            b.invokeDirect([1, 0, 2], T_FILE, '<init>', T_VOID, [T_FILE, T_STR]);
            b.newInstance(0, T_FOS);
            b.invokeDirect([0, 1], T_FOS, '<init>', T_VOID, [T_FILE]);
            b.constString(2, 'UTF-8');
            b.invokeVirtual([5, 2], T_STR, 'getBytes', T_ARR_B, [T_STR]);
            b.moveResultObj(1);
            b.invokeVirtual([0, 1], T_FOS, 'write', T_VOID, [T_ARR_B]);
            b.invokeVirtual([0], T_FOS, 'close', T_VOID, []);
            const t1 = b.pc;
            b.goto(skipWrite);
            b.addTryCatch(t0, t1, b.pc);
            b.moveException(0);
            b.label(skipWrite);

            // Launch VanguardCrashActivity via explicit setClassName(pkg, pkg.VanguardCrashActivity)
            const s0 = b.pc;
            b.newInstance(0, T_INTENT);
            b.invokeDirect([0], T_INTENT, '<init>', T_VOID, []);
            b.constString(1, config.packageName || 'com.vaultbank.app');
            b.constString(2, `${config.packageName || 'com.vaultbank.app'}.VanguardCrashActivity`);
            b.invokeVirtual([0, 1, 2], T_INTENT, 'setClassName', T_INTENT, [T_STR, T_STR]);
            b.const32(1, 0x10008000); // FLAG_ACTIVITY_NEW_TASK | FLAG_ACTIVITY_CLEAR_TASK
            b.invokeVirtual([0, 1], T_INTENT, 'addFlags', T_INTENT, [T_INT]);
            b.constString(1, 'vg_crash_log');
            b.invokeVirtual([0, 1, 5], T_INTENT, 'putExtra', T_INTENT, [T_STR, T_STR]);
            b.invokeVirtual([4, 0], T_CTX, 'startActivity', T_VOID, [T_INTENT]);
            const s1 = b.pc;
            b.goto(done);
            b.addTryCatch(s0, s1, b.pc);
            b.moveException(0);
            b.label(done);
            b.returnVoid();
          },
        },
        {
          cls: handlerDesc,
          name: 'uncaughtException',
          ret: T_VOID,
          params: [T_THD, T_TH],
          flags: ACC_PUBLIC,
          isDirect: false,
          // regs: 7 (v0..v3, v4=this, v5=thread, v6=ex), ins: 3, outs: 2
          body: (b) => {
            const done = b.newLabel('done');
            b.sget(0x63, 0, handlerDesc, 'sHandling', T_BOOL);
            b.ifNez(0, done);
            b.const4(0, 1);
            b.sput(0x6a, 0, handlerDesc, 'sHandling', T_BOOL);

            b.invokeVirtual([5], T_THD, 'getName', T_STR, []);
            b.moveResultObj(1);
            b.newInstance(0, T_SB);
            b.invokeDirect([0], T_SB, '<init>', T_VOID, []);
            b.constString(2, 'Uncaught Exception on thread: ');
            b.invokeVirtual([0, 2], T_SB, 'append', T_SB, [T_STR]);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.invokeVirtual([0], T_SB, 'toString', T_STR, []);
            b.moveResultObj(0);

            b.invokeStatic([0, 6], handlerDesc, 'formatThrowable', T_STR, [T_STR, T_TH]);
            b.moveResultObj(1);

            const noPend = b.newLabel('noPend');
            b.sget(0x62, 2, handlerDesc, 'sPendingCrash', T_STR);
            b.ifEqz(2, noPend);
            b.newInstance(0, T_SB);
            b.invokeDirect([0], T_SB, '<init>', T_VOID, []);
            b.invokeVirtual([0, 2], T_SB, 'append', T_SB, [T_STR]);
            b.constString(3, '\n\n--- Secondary Trigger ---\n');
            b.invokeVirtual([0, 3], T_SB, 'append', T_SB, [T_STR]);
            b.invokeVirtual([0, 1], T_SB, 'append', T_SB, [T_STR]);
            b.invokeVirtual([0], T_SB, 'toString', T_STR, []);
            b.moveResultObj(1);
            b.label(noPend);

            b.sget(0x62, 0, handlerDesc, 'sAppRef', T_CTX);
            b.invokeStatic([0, 1], handlerDesc, 'launchCrashUi', T_VOID, [T_CTX, T_STR]);

            b.invokeStatic([], T_PROC, 'myPid', T_INT, []);
            b.moveResult(0);
            b.invokeStatic([0], T_PROC, 'killProcess', T_VOID, [T_INT]);
            b.const16(0, 10);
            b.invokeStatic([0], T_SYS, 'exit', T_VOID, [T_INT]);
            b.label(done);
            b.returnVoid();
          },
        },
      ],
    },
    // 2. VanguardCrashActivity
    {
      cls: activityDesc,
      superCls: T_ACT,
      interfaces: [T_ONCLICK],
      fields: [
        { cls: activityDesc, name: 'mCrashText', type: T_STR, flags: ACC_PRIVATE },
        { cls: activityDesc, name: 'mCopyBtn', type: T_BTN, flags: ACC_PRIVATE },
      ],
      methods: [
        {
          cls: activityDesc,
          name: '<init>',
          ret: T_VOID,
          params: [],
          flags: ACC_PUBLIC | ACC_CONSTRUCTOR,
          isDirect: true,
          body: (b) => {
            b.invokeDirect([0], T_ACT, '<init>', T_VOID, []);
            b.returnVoid();
          },
        },
        {
          cls: activityDesc,
          name: 'onCreate',
          ret: T_VOID,
          params: [T_BUNDLE],
          flags: ACC_PROTECTED,
          isDirect: false,
          // regs: 10 (v0..v7, v8=this, v9=savedInstanceState), ins: 2, outs: 5
          body: (b) => {
            b.const4(0, 1); // FEATURE_NO_TITLE = 1 (must precede super.onCreate on all OEM themes)
            b.invokeVirtual([8, 0], T_ACT, 'requestWindowFeature', T_BOOL, [T_INT]);
            b.invokeSuper([8, 9], T_ACT, 'onCreate', T_VOID, [T_BUNDLE]);

            // Resolve crash text from Intent extra
            b.invokeVirtual([8], T_ACT, 'getIntent', T_INTENT, []);
            b.moveResultObj(0);
            b.const4(1, 0);
            const noIntent = b.newLabel('noIntent');
            b.ifEqz(0, noIntent);
            b.constString(2, 'vg_crash_log');
            b.invokeVirtual([0, 2], T_INTENT, 'getStringExtra', T_STR, [T_STR]);
            b.moveResultObj(1);
            b.label(noIntent);

            const haveTxt = b.newLabel('haveTxt');
            b.ifNez(1, haveTxt);
            b.constString(1, 'DexVanguard caught an unexpected crash, but no stack trace extra was attached.');
            b.label(haveTxt);
            b.iput(0x5b, 1, 8, activityDesc, 'mCrashText', T_STR);

            // Root LinearLayout (v0)
            b.newInstance(0, T_LL);
            b.invokeDirect([0, 8], T_LL, '<init>', T_VOID, [T_CTX]);
            b.const4(2, 1); // VERTICAL
            b.invokeVirtual([0, 2], T_LL, 'setOrientation', T_VOID, [T_INT]);
            b.const32(2, 0xff0f172a | 0);
            b.invokeVirtual([0, 2], T_VIEW, 'setBackgroundColor', T_VOID, [T_INT]);
            b.const16(2, 36);
            b.const16(3, 72);
            b.invokeVirtual([0, 2, 3, 2, 2], T_VIEW, 'setPadding', T_VOID, [
              T_INT,
              T_INT,
              T_INT,
              T_INT,
            ]);

            // Title TextView (v2)
            b.newInstance(2, T_TV);
            b.invokeDirect([2, 8], T_TV, '<init>', T_VOID, [T_CTX]);
            b.constString(3, 'App Crash Logs');
            b.invokeVirtual([2, 3], T_TV, 'setText', T_VOID, [T_CS]);
            b.const32(3, 0xfff87171 | 0);
            b.invokeVirtual([2, 3], T_TV, 'setTextColor', T_VOID, [T_INT]);
            b.const32(3, 0x41a00000); // float 20.0f
            b.invokeVirtual([2, 3], T_TV, 'setTextSize', T_VOID, [T_FLOAT]);
            b.invokeVirtual([0, 2], T_VG, 'addView', T_VOID, [T_VIEW]);

            // Subtitle TextView (v2)
            b.newInstance(2, T_TV);
            b.invokeDirect([2, 8], T_TV, '<init>', T_VOID, [T_CTX]);
            b.constString(3, 'The runtime caught an error instead of crashing. Copy logs below to inspect.');
            b.invokeVirtual([2, 3], T_TV, 'setText', T_VOID, [T_CS]);
            b.const32(3, 0xff94a3b8 | 0);
            b.invokeVirtual([2, 3], T_TV, 'setTextColor', T_VOID, [T_INT]);
            b.const32(3, 0x41400000); // float 12.0f
            b.invokeVirtual([2, 3], T_TV, 'setTextSize', T_VOID, [T_FLOAT]);
            b.const4(3, 0);
            b.const16(4, 16);
            b.invokeVirtual([2, 3, 3, 3, 4], T_VIEW, 'setPadding', T_VOID, [
              T_INT,
              T_INT,
              T_INT,
              T_INT,
            ]);
            b.invokeVirtual([0, 2], T_VG, 'addView', T_VOID, [T_VIEW]);

            // Button bar LinearLayout (v2)
            b.newInstance(2, T_LL);
            b.invokeDirect([2, 8], T_LL, '<init>', T_VOID, [T_CTX]);
            b.const4(3, 0); // HORIZONTAL
            b.invokeVirtual([2, 3], T_LL, 'setOrientation', T_VOID, [T_INT]);
            b.const16(4, 24);
            b.invokeVirtual([2, 3, 3, 3, 4], T_VIEW, 'setPadding', T_VOID, [
              T_INT,
              T_INT,
              T_INT,
              T_INT,
            ]);

            // Copy Button (v3) id=1001
            b.newInstance(3, T_BTN);
            b.invokeDirect([3, 8], T_BTN, '<init>', T_VOID, [T_CTX]);
            b.const16(4, 1001);
            b.invokeVirtual([3, 4], T_VIEW, 'setId', T_VOID, [T_INT]);
            b.constString(4, 'Copy Crash Logs');
            b.invokeVirtual([3, 4], T_TV, 'setText', T_VOID, [T_CS]);
            b.const32(4, 0xffffffff | 0);
            b.invokeVirtual([3, 4], T_TV, 'setTextColor', T_VOID, [T_INT]);
            b.const32(4, 0xff2563eb | 0);
            b.invokeVirtual([3, 4], T_VIEW, 'setBackgroundColor', T_VOID, [T_INT]);
            b.const16(4, 28);
            b.const16(5, 16);
            b.invokeVirtual([3, 4, 5, 4, 5], T_VIEW, 'setPadding', T_VOID, [
              T_INT,
              T_INT,
              T_INT,
              T_INT,
            ]);
            b.invokeVirtual([3, 8], T_VIEW, 'setOnClickListener', T_VOID, [T_ONCLICK]);
            b.iput(0x5b, 3, 8, activityDesc, 'mCopyBtn', T_BTN);
            b.invokeVirtual([2, 3], T_VG, 'addView', T_VOID, [T_VIEW]);

            // Spacer View (v3)
            b.newInstance(3, T_VIEW);
            b.invokeDirect([3, 8], T_VIEW, '<init>', T_VOID, [T_CTX]);
            b.newInstance(4, T_VLP);
            b.const16(5, 24);
            b.const4(6, 1);
            b.invokeDirect([4, 5, 6], T_VLP, '<init>', T_VOID, [T_INT, T_INT]);
            b.invokeVirtual([2, 3, 4], T_VG, 'addView', T_VOID, [T_VIEW, T_VLP]);

            // Restart Button (v3) id=1002
            b.newInstance(3, T_BTN);
            b.invokeDirect([3, 8], T_BTN, '<init>', T_VOID, [T_CTX]);
            b.const16(4, 1002);
            b.invokeVirtual([3, 4], T_VIEW, 'setId', T_VOID, [T_INT]);
            b.constString(4, 'Restart App');
            b.invokeVirtual([3, 4], T_TV, 'setText', T_VOID, [T_CS]);
            b.const32(4, 0xffffffff | 0);
            b.invokeVirtual([3, 4], T_TV, 'setTextColor', T_VOID, [T_INT]);
            b.const32(4, 0xff334155 | 0);
            b.invokeVirtual([3, 4], T_VIEW, 'setBackgroundColor', T_VOID, [T_INT]);
            b.const16(4, 28);
            b.const16(5, 16);
            b.invokeVirtual([3, 4, 5, 4, 5], T_VIEW, 'setPadding', T_VOID, [
              T_INT,
              T_INT,
              T_INT,
              T_INT,
            ]);
            b.invokeVirtual([3, 8], T_VIEW, 'setOnClickListener', T_VOID, [T_ONCLICK]);
            b.invokeVirtual([2, 3], T_VG, 'addView', T_VOID, [T_VIEW]);

            b.invokeVirtual([0, 2], T_VG, 'addView', T_VOID, [T_VIEW]);

            // ScrollView (v2) with LayoutParams(-1, 0, 1.0f)
            b.newInstance(2, T_SV);
            b.invokeDirect([2, 8], T_SV, '<init>', T_VOID, [T_CTX]);
            b.const32(3, 0xff020617 | 0);
            b.invokeVirtual([2, 3], T_VIEW, 'setBackgroundColor', T_VOID, [T_INT]);

            // Log TextView (v3)
            b.newInstance(3, T_TV);
            b.invokeDirect([3, 8], T_TV, '<init>', T_VOID, [T_CTX]);
            b.invokeVirtual([3, 1], T_TV, 'setText', T_VOID, [T_CS]);
            b.const32(4, 0xffe2e8f0 | 0);
            b.invokeVirtual([3, 4], T_TV, 'setTextColor', T_VOID, [T_INT]);
            b.const32(4, 0x41300000); // 11.0f
            b.invokeVirtual([3, 4], T_TV, 'setTextSize', T_VOID, [T_FLOAT]);
            b.sget(0x62, 4, T_TF, 'MONOSPACE', T_TF);
            b.invokeVirtual([3, 4], T_TV, 'setTypeface', T_VOID, [T_TF]);
            b.const16(4, 24);
            b.invokeVirtual([3, 4, 4, 4, 4], T_VIEW, 'setPadding', T_VOID, [
              T_INT,
              T_INT,
              T_INT,
              T_INT,
            ]);
            b.const4(4, 1);
            b.invokeVirtual([3, 4], T_TV, 'setTextIsSelectable', T_VOID, [T_BOOL]);

            b.invokeVirtual([2, 3], T_VG, 'addView', T_VOID, [T_VIEW]);

            b.newInstance(3, T_LLP);
            b.const4(4, -1); // MATCH_PARENT
            b.const4(5, 0);
            b.const32(6, 0x3f800000); // weight 1.0f
            b.invokeDirect([3, 4, 5, 6], T_LLP, '<init>', T_VOID, [T_INT, T_INT, T_FLOAT]);
            b.invokeVirtual([0, 2, 3], T_VG, 'addView', T_VOID, [T_VIEW, T_VLP]);

            b.invokeVirtual([8, 0], T_ACT, 'setContentView', T_VOID, [T_VIEW]);
            b.returnVoid();
          },
        },
        {
          cls: activityDesc,
          name: 'onClick',
          ret: T_VOID,
          params: [T_VIEW],
          flags: ACC_PUBLIC,
          isDirect: false,
          // regs: 6 (v0..v3, v4=this, v5=view), ins: 2, outs: 3
          body: (b) => {
            b.invokeVirtual([5], T_VIEW, 'getId', T_INT, []);
            b.moveResult(0);
            b.const16(1, 1001);
            const chkRestart = b.newLabel('chkRestart');
            b.ifNe(0, 1, chkRestart);

            // Copy to clipboard
            b.constString(1, 'clipboard');
            b.invokeVirtual([4, 1], T_CTX, 'getSystemService', T_OBJ, [T_STR]);
            b.moveResultObj(1);
            b.checkCast(1, T_CLIP);
            b.constString(2, 'Crash Log');
            b.iget(0x54, 3, 4, activityDesc, 'mCrashText', T_STR);
            b.invokeStatic([2, 3], T_CLIPDATA, 'newPlainText', T_CLIPDATA, [T_CS, T_CS]);
            b.moveResultObj(2);
            b.invokeVirtual([1, 2], T_CLIP, 'setPrimaryClip', T_VOID, [T_CLIPDATA]);

            b.constString(1, 'Crash logs copied');
            b.const4(2, 0);
            b.invokeStatic([4, 1, 2], T_TOAST, 'makeText', T_TOAST, [T_CTX, T_CS, T_INT]);
            b.moveResultObj(1);
            b.invokeVirtual([1], T_TOAST, 'show', T_VOID, []);

            b.iget(0x54, 1, 4, activityDesc, 'mCopyBtn', T_BTN);
            const done = b.newLabel('done');
            b.ifEqz(1, done);
            b.constString(2, 'Copied!');
            b.invokeVirtual([1, 2], T_TV, 'setText', T_VOID, [T_CS]);
            b.returnVoid();

            b.label(chkRestart);
            b.const16(1, 1002);
            b.ifNe(0, 1, done);
            b.invokeVirtual([4], T_CTX, 'getPackageManager', T_PM, []);
            b.moveResultObj(0);
            b.invokeVirtual([4], T_CTX, 'getPackageName', T_STR, []);
            b.moveResultObj(1);
            b.invokeVirtual([0, 1], T_PM, 'getLaunchIntentForPackage', T_INTENT, [T_STR]);
            b.moveResultObj(0);
            const doFinish = b.newLabel('doFinish');
            b.ifEqz(0, doFinish);
            b.const32(1, 0x10008000);
            b.invokeVirtual([0, 1], T_INTENT, 'addFlags', T_INTENT, [T_INT]);
            b.invokeVirtual([4, 0], T_CTX, 'startActivity', T_VOID, [T_INTENT]);
            b.label(doFinish);
            b.invokeVirtual([4], T_ACT, 'finish', T_VOID, []);
            b.label(done);
            b.returnVoid();
          },
        },
      ],
    },
    // 3. VanguardBootstrapApp
    {
      cls: bootDesc,
      superCls: T_APP,
      interfaces: [],
      fields: [],
      methods: [
        {
          cls: bootDesc,
          name: '<clinit>',
          ret: T_VOID,
          params: [],
          flags: ACC_STATIC | ACC_CONSTRUCTOR,
          isDirect: true,
          // regs: 2, ins: 0, outs: 2
          body: (b) => {
            b.const4(0, 0);
            b.invokeStatic([0], handlerDesc, 'install', T_VOID, [T_CTX]);
            const t0 = b.pc;
            b.constString(0, nativeLibName);
            b.invokeStatic([0], T_SYS, 'loadLibrary', T_VOID, [T_STR]);
            const t1 = b.pc;
            const done = b.newLabel('done');
            b.goto(done);
            b.addTryCatch(t0, t1, b.pc);
            b.moveException(1);
            b.constString(0, `Failed to load native engine lib${nativeLibName}.so`);
            b.invokeStatic([0, 1], handlerDesc, 'formatThrowable', T_STR, [T_STR, T_TH]);
            b.moveResultObj(0);
            b.sput(0x69, 0, handlerDesc, 'sPendingCrash', T_STR);
            b.label(done);
            b.returnVoid();
          },
        },
        {
          cls: bootDesc,
          name: '<init>',
          ret: T_VOID,
          params: [],
          flags: ACC_PUBLIC | ACC_CONSTRUCTOR,
          isDirect: true,
          // regs: 2 (v0, v1=this), ins: 1, outs: 1
          body: (b) => {
            b.invokeDirect([1], T_APP, '<init>', T_VOID, []);
            b.sput(0x69, 1, handlerDesc, 'sAppRef', T_CTX);
            b.invokeStatic([1], handlerDesc, 'install', T_VOID, [T_CTX]);
            b.returnVoid();
          },
        },
        {
          cls: bootDesc,
          name: 'attachBaseContext',
          ret: T_VOID,
          params: [T_CTX],
          flags: ACC_PROTECTED | ACC_NATIVE,
          isDirect: false,
        },
        {
          cls: bootDesc,
          name: 'onCreate',
          ret: T_VOID,
          params: [],
          flags: ACC_PUBLIC | ACC_NATIVE,
          isDirect: false,
        },
      ],
    },
  ];

  // --- Register all strings, types, protos, fields, methods ---
  const strSet = new Set<string>();
  const typeSet = new Set<string>();
  const protoSet = new Map<string, { shorty: string; ret: string; params: string[] }>();
  const fieldRefs: { cls: string; name: string; type: string }[] = [];
  const methodRefs: { cls: string; name: string; ret: string; params: string[] }[] = [];

  const shortyChar = (desc: string) =>
    desc.startsWith('L') || desc.startsWith('[') ? 'L' : desc;

  const regType = (desc: string) => {
    strSet.add(desc);
    typeSet.add(desc);
  };

  const regProto = (ret: string, params: string[]) => {
    regType(ret);
    params.forEach(regType);
    const shorty = shortyChar(ret) + params.map(shortyChar).join('');
    strSet.add(shorty);
    const key = `${ret}|${params.join(',')}`;
    if (!protoSet.has(key)) protoSet.set(key, { shorty, ret, params });
  };

  const regField = (cls: string, name: string, type: string) => {
    regType(cls);
    regType(type);
    strSet.add(name);
    if (!fieldRefs.some((f) => f.cls === cls && f.name === name && f.type === type)) {
      fieldRefs.push({ cls, name, type });
    }
  };

  const regMethod = (cls: string, name: string, ret: string, params: string[]) => {
    regType(cls);
    strSet.add(name);
    regProto(ret, params);
    const key = `${cls}|${name}|${ret}|${params.join(',')}`;
    if (!methodRefs.some((m) => `${m.cls}|${m.name}|${m.ret}|${m.params.join(',')}` === key)) {
      methodRefs.push({ cls, name, ret, params });
    }
  };

  for (const c of classes) {
    regType(c.cls);
    regType(c.superCls);
    c.interfaces.forEach(regType);
    for (const f of c.fields) regField(f.cls, f.name, f.type);
    for (const m of c.methods) regMethod(m.cls, m.name, m.ret, m.params);
  }

  // Dry-run / capture strings/fields/methods referenced inside method bodies
  const dryBuilder = (m: MethodSpec) => {
    const mock = new DalvikMethodBuilder(
      1,
      1,
      1,
      (s) => {
        strSet.add(s);
        return 0;
      },
      (t) => {
        regType(t);
        return 0;
      },
      (cls, name, type) => {
        regField(cls, name, type);
        return 0;
      },
      (cls, name, ret, params) => {
        regMethod(cls, name, ret, params);
        return 0;
      }
    );
    m.body?.(mock);
  };
  for (const c of classes) {
    for (const m of c.methods) dryBuilder(m);
  }

  // Sort tables strictly per Android DEX spec!
  const strings = Array.from(strSet).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const sIdx = (s: string) => {
    const i = strings.indexOf(s);
    if (i === -1) throw new Error(`Missing string: ${s}`);
    return i;
  };

  const types = Array.from(typeSet).sort((a, b) => sIdx(a) - sIdx(b));
  const tIdx = (t: string) => {
    const i = types.indexOf(t);
    if (i === -1) throw new Error(`Missing type: ${t}`);
    return i;
  };

  const protos = Array.from(protoSet.values()).sort((a, b) => {
    const r = tIdx(a.ret) - tIdx(b.ret);
    if (r !== 0) return r;
    const minL = Math.min(a.params.length, b.params.length);
    for (let i = 0; i < minL; i++) {
      const p = tIdx(a.params[i]) - tIdx(b.params[i]);
      if (p !== 0) return p;
    }
    return a.params.length - b.params.length;
  });
  const pIdx = (ret: string, params: string[]) =>
    protos.findIndex(
      (p) =>
        p.ret === ret &&
        p.params.length === params.length &&
        p.params.every((x, i) => x === params[i])
    );

  const sortedFields = [...fieldRefs].sort((a, b) => {
    const c = tIdx(a.cls) - tIdx(b.cls);
    if (c !== 0) return c;
    const n = sIdx(a.name) - sIdx(b.name);
    if (n !== 0) return n;
    return tIdx(a.type) - tIdx(b.type);
  });
  const fIdx = (cls: string, name: string, type: string) =>
    sortedFields.findIndex((f) => f.cls === cls && f.name === name && f.type === type);

  const sortedMethods = [...methodRefs].sort((a, b) => {
    const c = tIdx(a.cls) - tIdx(b.cls);
    if (c !== 0) return c;
    const n = sIdx(a.name) - sIdx(b.name);
    if (n !== 0) return n;
    return pIdx(a.ret, a.params) - pIdx(b.ret, b.params);
  });
  const mIdx = (cls: string, name: string, ret: string, params: string[]) =>
    sortedMethods.findIndex(
      (m) =>
        m.cls === cls &&
        m.name === name &&
        m.ret === ret &&
        m.params.length === params.length &&
        m.params.every((x, i) => x === params[i])
    );

  // Assign exact register counts matching each method's body
  const methodRegMap: Record<string, [number, number, number]> = {
    [`${handlerDesc}|<init>`]: [1, 1, 1],
    [`${handlerDesc}|install`]: [2, 1, 2],
    [`${handlerDesc}|setNativeTrace`]: [1, 1, 0],
    [`${handlerDesc}|resolveContext`]: [5, 0, 3],
    [`${handlerDesc}|formatThrowable`]: [6, 2, 2],
    [`${handlerDesc}|launchCrashUi`]: [6, 2, 3],
    [`${handlerDesc}|uncaughtException`]: [7, 3, 2],
    [`${activityDesc}|<init>`]: [1, 1, 1],
    [`${activityDesc}|onCreate`]: [10, 2, 5],
    [`${activityDesc}|onClick`]: [6, 2, 3],
    [`${bootDesc}|<clinit>`]: [2, 0, 2],
    [`${bootDesc}|<init>`]: [2, 1, 1],
  };

  // --- Layout Header + IDs ---
  const headerSize = 112;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const protoIdsOff = typeIdsOff + types.length * 4;
  const fieldIdsOff = protoIdsOff + protos.length * 12;
  const methodIdsOff = fieldIdsOff + sortedFields.length * 8;
  const classDefsOff = methodIdsOff + sortedMethods.length * 8;
  const dataOff = classDefsOff + classes.length * 32;

  const data: number[] = [];
  const pushU16 = (v: number) => data.push(v & 0xff, (v >> 8) & 0xff);
  const pushU32 = (v: number) =>
    data.push(v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff);
  const align4 = () => {
    while (data.length % 4 !== 0) data.push(0);
  };
  const cursor = () => dataOff + data.length;

  // Strings data
  const strOffsets: number[] = [];
  for (const s of strings) {
    strOffsets.push(cursor());
    const utf8 = new TextEncoder().encode(s);
    writeUleb128(s.length).forEach((b) => data.push(b));
    utf8.forEach((b) => data.push(b));
    data.push(0);
  }
  align4();

  // Proto type_lists
  const protoParamOffsets: number[] = [];
  for (const p of protos) {
    if (p.params.length === 0) {
      protoParamOffsets.push(0);
    } else {
      align4();
      protoParamOffsets.push(cursor());
      pushU32(p.params.length);
      for (const pt of p.params) pushU16(tIdx(pt));
    }
  }
  align4();

  // Class interfaces type_lists
  const ifaceOffsets: number[] = [];
  for (const c of classes) {
    if (c.interfaces.length === 0) {
      ifaceOffsets.push(0);
    } else {
      align4();
      ifaceOffsets.push(cursor());
      pushU32(c.interfaces.length);
      for (const it of c.interfaces) pushU16(tIdx(it));
    }
  }
  align4();

  // Code items + Class data
  const classDataOffsets: number[] = [];
  for (const c of classes) {
    const codeOffMap = new Map<string, number>();

    for (const m of c.methods) {
      if (!m.body) {
        codeOffMap.set(`${m.name}|${m.params.join(',')}`, 0);
        continue;
      }
      const [regs, ins, outs] = methodRegMap[`${c.cls}|${m.name}`] ?? [2, 1, 1];
      const mb = new DalvikMethodBuilder(regs, ins, outs, sIdx, tIdx, fIdx, mIdx);
      m.body(mb);
      const compiled = mb.finish();

      align4();
      const cOff = cursor();
      pushU16(compiled.regs);
      pushU16(compiled.ins);
      pushU16(compiled.outs);
      pushU16(compiled.tries.length);
      pushU32(0); // debug_info_off
      pushU32(compiled.units.length);
      for (const u of compiled.units) pushU16(u);

      if (compiled.tries.length > 0) {
        if (compiled.units.length % 2 === 1) pushU16(0); // 4-byte align before try_item[]
        // Reserve try_items (8B each), then emit encoded_catch_handler_list
        const triesBaseDataIdx = data.length;
        for (let i = 0; i < compiled.tries.length; i++) {
          pushU32(0);
          pushU16(0);
          pushU16(0);
        }
        const handlerListBaseDataIdx = data.length;
        writeUleb128(compiled.tries.length).forEach((b) => data.push(b));
        for (let i = 0; i < compiled.tries.length; i++) {
          const tr = compiled.tries[i];
          const handlerOffFromList = data.length - handlerListBaseDataIdx;
          // catch-all handler: size = 0 (sleb128 = 0x00), followed by catch_all_addr (uleb128)
          writeSleb128(0).forEach((b) => data.push(b));
          writeUleb128(tr.handlerUnit).forEach((b) => data.push(b));

          const tEntryOff = triesBaseDataIdx + i * 8;
          const insnCount = tr.endUnit - tr.startUnit;
          data[tEntryOff + 0] = tr.startUnit & 0xff;
          data[tEntryOff + 1] = (tr.startUnit >> 8) & 0xff;
          data[tEntryOff + 2] = (tr.startUnit >> 16) & 0xff;
          data[tEntryOff + 3] = (tr.startUnit >> 24) & 0xff;
          data[tEntryOff + 4] = insnCount & 0xff;
          data[tEntryOff + 5] = (insnCount >> 8) & 0xff;
          data[tEntryOff + 6] = handlerOffFromList & 0xff;
          data[tEntryOff + 7] = (handlerOffFromList >> 8) & 0xff;
        }
      }

      codeOffMap.set(`${m.name}|${m.params.join(',')}`, cOff);
    }

    const staticFields = c.fields
      .filter((f) => (f.flags & ACC_STATIC) !== 0)
      .map((f) => ({ idx: fIdx(f.cls, f.name, f.type), flags: f.flags }))
      .sort((a, b) => a.idx - b.idx);

    const instanceFields = c.fields
      .filter((f) => (f.flags & ACC_STATIC) === 0)
      .map((f) => ({ idx: fIdx(f.cls, f.name, f.type), flags: f.flags }))
      .sort((a, b) => a.idx - b.idx);

    const directMethods = c.methods
      .filter((m) => m.isDirect)
      .map((m) => ({
        idx: mIdx(m.cls, m.name, m.ret, m.params),
        flags: m.flags,
        codeOff: codeOffMap.get(`${m.name}|${m.params.join(',')}`) ?? 0,
      }))
      .sort((a, b) => a.idx - b.idx);

    const virtualMethods = c.methods
      .filter((m) => !m.isDirect)
      .map((m) => ({
        idx: mIdx(m.cls, m.name, m.ret, m.params),
        flags: m.flags,
        codeOff: codeOffMap.get(`${m.name}|${m.params.join(',')}`) ?? 0,
      }))
      .sort((a, b) => a.idx - b.idx);

    classDataOffsets.push(cursor());
    const pushUleb = (v: number) => writeUleb128(v).forEach((b) => data.push(b));
    pushUleb(staticFields.length);
    pushUleb(instanceFields.length);
    pushUleb(directMethods.length);
    pushUleb(virtualMethods.length);

    let prev = 0;
    for (const f of staticFields) {
      pushUleb(f.idx - prev);
      prev = f.idx;
      pushUleb(f.flags);
    }
    prev = 0;
    for (const f of instanceFields) {
      pushUleb(f.idx - prev);
      prev = f.idx;
      pushUleb(f.flags);
    }
    prev = 0;
    for (const m of directMethods) {
      pushUleb(m.idx - prev);
      prev = m.idx;
      pushUleb(m.flags);
      pushUleb(m.codeOff);
    }
    prev = 0;
    for (const m of virtualMethods) {
      pushUleb(m.idx - prev);
      prev = m.idx;
      pushUleb(m.flags);
      pushUleb(m.codeOff);
    }
  }

  align4();
  const fileSize = dataOff + data.length;
  const dex = new Uint8Array(fileSize);

  dex.set(new TextEncoder().encode('dex\n035\0'), 0);
  writeU32(dex, 32, fileSize);
  writeU32(dex, 36, headerSize);
  writeU32(dex, 40, 0x12345678);
  writeU32(dex, 56, strings.length);
  writeU32(dex, 60, stringIdsOff);
  writeU32(dex, 64, types.length);
  writeU32(dex, 68, typeIdsOff);
  writeU32(dex, 72, protos.length);
  writeU32(dex, 76, protoIdsOff);
  writeU32(dex, 80, sortedFields.length);
  writeU32(dex, 84, fieldIdsOff);
  writeU32(dex, 88, sortedMethods.length);
  writeU32(dex, 92, methodIdsOff);
  writeU32(dex, 96, classes.length);
  writeU32(dex, 100, classDefsOff);
  writeU32(dex, 104, data.length);
  writeU32(dex, 108, dataOff);

  strOffsets.forEach((off, i) => writeU32(dex, stringIdsOff + i * 4, off));
  types.forEach((t, i) => writeU32(dex, typeIdsOff + i * 4, sIdx(t)));
  protos.forEach((p, i) => {
    const pos = protoIdsOff + i * 12;
    writeU32(dex, pos, sIdx(p.shorty));
    writeU32(dex, pos + 4, tIdx(p.ret));
    writeU32(dex, pos + 8, protoParamOffsets[i]);
  });
  sortedFields.forEach((f, i) => {
    const pos = fieldIdsOff + i * 8;
    writeU16(dex, pos, tIdx(f.cls));
    writeU16(dex, pos + 2, tIdx(f.type));
    writeU32(dex, pos + 4, sIdx(f.name));
  });
  sortedMethods.forEach((m, i) => {
    const pos = methodIdsOff + i * 8;
    writeU16(dex, pos, tIdx(m.cls));
    writeU16(dex, pos + 2, pIdx(m.ret, m.params));
    writeU32(dex, pos + 4, sIdx(m.name));
  });

  classes.forEach((c, i) => {
    const pos = classDefsOff + i * 32;
    writeU32(dex, pos + 0, tIdx(c.cls));
    writeU32(
      dex,
      pos + 4,
      c.cls === bootDesc ? ACC_PUBLIC | ACC_FINAL : ACC_PUBLIC
    );
    writeU32(dex, pos + 8, tIdx(c.superCls));
    writeU32(dex, pos + 12, ifaceOffsets[i]);
    writeU32(dex, pos + 16, 0xffffffff);
    writeU32(dex, pos + 20, 0);
    writeU32(dex, pos + 24, classDataOffsets[i]);
    writeU32(dex, pos + 28, 0);
  });

  dex.set(new Uint8Array(data), dataOff);
  const sha1 = await computeSha1(dex.slice(32));
  dex.set(sha1, 12);
  writeU32(dex, 8, computeAdler32(dex, 12));
  return dex;
}

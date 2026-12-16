//! Small executables assembled byte by byte: an x86-64 ELF, an arm64 Mach-O (thin and
//! universal) and an x86-64 PE with one import. The engine's tests and the desktop's use them,
//! so no binary is committed.

pub fn put(buf: &mut Vec<u8>, off: usize, bytes: &[u8]) {
    if buf.len() < off + bytes.len() {
        buf.resize(off + bytes.len(), 0);
    }
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

pub fn rel32(from_end: u64, to: u64) -> [u8; 4] {
    (to.wrapping_sub(from_end) as i64 as i32).to_le_bytes()
}

// ---------------------------------------------------------------------------
// x86-64 code shared by the ELF and PE fixtures
// ---------------------------------------------------------------------------

/// Addresses inside the x86-64 fixture.
#[derive(Debug)]
pub struct X86Fixture {
    pub code: Vec<u8>,
    pub main: u64,
    pub helper: u64,
    pub orphan: u64,
    pub call_site: u64,
    pub lea_site: u64,
}

/// `main` loads a string, calls `helper`, branches on the result; `helper` loops to 10;
/// `orphan` is reached by nothing and found only by the prologue scan.
pub fn x86_code(base: u64, string_addr: u64) -> X86Fixture {
    let mut c = Vec::new();
    let main = base;
    c.extend([0x55, 0x48, 0x89, 0xe5]); // push rbp; mov rbp, rsp
    let lea_site = base + c.len() as u64;
    c.extend([0x48, 0x8d, 0x3d]); // lea rdi, [rip+X]
    let end = lea_site + 7;
    c.extend(rel32(end, string_addr));
    let call_site = base + c.len() as u64;
    c.push(0xe8);
    let call_patch = c.len();
    c.extend([0, 0, 0, 0]);
    c.extend([0x85, 0xc0]); // test eax, eax
    c.extend([0x74, 0x07]); // je skip
    c.extend([0xb8, 1, 0, 0, 0]); // mov eax, 1
    c.extend([0xeb, 0x05]); // jmp end
    c.extend([0xb8, 2, 0, 0, 0]); // skip: mov eax, 2
    c.extend([0x5d, 0xc3]); // end: pop rbp; ret
    while c.len() % 16 != 0 {
        c.push(0xcc);
    }
    let helper = base + c.len() as u64;
    c.extend([0x31, 0xc0]); // xor eax, eax
    c.extend([0xff, 0xc0]); // loop: inc eax
    c.extend([0x83, 0xf8, 0x0a]); // cmp eax, 10
    c.extend([0x7c, 0xf9]); // jl loop
    c.push(0xc3);
    while c.len() % 16 != 0 {
        c.push(0xcc);
    }
    let orphan = base + c.len() as u64;
    c.extend([0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    let call_end = call_site + 5;
    let r = rel32(call_end, helper);
    c[call_patch..call_patch + 4].copy_from_slice(&r);
    X86Fixture {
        code: c,
        main,
        helper,
        orphan,
        call_site,
        lea_site,
    }
}

pub const ELF_BASE: u64 = 0x40_0000;
pub const ELF_TEXT: u64 = 0x40_1000;
pub const ELF_RODATA: u64 = 0x40_2000;

/// A static ELF64 x86-64 executable: one RX load segment, `.text`, `.rodata`, `.symtab`
/// naming `main`.
pub fn elf_x86() -> (Vec<u8>, X86Fixture) {
    let fx = x86_code(ELF_TEXT, ELF_RODATA + 8);
    let rodata = b"misc\0\0\0\0hello penta\0".to_vec();
    let symbols = [("main", fx.main, 2u8)];
    (elf64(0x3e, fx.main, &fx.code, &rodata, &symbols), fx)
}

pub fn elf64(
    machine: u16,
    entry: u64,
    text: &[u8],
    rodata: &[u8],
    symbols: &[(&str, u64, u8)],
) -> Vec<u8> {
    let mut f = vec![0u8; 0x1000];
    put(&mut f, 0x1000, text);
    put(&mut f, 0x2000, rodata);
    // .strtab
    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for (n, _, _) in symbols {
        name_offs.push(strtab.len() as u32);
        strtab.extend(n.as_bytes());
        strtab.push(0);
    }
    // .symtab
    let mut symtab = vec![0u8; 24];
    for (i, (_, addr, ty)) in symbols.iter().enumerate() {
        let mut e = [0u8; 24];
        e[0..4].copy_from_slice(&name_offs[i].to_le_bytes());
        e[4] = (1 << 4) | ty;
        e[6..8].copy_from_slice(&1u16.to_le_bytes());
        e[8..16].copy_from_slice(&addr.to_le_bytes());
        e[16..24].copy_from_slice(&16u64.to_le_bytes());
        symtab.extend(e);
    }
    let shstr = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let symtab_off = 0x2000 + rodata.len().div_ceil(8) * 8 + 8;
    put(&mut f, symtab_off, &symtab);
    let strtab_off = symtab_off + symtab.len();
    put(&mut f, strtab_off, &strtab);
    let shstr_off = strtab_off + strtab.len();
    put(&mut f, shstr_off, &shstr);
    let shoff = (shstr_off + shstr.len()).div_ceil(8) * 8;
    let file_len = shoff + 6 * 64;
    f.resize(file_len, 0);
    // ELF header.
    put(&mut f, 0, &[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    put(&mut f, 16, &2u16.to_le_bytes());
    put(&mut f, 18, &machine.to_le_bytes());
    put(&mut f, 20, &1u32.to_le_bytes());
    put(&mut f, 24, &entry.to_le_bytes());
    put(&mut f, 32, &64u64.to_le_bytes());
    put(&mut f, 40, &(shoff as u64).to_le_bytes());
    put(&mut f, 52, &64u16.to_le_bytes());
    put(&mut f, 54, &56u16.to_le_bytes());
    put(&mut f, 56, &1u16.to_le_bytes());
    put(&mut f, 58, &64u16.to_le_bytes());
    put(&mut f, 60, &6u16.to_le_bytes());
    put(&mut f, 62, &5u16.to_le_bytes());
    // PT_LOAD over the whole file, R+X.
    put(&mut f, 64, &1u32.to_le_bytes());
    put(&mut f, 68, &5u32.to_le_bytes());
    put(&mut f, 72, &0u64.to_le_bytes());
    put(&mut f, 80, &ELF_BASE.to_le_bytes());
    put(&mut f, 88, &ELF_BASE.to_le_bytes());
    put(&mut f, 96, &(file_len as u64).to_le_bytes());
    put(&mut f, 104, &(file_len as u64).to_le_bytes());
    // Section headers: null, .text, .rodata, .symtab, .strtab, .shstrtab.
    let sh = |f: &mut Vec<u8>,
              i: usize,
              name: u32,
              ty: u32,
              flags: u64,
              addr: u64,
              off: usize,
              size: usize,
              link: u32,
              entsize: u64| {
        let b = shoff + i * 64;
        put(f, b, &name.to_le_bytes());
        put(f, b + 4, &ty.to_le_bytes());
        put(f, b + 8, &flags.to_le_bytes());
        put(f, b + 16, &addr.to_le_bytes());
        put(f, b + 24, &(off as u64).to_le_bytes());
        put(f, b + 32, &(size as u64).to_le_bytes());
        put(f, b + 40, &link.to_le_bytes());
        put(f, b + 56, &entsize.to_le_bytes());
    };
    sh(&mut f, 1, 1, 1, 6, ELF_TEXT, 0x1000, text.len(), 0, 0);
    sh(&mut f, 2, 7, 1, 2, ELF_RODATA, 0x2000, rodata.len(), 0, 0);
    sh(&mut f, 3, 15, 2, 0, 0, symtab_off, symtab.len(), 4, 24);
    sh(&mut f, 4, 23, 3, 0, 0, strtab_off, strtab.len(), 0, 0);
    sh(&mut f, 5, 31, 3, 0, 0, shstr_off, shstr.len(), 0, 0);
    f
}

pub const MACHO_TEXT_BASE: u64 = 0x1_0000_0000;
pub const MACHO_MAIN: u64 = 0x1_0000_1000;
pub const MACHO_STUB: u64 = 0x1_0000_1800;
pub const MACHO_STR: u64 = 0x1_0000_2010;

/// A thin arm64 Mach-O: `_main` loads a string with `adrp`+`add`, calls `_puts` through a
/// stub, branches with `cbz`.
pub fn macho_arm64() -> Vec<u8> {
    let mut f = vec![0u8; 0x3000];
    let w = |f: &mut Vec<u8>, off: usize, v: u32| put(f, off, &v.to_le_bytes());
    // Code.
    let bl = 0x9400_0000 | (((MACHO_STUB - (MACHO_MAIN + 16)) / 4) as u32 & 0x03ff_ffff);
    let code = [
        0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
        0x9100_03fd, // mov x29, sp
        0xb000_0000, // adrp x0, page + 1
        0x9100_4000, // add x0, x0, #0x10
        bl,          // bl _puts stub
        0x3400_0060, // cbz w0, +12
        0x5280_0020, // mov w0, #1
        0x1400_0002, // b +8
        0x5280_0040, // mov w0, #2
        0xa8c1_7bfd, // ldp x29, x30, [sp], #16
        0xd65f_03c0, // ret
    ];
    for (i, c) in code.iter().enumerate() {
        w(&mut f, 0x1000 + i * 4, *c);
    }
    w(&mut f, 0x1800, 0xd503_201f);
    w(&mut f, 0x1804, 0xd503_201f);
    w(&mut f, 0x1808, 0xd61f_0200); // br x16
    put(&mut f, 0x2000, b"tiny\0\0\0\0\0\0\0\0\0\0\0\0hello arm\0");
    // Symbols: _main (defined, external), _puts (undefined, library ordinal 1).
    let strtab = b"\0_main\0_puts\0";
    let symoff = 0x2800usize;
    let mut sym = |i: usize, strx: u32, ty: u8, sect: u8, desc: u16, value: u64| {
        let b = symoff + i * 16;
        put(&mut f, b, &strx.to_le_bytes());
        f[b + 4] = ty;
        f[b + 5] = sect;
        put(&mut f, b + 6, &desc.to_le_bytes());
        put(&mut f, b + 8, &value.to_le_bytes());
    };
    sym(0, 1, 0x0f, 1, 0, MACHO_MAIN);
    sym(1, 7, 0x01, 0, 0x0100, 0);
    let stroff = symoff + 32;
    put(&mut f, stroff, strtab);
    let indoff = stroff + strtab.len() + 3;
    put(&mut f, indoff, &1u32.to_le_bytes());

    // Header and load commands.
    let mut cmds: Vec<u8> = Vec::new();
    // LC_SEGMENT_64 __TEXT with __text, __stubs, __cstring.
    let mut seg = vec![0u8; 72];
    put(&mut seg, 0, &0x19u32.to_le_bytes());
    put(&mut seg, 4, &(72u32 + 3 * 80).to_le_bytes());
    put(&mut seg, 8, b"__TEXT");
    put(&mut seg, 24, &MACHO_TEXT_BASE.to_le_bytes());
    put(&mut seg, 32, &0x3000u64.to_le_bytes());
    put(&mut seg, 40, &0u64.to_le_bytes());
    put(&mut seg, 48, &0x3000u64.to_le_bytes());
    put(&mut seg, 56, &5u32.to_le_bytes());
    put(&mut seg, 60, &5u32.to_le_bytes());
    put(&mut seg, 64, &3u32.to_le_bytes());
    let sect = |name: &str, addr: u64, size: u64, off: u32, flags: u32, r1: u32, r2: u32| {
        let mut s = vec![0u8; 80];
        put(&mut s, 0, name.as_bytes());
        put(&mut s, 16, b"__TEXT");
        put(&mut s, 32, &addr.to_le_bytes());
        put(&mut s, 40, &size.to_le_bytes());
        put(&mut s, 48, &off.to_le_bytes());
        put(&mut s, 64, &flags.to_le_bytes());
        put(&mut s, 68, &r1.to_le_bytes());
        put(&mut s, 72, &r2.to_le_bytes());
        s
    };
    seg.extend(sect("__text", MACHO_MAIN, 44, 0x1000, 0x8000_0400, 0, 0));
    seg.extend(sect("__stubs", MACHO_STUB, 12, 0x1800, 0x8000_0408, 0, 12));
    seg.extend(sect(
        "__cstring",
        MACHO_TEXT_BASE + 0x2000,
        26,
        0x2000,
        2,
        0,
        0,
    ));
    cmds.extend(seg);
    // LC_SYMTAB
    let mut st = vec![0u8; 24];
    put(&mut st, 0, &2u32.to_le_bytes());
    put(&mut st, 4, &24u32.to_le_bytes());
    put(&mut st, 8, &(symoff as u32).to_le_bytes());
    put(&mut st, 12, &2u32.to_le_bytes());
    put(&mut st, 16, &(stroff as u32).to_le_bytes());
    put(&mut st, 20, &(strtab.len() as u32).to_le_bytes());
    cmds.extend(st);
    // LC_DYSYMTAB
    let mut ds = vec![0u8; 80];
    put(&mut ds, 0, &0xbu32.to_le_bytes());
    put(&mut ds, 4, &80u32.to_le_bytes());
    put(&mut ds, 56, &(indoff as u32).to_le_bytes());
    put(&mut ds, 60, &1u32.to_le_bytes());
    cmds.extend(ds);
    // LC_LOAD_DYLIB
    let mut dl = vec![0u8; 56];
    put(&mut dl, 0, &0xcu32.to_le_bytes());
    put(&mut dl, 4, &56u32.to_le_bytes());
    put(&mut dl, 8, &24u32.to_le_bytes());
    put(&mut dl, 24, b"/usr/lib/libSystem.B.dylib");
    cmds.extend(dl);
    // LC_MAIN
    let mut lm = vec![0u8; 24];
    put(&mut lm, 0, &0x8000_0028u32.to_le_bytes());
    put(&mut lm, 4, &24u32.to_le_bytes());
    put(&mut lm, 8, &0x1000u64.to_le_bytes());
    cmds.extend(lm);
    let mut hdr = vec![0u8; 32];
    put(&mut hdr, 0, &0xfeed_facfu32.to_le_bytes());
    put(&mut hdr, 4, &0x0100_000cu32.to_le_bytes());
    put(&mut hdr, 12, &2u32.to_le_bytes());
    put(&mut hdr, 16, &5u32.to_le_bytes());
    put(&mut hdr, 20, &(cmds.len() as u32).to_le_bytes());
    put(&mut f, 0, &hdr);
    put(&mut f, 32, &cmds);
    f
}

pub fn fat(slice: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 0x1000];
    put(&mut f, 0, &0xcafe_babeu32.to_be_bytes());
    put(&mut f, 4, &2u32.to_be_bytes());
    // x86_64 slice and arm64 slice pointing at the same bytes; arm64 is preferred.
    for (i, cpu) in [0x0100_0007u32, 0x0100_000c].iter().enumerate() {
        let b = 8 + i * 20;
        put(&mut f, b, &cpu.to_be_bytes());
        put(&mut f, b + 8, &0x1000u32.to_be_bytes());
        put(&mut f, b + 12, &(slice.len() as u32).to_be_bytes());
        put(&mut f, b + 16, &12u32.to_be_bytes());
    }
    f.extend_from_slice(slice);
    f
}

pub const PE_BASE: u64 = 0x1_4000_0000;

pub fn pe_x64() -> (Vec<u8>, u64, u64) {
    let mut f = vec![0u8; 0x600];
    put(&mut f, 0, b"MZ");
    put(&mut f, 0x3c, &0x40u32.to_le_bytes());
    put(&mut f, 0x40, b"PE\0\0");
    let coff = 0x44;
    put(&mut f, coff, &0x8664u16.to_le_bytes());
    put(&mut f, coff + 2, &2u16.to_le_bytes());
    put(&mut f, coff + 16, &240u16.to_le_bytes());
    let opt = coff + 20;
    put(&mut f, opt, &0x20bu16.to_le_bytes());
    put(&mut f, opt + 16, &0x1000u32.to_le_bytes());
    put(&mut f, opt + 24, &PE_BASE.to_le_bytes());
    put(&mut f, opt + 60, &0x200u32.to_le_bytes());
    put(&mut f, opt + 108, &16u32.to_le_bytes());
    // Import directory (index 1).
    put(&mut f, opt + 112 + 8, &0x2100u32.to_le_bytes());
    put(&mut f, opt + 112 + 12, &40u32.to_le_bytes());
    let st = opt + 240;
    let sect = |f: &mut Vec<u8>, i: usize, name: &[u8], rva: u32, raw: u32, ch: u32| {
        let b = st + i * 40;
        put(f, b, name);
        put(f, b + 8, &0x200u32.to_le_bytes());
        put(f, b + 12, &rva.to_le_bytes());
        put(f, b + 16, &0x200u32.to_le_bytes());
        put(f, b + 20, &raw.to_le_bytes());
        put(f, b + 36, &ch.to_le_bytes());
    };
    sect(&mut f, 0, b".text", 0x1000, 0x200, 0x6000_0020);
    sect(&mut f, 1, b".rdata", 0x2000, 0x400, 0x4000_0040);
    let iat = PE_BASE + 0x2160;
    let text = PE_BASE + 0x1000;
    let mut c = vec![0x48, 0x83, 0xec, 0x28]; // sub rsp, 0x28
    c.extend([0x48, 0x8d, 0x0d]); // lea rcx, [rip+str]
    let e = text + c.len() as u64 + 4;
    c.extend(rel32(e, PE_BASE + 0x2000));
    c.extend([0xff, 0x15]); // call [rip+iat]
    let e = text + c.len() as u64 + 4;
    c.extend(rel32(e, iat));
    c.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
    put(&mut f, 0x200, &c);
    put(&mut f, 0x400, b"hello pe\0");
    let r = |rva: u32| 0x400 + (rva as usize - 0x2000);
    put(&mut f, r(0x2100), &0x2140u32.to_le_bytes());
    put(&mut f, r(0x2100) + 12, &0x2180u32.to_le_bytes());
    put(&mut f, r(0x2100) + 16, &0x2160u32.to_le_bytes());
    put(&mut f, r(0x2140), &0x21a0u64.to_le_bytes());
    put(&mut f, r(0x2160), &0x21a0u64.to_le_bytes());
    put(&mut f, r(0x2180), b"KERNEL32.dll\0");
    put(&mut f, r(0x21a2), b"ExitProcess\0");
    (f, text, iat)
}

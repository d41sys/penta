//! Tests over small binaries assembled byte by byte here, malformed variants of them, and
//! (on macOS) `/bin/ls`.

use super::samples::*;
use super::*;
use crate::static_re::PagedReQuery;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn q(limit: usize) -> PagedReQuery {
    PagedReQuery { offset: 0, limit }
}

fn analyze(bytes: Vec<u8>) -> Result<Binary, ReError> {
    Binary::analyze(bytes, &Control::default())
}

#[test]
fn a_guarded_loop_keeps_its_way_out() -> TestResult {
    // test eax, eax; jle end; top: dec eax; jg top; end: ret
    let code = [0x85, 0xc0, 0x7e, 0x04, 0xff, 0xc8, 0x7f, 0xfc, 0xc3];
    let bin = analyze(elf64(
        0x3e,
        ELF_TEXT,
        &code,
        b"x\0",
        &[("main", ELF_TEXT, 2)],
    ))?;
    let p = Project::new(bin.blake3());
    let main = bin.decompile_lines(&p, ELF_TEXT)?.join("\n");
    assert!(
        main.contains("while (true) {") && main.contains("break;"),
        "{main}"
    );
    Ok(())
}

#[test]
fn position_independent_code_holds_no_address_as_a_number() {
    let mov_edx_4096 = [0xba, 0x00, 0x10, 0x00, 0x00];
    let imm = |pie| {
        disasm::Decoder::new(Arch::X86_64)
            .position_independent(pie)
            .decode(&mov_edx_4096, 0)
            .and_then(|d| d.imm)
    };
    assert_eq!((imm(false), imm(true)), (Some(0x1000), None));
}

#[test]
fn a_byte_pattern_that_is_no_hex_is_an_error() {
    for bad in ["€€", "+5"] {
        assert!(parse_byte_pattern(bad).is_err(), "{bad}");
    }
}

/// A quote is checked against what the file holds at the address, in each form the tools show it.
#[test]
fn a_quote_counts_only_where_the_file_itself_holds_it() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = analyze(bytes)?;
    let plain = |text: &str| text.to_string();
    let stands = |address, quote: &str| bin.check_quote(address, quote, &plain).is_ok();

    let strings = bin.string_table();
    let string = strings.iter().find(|s| s.value == "hello penta");
    let string = string.ok_or("no string")?;
    assert!(stands(string.addr, &string.value));
    assert!(!stands(string.addr, &string.value[1..]), "not its start");

    let code = bin.decompile_lines(&Project::new(bin.blake3()), fx.main)?;
    let line = code
        .iter()
        .find(|line| line.contains(&string.value))
        .ok_or("main does not show the string")?;
    assert!(stands(fx.main, line));
    assert!(!stands(fx.helper, line));
    assert!(!stands(fx.main, &code[0]), "the heading: {}", code[0]);

    let load = hex_bytes(
        bin.image
            .bytes_at(&bin.file, fx.lea_site, 7)
            .ok_or("bytes")?,
    );
    assert!(stands(fx.lea_site, &load));
    assert!(!stands(fx.call_site, &load));
    // The bytes of `mov rbp, rsp` without the first read as an instruction that never runs.
    assert!(!stands(fx.main + 2, "mov ebp, esp"));
    assert!(!stands(fx.lea_site + 1, &load[3..]));
    // No function holds the padding between two, as it may not hold code a jump table leads to.
    assert!(stands(fx.helper - 4, "int3 int3"));

    let masked = |text: &str| text.replace(&string.value, "[REDACTED]");
    bin.check_quote(string.addr, "[REDACTED]", &masked)?;
    let why = bin.check_quote(string.addr, "something else", &masked);
    let why = why.err().ok_or("a false quote was taken")?.to_string();
    assert!(!why.contains(&string.value), "{why}");

    let hash = bin.blake3();
    assert!(BinaryPlace::parse(&format!("binary:lib/app@0x10#blake3={hash}")).is_some());
    for file in ["../app", "lib/../../app", "/bin/app"] {
        let asset = format!("binary:{file}@0x10#blake3={hash}");
        assert_eq!(BinaryPlace::parse(&asset), None, "{asset}");
    }
    Ok(())
}

#[test]
fn re_elf_x86_functions_blocks_xrefs_and_strings() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = analyze(bytes)?;
    let p = Project::new(bin.blake3());
    let s = bin.summary();
    assert_eq!(
        (s.format, s.arch, s.entry),
        (Format::Elf, Arch::X86_64, Some(fx.main))
    );

    let funcs = bin.functions(&p, None, q(50))?;
    let starts: Vec<u64> = funcs.items.iter().map(|f| f.addr).collect();
    assert_eq!(starts, vec![fx.main, fx.helper, fx.orphan]);
    assert_eq!(funcs.items[0].name, "main");
    assert_eq!(funcs.items[0].source, FunctionSource::Entry);
    assert_eq!(funcs.items[1].name, format!("FUN_{:x}", fx.helper));
    assert_eq!(funcs.items[1].source, FunctionSource::CallTarget);
    assert_eq!(funcs.items[2].source, FunctionSource::Prologue);

    // main: entry block, then-block, else-block, join.
    let g = bin.graph(&p, fx.main)?;
    assert_eq!(g.blocks.len(), 4);
    assert_eq!(g.blocks[0].succs.len(), 2);
    // helper: the loop block jumps back to itself.
    let h = bin.graph(&p, fx.helper)?;
    assert!(h.blocks.iter().any(|b| b.succs.contains(&b.start)));

    let to_helper = bin.xrefs_to(&p, fx.helper, q(10))?;
    assert_eq!(to_helper.total, 1);
    assert_eq!(to_helper.items[0].from, fx.call_site);
    assert_eq!(to_helper.items[0].kind, XrefKind::Call);
    assert_eq!(to_helper.items[0].from_name.as_deref(), Some("main"));

    let strs = bin.strings(None, q(10))?;
    let hello = strs
        .items
        .iter()
        .find(|s| s.value == "hello penta")
        .ok_or("string")?;
    assert_eq!(hello.addr, ELF_RODATA + 8);
    assert_eq!(hello.xrefs, 1);
    let to_str = bin.xrefs_to(&p, hello.addr, q(10))?;
    assert_eq!(to_str.items[0].from, fx.lea_site);
    assert_eq!(to_str.items[0].kind, XrefKind::String);

    let from_main = bin.xrefs_from(&p, fx.main, q(50))?;
    assert!(from_main.items.iter().any(|x| x.to == fx.helper));
    Ok(())
}

#[test]
fn re_listing_resolves_names_and_shows_literals() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = analyze(bytes)?;
    let mut p = Project::new(bin.blake3());
    let lines = bin.disassemble_function(&p, fx.main, q(50))?;
    let call = lines
        .items
        .iter()
        .find(|l| l.addr == fx.call_site)
        .ok_or("call")?;
    assert_eq!(call.mnemonic, "call");
    assert_eq!(call.operands, format!("FUN_{:x}", fx.helper));
    assert_eq!(call.target, Some(fx.helper));
    assert_eq!(call.bytes.split(' ').count(), 5);
    let lea = lines
        .items
        .iter()
        .find(|l| l.addr == fx.lea_site)
        .ok_or("lea")?;
    assert_eq!(lea.auto_comment.as_deref(), Some("\"hello penta\""));
    assert_eq!(lines.items[0].label.as_deref(), Some("main"));
    // Jump targets inside main are labelled.
    assert!(
        lines
            .items
            .iter()
            .any(|l| l.label.as_deref().is_some_and(|n| n.starts_with("LAB_")))
    );

    p.rename(fx.helper, "count_to_ten")?;
    p.comment(fx.call_site, "computes the flag")?;
    let lines = bin.disassemble_function(&p, fx.main, q(50))?;
    let call = lines
        .items
        .iter()
        .find(|l| l.addr == fx.call_site)
        .ok_or("call")?;
    assert_eq!(call.operands, "count_to_ten");
    assert_eq!(call.comment.as_deref(), Some("computes the flag"));
    let funcs = bin.functions(&p, Some("COUNT"), q(10))?;
    assert_eq!(funcs.total, 1);
    assert_eq!(funcs.items[0].addr, fx.helper);

    // A range listing over the same bytes, and paging.
    let r = bin.disassemble_range(&p, fx.main, 8, q(1))?;
    assert_eq!(r.items.len(), 1);
    assert!(r.has_more);
    assert!(
        bin.disassemble_range(&p, fx.main, MAX_RE_RANGE_BYTES + 1, q(1))
            .is_err()
    );
    Ok(())
}

#[test]
fn re_decompile_structures_branches_loops_and_calls() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = analyze(bytes)?;
    let p = Project::new(bin.blake3());
    let main = bin.decompile_lines(&p, fx.main)?.join("\n");
    assert!(main.starts_with("void main(void)\n{"), "{main}");
    assert!(main.contains("rdi = \"hello penta\";"), "{main}");
    assert!(main.contains(&format!("FUN_{:x}();", fx.helper)), "{main}");
    assert!(
        main.contains("if (eax == 0) {") || main.contains("if (!(eax == 0)) {"),
        "{main}"
    );
    assert!(main.contains("} else {"), "{main}");
    assert!(main.contains("return;"), "{main}");
    assert!(!main.contains("goto"), "{main}");

    let helper = bin.decompile_lines(&p, fx.helper)?.join("\n");
    assert!(helper.contains("eax = 0;"), "{helper}");
    assert!(helper.contains("while (true) {"), "{helper}");
    assert!(helper.contains("eax++;"), "{helper}");
    assert!(helper.contains("eax < 0xa"), "{helper}");
    assert!(helper.contains("break;"), "{helper}");

    let paged = bin.decompile(
        &p,
        fx.main,
        PagedReQuery {
            offset: 1,
            limit: 2,
        },
    )?;
    assert_eq!(paged.items, vec!["{".to_string(), paged.items[1].clone()]);
    assert!(paged.has_more);
    Ok(())
}

#[test]
fn re_search_bytes_strings_and_instructions() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = analyze(bytes)?;
    let p = Project::new(bin.blake3());
    let hits = bin.search(&p, SearchKind::Bytes, "83 f8 ??", q(10))?;
    assert_eq!(hits.total, 1);
    assert_eq!(hits.items[0].function, Some(fx.helper));
    let hits = bin.search(&p, SearchKind::String, "PENTA", q(10))?;
    assert_eq!(hits.items[0].addr, ELF_RODATA + 8);
    let hits = bin.search(&p, SearchKind::Instruction, "cmp eax", q(10))?;
    assert_eq!(hits.total, 1);
    assert!(bin.search(&p, SearchKind::Bytes, "zz", q(10)).is_err());
    assert!(bin.search(&p, SearchKind::Bytes, "?? ??", q(10)).is_err());
    assert!(
        bin.search(&p, SearchKind::Bytes, &"41".repeat(65), q(10))
            .is_err()
    );
    assert!(
        bin.search(&p, SearchKind::String, &"a".repeat(300), q(10))
            .is_err()
    );
    assert!(
        bin.functions(
            &p,
            None,
            PagedReQuery {
                offset: 0,
                limit: 0
            }
        )
        .is_err()
    );
    assert!(
        bin.functions(
            &p,
            None,
            PagedReQuery {
                offset: 0,
                limit: 10_000
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn re_project_round_trips_and_rejects_bad_input() -> TestResult {
    let mut p = Project::new("abc");
    p.rename(0x1000, "parse_header")?;
    p.comment(0x1004, "length \u{202e}check\n")?;
    assert_eq!(
        p.comments.get(&0x1004).map(String::as_str),
        Some("length check")
    );
    let text = p.to_json()?;
    assert_eq!(Project::from_json(&text, "abc")?, p);
    assert!(Project::from_json(&text, "other").is_err());
    assert!(p.rename(0x2000, "parse_header").is_err());
    assert!(p.rename(0x2000, "1bad").is_err());
    assert!(p.rename(0x2000, "bad name").is_err());
    assert!(p.rename(0x2000, &"a".repeat(200)).is_err());
    assert!(p.comment(0x2000, &"c".repeat(5000)).is_err());
    p.rename(0x1000, "")?;
    assert!(p.names.is_empty());
    let hostile =
        r#"{"version":1,"binary_blake3":"abc","names":{"4096":"../../etc"},"comments":{}}"#;
    assert!(Project::from_json(hostile, "abc").is_err());
    assert!(Project::from_json("not json", "abc").is_err());
    assert_eq!(project_path("ff"), "re/ff.json");
    Ok(())
}

// ---------------------------------------------------------------------------
// AArch64 Mach-O (thin and fat)
// ---------------------------------------------------------------------------

fn check_macho(bin: &Binary) -> TestResult {
    let p = Project::new(bin.blake3());
    let s = bin.summary();
    assert_eq!(
        (s.format, s.arch, s.entry),
        (Format::MachO, Arch::Aarch64, Some(MACHO_MAIN))
    );
    assert_eq!(s.libraries, vec!["/usr/lib/libSystem.B.dylib".to_string()]);
    let imports = bin.imports(q(10))?;
    assert_eq!(imports.items[0].name, "_puts");
    assert_eq!(imports.items[0].stub, Some(MACHO_STUB));
    assert_eq!(
        imports.items[0].library.as_deref(),
        Some("/usr/lib/libSystem.B.dylib")
    );
    let exports = bin.exports(q(10))?;
    assert_eq!(exports.items[0].name, "_main");

    let lines = bin.disassemble_function(&p, MACHO_MAIN, q(50))?;
    let bl = lines
        .items
        .iter()
        .find(|l| l.mnemonic == "bl")
        .ok_or("bl")?;
    assert_eq!(bl.operands, "_puts");
    let add = lines
        .items
        .iter()
        .find(|l| l.mnemonic == "add")
        .ok_or("add")?;
    assert_eq!(add.data, Some(MACHO_STR));
    assert_eq!(add.auto_comment.as_deref(), Some("\"hello arm\""));

    let x = bin.xrefs_to(&p, MACHO_STUB, q(10))?;
    assert_eq!(x.total, 1);
    assert_eq!(x.items[0].to_name.as_deref(), Some("_puts"));
    let sx = bin.xrefs_to(&p, MACHO_STR, q(10))?;
    assert_eq!(sx.items[0].kind, XrefKind::String);

    let c = bin.decompile_lines(&p, MACHO_MAIN)?.join("\n");
    assert!(c.contains("x0 = \"hello arm\";"), "{c}");
    assert!(c.contains("_puts();"), "{c}");
    assert!(c.contains("w0 == 0"), "{c}");
    assert!(c.contains("w0 = 0x1;") && c.contains("w0 = 0x2;"), "{c}");
    Ok(())
}

#[test]
fn re_macho_arm64_thin_and_fat() -> TestResult {
    let thin = macho_arm64();
    check_macho(&analyze(thin.clone())?)?;
    let bin = analyze(fat(&thin))?;
    assert_eq!(bin.summary().fat_slices.len(), 2);
    check_macho(&bin)
}

// ---------------------------------------------------------------------------
// PE32+ x86-64
// ---------------------------------------------------------------------------

#[test]
fn re_pe_imports_through_the_iat() -> TestResult {
    let (bytes, text, iat) = pe_x64();
    let bin = analyze(bytes)?;
    let p = Project::new(bin.blake3());
    let s = bin.summary();
    assert_eq!(
        (s.format, s.arch, s.entry),
        (Format::Pe, Arch::X86_64, Some(text))
    );
    let imports = bin.imports(q(10))?;
    assert_eq!(imports.items[0].name, "ExitProcess");
    assert_eq!(imports.items[0].library.as_deref(), Some("KERNEL32.dll"));
    assert_eq!(imports.items[0].slot, Some(iat));
    let lines = bin.disassemble_function(&p, text, q(20))?;
    let call = lines
        .items
        .iter()
        .find(|l| l.mnemonic == "call")
        .ok_or("call")?;
    assert!(
        call.operands.contains("__imp_ExitProcess"),
        "{}",
        call.operands
    );
    let c = bin.decompile_lines(&p, text)?.join("\n");
    assert!(c.contains("__imp_ExitProcess();"), "{c}");
    assert!(c.contains("rcx = \"hello pe\";"), "{c}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Malformed input
// ---------------------------------------------------------------------------

fn expect_err(bytes: Vec<u8>, what: &str) {
    match analyze(bytes) {
        Err(ReError::Malformed(_) | ReError::Limit(_) | ReError::Unsupported(_)) => {}
        other => panic!("{what}: expected an error, got {other:?}"),
    }
}

#[test]
fn re_malformed_binaries_are_errors_not_panics() {
    let (elf, _) = elf_x86();
    // Truncated headers.
    expect_err(elf[..40].to_vec(), "truncated ELF header");
    // Program headers past the end of the file.
    let mut e = elf.clone();
    put(&mut e, 32, &(u64::MAX - 8).to_le_bytes());
    expect_err(e, "phoff past the end");
    // A huge program header count.
    let mut e = elf.clone();
    put(&mut e, 56, &0xffffu16.to_le_bytes());
    expect_err(e, "phnum huge");
    // A load segment claiming more file than exists.
    let mut e = elf.clone();
    put(&mut e, 96, &(1u64 << 40).to_le_bytes());
    expect_err(e, "segment past the end");
    // Two overlapping load segments.
    let mut e = elf.clone();
    put(&mut e, 56, &2u16.to_le_bytes());
    let ph2 = elf[64..120].to_vec();
    let mut e2 = e.clone();
    put(&mut e2, 120, &ph2);
    expect_err(e2, "overlapping segments");
    // A symbol table larger than the file.
    let mut e = elf.clone();
    let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap_or([0; 8])) as usize;
    put(&mut e, shoff + 3 * 64 + 32, &(1u64 << 33).to_le_bytes());
    expect_err(e, "symtab past the end");

    let m = macho_arm64();
    expect_err(m[..20].to_vec(), "truncated Mach-O header");
    let mut x = m.clone();
    put(&mut x, 16, &100_000u32.to_le_bytes());
    expect_err(x, "ncmds huge");
    let mut x = m.clone();
    put(&mut x, 32 + 4, &0u32.to_le_bytes());
    expect_err(x, "cmdsize zero");
    let mut x = m.clone();
    put(&mut x, 32 + 64, &0x7fff_ffffu32.to_le_bytes());
    expect_err(x, "nsects huge");
    let mut f = fat(&m);
    put(&mut f, 4, &1000u32.to_be_bytes());
    expect_err(f, "fat count huge");
    let mut f = fat(&m);
    put(&mut f, 8 + 20 + 12, &0xffff_fff0u32.to_be_bytes());
    expect_err(f, "fat slice past the end");

    let (pe, _, _) = pe_x64();
    let mut x = pe.clone();
    put(&mut x, 0x44 + 2, &0xffffu16.to_le_bytes());
    expect_err(x, "PE section count huge");
    let mut x = pe.clone();
    put(&mut x, 0x3c, &0xffff_fff0u32.to_le_bytes());
    expect_err(x, "e_lfanew past the end");
    let mut x = pe;
    // Second section placed over the first.
    let st = 0x44 + 20 + 240;
    put(&mut x, st + 40 + 12, &0x1100u32.to_le_bytes());
    expect_err(x, "overlapping PE sections");

    expect_err(b"\x7fELF".to_vec(), "magic only");
    expect_err(vec![0u8; 64], "zeros");
    assert!(matches!(
        analyze(vec![0u8; MAX_RE_BINARY_BYTES + 1]),
        Err(ReError::TooLarge { .. })
    ));
}

#[test]
fn re_every_prefix_and_bit_flip_of_the_fixtures_is_handled() {
    let (elf, _) = elf_x86();
    let (pe, _, _) = pe_x64();
    for base in [elf, macho_arm64(), fat(&macho_arm64()), pe] {
        for len in (0..base.len()).step_by(61) {
            let _ = analyze(base[..len].to_vec());
        }
        let mut seed = 0x9e37_79b9_u32;
        for _ in 0..300 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let mut b = base.clone();
            let at = (seed as usize) % b.len().min(0x400);
            b[at] ^= 1 << (seed % 8);
            let Ok(bin) = analyze(b) else { continue };
            let p = Project::new(bin.blake3());
            let Ok(funcs) = bin.functions(&p, None, q(200)) else {
                continue;
            };
            for f in funcs.items {
                let _ = bin.disassemble_function(&p, f.addr, q(200));
                let _ = bin.decompile_lines(&p, f.addr);
            }
        }
    }
}

#[test]
fn re_decoders_survive_arbitrary_words() {
    let mut seed = 0x1234_5678_u32;
    let mut dec = disasm::Decoder::new(Arch::Aarch64);
    let mut x86 = disasm::Decoder::new(Arch::X86_64);
    for i in 0..200_000u64 {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let w = seed.to_le_bytes();
        let _ = dec.decode(&w, i * 4);
        let _ = disasm::format(Arch::Aarch64, &w, i * 4);
        let mut b = [0u8; 15];
        for (k, x) in b.iter_mut().enumerate() {
            *x = w[k % 4].rotate_left(k as u32);
        }
        let _ = x86.decode(&b, i);
        let _ = disasm::format(Arch::X86_64, &b, i);
    }
}

#[test]
fn re_cancel_stops_the_analysis() {
    let (elf, _) = elf_x86();
    let ctl = Control::default();
    ctl.cancel();
    assert!(matches!(
        Binary::analyze(elf, &ctl),
        Err(ReError::Cancelled)
    ));
}

/// Run `f` on its own thread; `None` when it takes longer than `budget` (the thread is left
/// to finish on its own, so a quadratic regression fails instead of hanging the suite).
fn within<T: Send + 'static>(
    budget: std::time::Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(budget).ok()
}

const BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

#[test]
fn re_an_unterminated_utf16_run_is_scanned_in_linear_time() -> TestResult {
    // 8 MiB of `A\0` with no terminator: every start inside the run fails the same way.
    // Rescanning from each start would read 4M x 4M / 2 bytes.
    let bytes: Vec<u8> = [0x41u8, 0].repeat(4 * 1024 * 1024);
    let found = within(BUDGET, move || {
        let mut out = Vec::new();
        let ctl = Control::default();
        let full = analysis::scan_utf16(&bytes, 0x1000, &mut out, &ctl, &str::to_string)
            .map(|full| (full, out.len()));
        let mut out = Vec::new();
        let ascii = analysis::scan_ascii(&bytes, 0x1000, &mut out, &ctl, &str::to_string)
            .map(|full| (full, out.len()));
        (full, ascii)
    });
    let (utf16, ascii) = found.ok_or("the scans should finish within the budget")?;
    assert!(matches!(utf16, Ok((false, 0))), "{utf16:?}");
    assert!(matches!(ascii, Ok((false, 0))), "{ascii:?}");
    Ok(())
}

#[test]
fn re_a_string_at_the_top_of_the_address_space_does_not_overflow() -> TestResult {
    let mut bytes = b"\0\0hello penta\0".to_vec();
    bytes.extend([b'h', 0, b'e', 0, b'l', 0, b'l', 0, b'o', 0, 0, 0]);
    let mut out = Vec::new();
    // `base + offset` would wrap: the scans stop instead.
    let base = u64::MAX - 4;
    let ctl = Control::default();
    analysis::scan_ascii(&bytes, base, &mut out, &ctl, &str::to_string)?;
    analysis::scan_utf16(&bytes, base, &mut out, &ctl, &str::to_string)?;
    assert!(out.iter().all(|s| s.addr >= base), "{out:?}");
    Ok(())
}

/// [`elf_x86`] with its `.symtab` and `.strtab` replaced: `count` symbols all naming offset
/// 1 of a 1 MiB string table that holds no NUL.
fn elf_with_unterminated_names(count: usize) -> Vec<u8> {
    let (mut f, fx) = elf_x86();
    let shoff = u64::from_le_bytes(f[40..48].try_into().unwrap_or_default()) as usize;
    let symtab_off = f.len();
    let mut e = [0u8; 24];
    e[0..4].copy_from_slice(&1u32.to_le_bytes());
    e[4] = (1 << 4) | 2;
    e[6..8].copy_from_slice(&1u16.to_le_bytes());
    e[8..16].copy_from_slice(&fx.main.to_le_bytes());
    f.extend([0u8; 24]);
    for _ in 0..count {
        f.extend(e);
    }
    let strtab_off = f.len();
    f.push(0);
    f.extend(std::iter::repeat_n(b'A', 1024 * 1024));
    let set = |f: &mut Vec<u8>, i: usize, off: usize, size: usize| {
        let b = shoff + i * 64;
        put(f, b + 24, &(off as u64).to_le_bytes());
        put(f, b + 32, &(size as u64).to_le_bytes());
    };
    set(&mut f, 3, symtab_off, (count + 1) * 24);
    set(&mut f, 4, strtab_off, 1024 * 1024 + 1);
    f
}

#[test]
fn re_unterminated_symbol_names_are_read_in_bounded_time_and_memory() -> TestResult {
    // 150k symbols on one unterminated 1 MiB name: before the NUL search was bounded each
    // read the whole table (150 GiB of reads); the capped names still add up past the
    // per-image name budget, which refuses the binary instead of holding them all. The work
    // is counted, not timed: a symbol may search a few times the longest name kept, no more.
    let scanned = || loader::NAME_BYTES_SCANNED.with(std::cell::Cell::get);
    let bound = |symbols: usize| symbols * 8 * loader::MAX_RE_NAME_BYTES;
    // A few symbols first: a search of the whole table per name fails here in a moment, where
    // the counts below would take longer than the test runner allows.
    let elf = elf_with_unterminated_names(64);
    let before = scanned();
    loader::load(&elf, &Control::default(), &str::to_string)?;
    assert!(
        scanned() - before <= bound(64),
        "{} bytes searched for 64 names",
        scanned() - before
    );
    let elf = elf_with_unterminated_names(150_000);
    let before = scanned();
    let res = loader::load(&elf, &Control::default(), &str::to_string).map(|i| i.symbols.len());
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("names")),
        "{res:?}"
    );
    assert!(
        scanned() - before <= bound(150_000),
        "{}",
        scanned() - before
    );
    // Fewer of them fit the budget and load, each name cut at the cap.
    let elf = elf_with_unterminated_names(20_000);
    let before = scanned();
    let image = loader::load(&elf, &Control::default(), &str::to_string)?;
    let read = scanned() - before;
    assert!(read > 0 && read <= bound(20_000), "{read}");
    assert_eq!(image.symbols.len(), 20_000);
    assert!(
        image
            .symbols
            .iter()
            .all(|s| s.name.len() <= loader::MAX_RE_NAME_BYTES)
    );
    Ok(())
}

#[test]
fn re_many_mach_o_stubs_bind_to_their_imports_in_linear_time() -> TestResult {
    // `count` undefined symbols and as many stubs, each stub's indirect entry naming its own
    // symbol. Matching each entry by searching the imports by name is count^2 / 2 compares.
    const COUNT: usize = 100_000;
    let mut f = macho_arm64();
    let stubs_off = f.len();
    f.resize(stubs_off + 12 * COUNT, 0);
    let symoff = f.len();
    let mut strtab = vec![0u8];
    for i in 0..COUNT {
        let strx = strtab.len() as u32;
        strtab.extend(format!("_f{i}\0").as_bytes());
        let mut e = [0u8; 16];
        e[0..4].copy_from_slice(&strx.to_le_bytes());
        e[4] = 0x01;
        e[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
        f.extend(e);
    }
    let stroff = f.len();
    f.extend(&strtab);
    let indoff = f.len().div_ceil(4) * 4;
    f.resize(indoff, 0);
    for i in 0..COUNT as u32 {
        f.extend(i.to_le_bytes());
    }
    let total = f.len() as u64;
    // __TEXT covers the whole file; __stubs moves to the new stub area.
    put(&mut f, 32 + 32, &total.to_le_bytes());
    put(&mut f, 32 + 48, &total.to_le_bytes());
    let stubs = 32 + 72 + 80;
    put(
        &mut f,
        stubs + 32,
        &(MACHO_TEXT_BASE + stubs_off as u64).to_le_bytes(),
    );
    put(&mut f, stubs + 40, &(12 * COUNT as u64).to_le_bytes());
    put(&mut f, stubs + 48, &(stubs_off as u32).to_le_bytes());
    let symtab = 32 + 72 + 3 * 80;
    put(&mut f, symtab + 8, &(symoff as u32).to_le_bytes());
    put(&mut f, symtab + 12, &(COUNT as u32).to_le_bytes());
    put(&mut f, symtab + 16, &(stroff as u32).to_le_bytes());
    put(&mut f, symtab + 20, &(strtab.len() as u32).to_le_bytes());
    let dysymtab = symtab + 24;
    put(&mut f, dysymtab + 56, &(indoff as u32).to_le_bytes());
    put(&mut f, dysymtab + 60, &(COUNT as u32).to_le_bytes());
    let image = within(BUDGET, move || {
        loader::load(&f, &Control::default(), &str::to_string)
    })
    .ok_or("loading should finish within the budget")??;
    assert_eq!(image.imports.len(), COUNT);
    let base = MACHO_TEXT_BASE + stubs_off as u64;
    for i in [0, 1, COUNT / 2, COUNT - 1] {
        let imp = &image.imports[i];
        assert_eq!(imp.name, format!("_f{i}"));
        assert_eq!(imp.stub, Some(base + 12 * i as u64));
    }
    Ok(())
}

#[test]
fn re_a_section_that_wraps_the_address_space_is_malformed() {
    let (mut f, _) = elf_x86();
    let shoff = u64::from_le_bytes(f[40..48].try_into().unwrap_or_default()) as usize;
    // .rodata at the very top of the address space, running past it.
    put(&mut f, shoff + 2 * 64 + 16, &(u64::MAX - 4).to_le_bytes());
    let res = loader::load(&f, &Control::default(), &str::to_string);
    assert!(
        matches!(&res, Err(ReError::Malformed(m)) if m.contains(".rodata")),
        "{:?}",
        res.map(|_| ())
    );
}

/// A section header added by [`elf_with_extra_sections`]: kind, flags, address, offset into
/// the appended data, size, link, entry size.
type ExtraSection = (u32, u64, u64, usize, usize, u32, u64);

/// [`elf_x86`] with `data` appended and `extra` section headers after its own six (indices
/// 6 and up).
fn elf_with_extra_sections(data: &[u8], extra: &[ExtraSection]) -> Vec<u8> {
    let (mut f, _) = elf_x86();
    let old = u64::from_le_bytes(f[40..48].try_into().unwrap_or_default()) as usize;
    let headers = f[old..old + 6 * 64].to_vec();
    let base = f.len().div_ceil(8) * 8;
    f.resize(base, 0);
    f.extend(data);
    let shoff = f.len().div_ceil(8) * 8;
    f.resize(shoff, 0);
    f.extend(headers);
    for &(kind, flags, addr, off, size, link, entsize) in extra {
        let mut h = [0u8; 64];
        h[4..8].copy_from_slice(&kind.to_le_bytes());
        h[8..16].copy_from_slice(&flags.to_le_bytes());
        h[16..24].copy_from_slice(&addr.to_le_bytes());
        h[24..32].copy_from_slice(&((base + off) as u64).to_le_bytes());
        h[32..40].copy_from_slice(&(size as u64).to_le_bytes());
        h[40..44].copy_from_slice(&link.to_le_bytes());
        h[56..64].copy_from_slice(&entsize.to_le_bytes());
        f.extend(h);
    }
    put(&mut f, 40, &(shoff as u64).to_le_bytes());
    put(&mut f, 60, &((6 + extra.len()) as u16).to_le_bytes());
    f
}

fn load_within(bytes: Vec<u8>) -> Result<Result<loader::Image, ReError>, &'static str> {
    within(BUDGET, move || {
        loader::load(&bytes, &Control::default(), &str::to_string)
    })
    .ok_or("loading should finish within the budget")
}

#[test]
fn re_an_elf_with_more_section_headers_than_the_cap_is_refused() -> TestResult {
    let extra = vec![(0u32, 0u64, 0u64, 0usize, 0usize, 0u32, 0u64); 5000];
    let res = load_within(elf_with_extra_sections(&[], &extra))?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("ELF sections")),
        "{:?}",
        res.map(|_| ())
    );
    Ok(())
}

#[test]
fn re_elf_relocations_are_capped_across_sections() -> TestResult {
    // 4000 relocation tables over one shared 250k-entry block, each under the per-table cap:
    // 1e9 entries in all without a total.
    let block = 250_000 * 24;
    let mut extra: Vec<ExtraSection> = vec![(11, 0, 0, 0, 24, 4, 24)];
    extra.extend(std::iter::repeat_n((4, 0, 0, 0, block, 6, 24), 4000));
    let res = load_within(elf_with_extra_sections(&vec![0u8; block], &extra))?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("relocations")),
        "{:?}",
        res.map(|_| ())
    );
    Ok(())
}

/// A string table naming `libx.so` and a dynamic table of `needed` `DT_NEEDED` entries.
fn dynamic_tables(needed: usize, copies: usize) -> Vec<u8> {
    let strtab = b"\0libx.so\0\0\0\0\0\0\0\0";
    let mut data = strtab.to_vec();
    for _ in 0..needed {
        data.extend(1u64.to_le_bytes());
        data.extend(1u64.to_le_bytes());
    }
    data.extend([0u8; 16]);
    let dyn_size = data.len() - strtab.len();
    let mut extra: Vec<ExtraSection> = vec![(3, 0, 0, 0, strtab.len(), 0, 0)];
    extra.extend(std::iter::repeat_n(
        (6, 0, 0, strtab.len(), dyn_size, 6, 16),
        copies,
    ));
    elf_with_extra_sections(&data, &extra)
}

#[test]
fn re_elf_dynamic_tables_are_read_once_and_their_libraries_capped() -> TestResult {
    // 4000 section headers naming one table of 500 needed libraries: read once.
    let image = load_within(dynamic_tables(500, 4000))??;
    assert_eq!(image.libraries.len(), 500);
    assert!(image.libraries.iter().all(|l| l == "libx.so"));
    let res = load_within(dynamic_tables(loader::MAX_RE_LIBRARIES + 1, 1))?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("libraries")),
        "{:?}",
        res.map(|_| ())
    );
    Ok(())
}

#[test]
fn re_overlapping_sections_are_scanned_once() -> TestResult {
    // 2000 code and 2000 data sections over the same 1 MiB: scanning each would read 6 GiB.
    let size = 1 << 20;
    let mut extra: Vec<ExtraSection> = Vec::new();
    extra.extend(std::iter::repeat_n((1, 6, 0x100_0000, 0, size, 0, 0), 2000));
    extra.extend(std::iter::repeat_n((1, 2, 0x100_0000, 0, size, 0, 0), 2000));
    let mut data = vec![0u8; size];
    put(&mut data, 0x100, b"overlap\0");
    let elf = elf_with_extra_sections(&data, &extra);
    let bin = within(BUDGET, move || analyze(elf)).ok_or("analysis should finish in time")??;
    let found = bin.strings(Some("overlap"), q(10))?;
    assert_eq!(found.total, 1);
    Ok(())
}

#[test]
fn re_entropy_reads_of_overlapping_ranges_stop_at_a_few_times_the_file() -> TestResult {
    // 2000 sections at one address, each a different range of the same 1 MiB: measuring the
    // entropy of each would read 2 GiB.
    let size = 1 << 20;
    let extra: Vec<ExtraSection> = (0..2000usize)
        .map(|i| (1, 2, 0x100_0000, i, size - i, 0, 0))
        .collect();
    let elf = elf_with_extra_sections(&vec![0x41u8; size], &extra);
    let bin = within(BUDGET, move || analyze(elf)).ok_or("analysis should finish in time")??;
    let summary = bin.summary();
    assert_eq!(bin.section_entropy().len(), summary.sections);
    assert!(
        summary
            .notes
            .iter()
            .any(|n| n.contains("entropy is not measured")),
        "{:?}",
        summary.notes
    );
    Ok(())
}

#[test]
fn re_sections_that_map_the_file_many_times_over_are_refused() -> TestResult {
    let size = 1 << 20;
    let extra: Vec<ExtraSection> = (0..64u64)
        .map(|i| (1, 2, 0x100_0000 + i * 0x20_0000, 0, size, 0, 0))
        .collect();
    let res = load_within(elf_with_extra_sections(&vec![0u8; size], &extra))?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("times the file")),
        "{:?}",
        res.map(|_| ())
    );
    Ok(())
}

/// A Mach-O whose `nsect` stub sections all name the whole indirect table of `entries`
/// entries from its start (`reserved1 = 0`).
fn macho_overlapping_stub_sections(nsect: u32, entries: u32) -> Vec<u8> {
    let seg_size = 72 + 80 * nsect;
    let cmds_size = seg_size + 24 + 80;
    let data_off = (32 + cmds_size as usize).div_ceil(0x1000) * 0x1000;
    let stubs = 12 * entries as usize;
    let symoff = data_off + stubs;
    let stroff = symoff + 16;
    let strtab = b"\0_f\0";
    let indoff = (stroff + strtab.len()).div_ceil(4) * 4;
    let total = indoff + 4 * entries as usize;
    let mut f = vec![0u8; total];
    put(&mut f, 0, &0xfeed_facfu32.to_le_bytes());
    put(&mut f, 4, &0x0100_000cu32.to_le_bytes());
    put(&mut f, 12, &2u32.to_le_bytes());
    put(&mut f, 16, &3u32.to_le_bytes());
    put(&mut f, 20, &cmds_size.to_le_bytes());
    let seg = 32;
    put(&mut f, seg, &0x19u32.to_le_bytes());
    put(&mut f, seg + 4, &seg_size.to_le_bytes());
    put(&mut f, seg + 8, b"__TEXT");
    put(&mut f, seg + 24, &MACHO_TEXT_BASE.to_le_bytes());
    put(&mut f, seg + 32, &(total as u64).to_le_bytes());
    put(&mut f, seg + 48, &(total as u64).to_le_bytes());
    put(&mut f, seg + 56, &5u32.to_le_bytes());
    put(&mut f, seg + 60, &5u32.to_le_bytes());
    put(&mut f, seg + 64, &nsect.to_le_bytes());
    for i in 0..nsect as usize {
        let s = seg + 72 + i * 80;
        put(&mut f, s, b"__stubs");
        put(&mut f, s + 16, b"__TEXT");
        put(
            &mut f,
            s + 32,
            &(MACHO_TEXT_BASE + data_off as u64).to_le_bytes(),
        );
        put(&mut f, s + 40, &(stubs as u64).to_le_bytes());
        put(&mut f, s + 48, &(data_off as u32).to_le_bytes());
        put(&mut f, s + 64, &0x8000_0408u32.to_le_bytes());
        put(&mut f, s + 72, &12u32.to_le_bytes());
    }
    let st = seg + seg_size as usize;
    put(&mut f, st, &2u32.to_le_bytes());
    put(&mut f, st + 4, &24u32.to_le_bytes());
    put(&mut f, st + 8, &(symoff as u32).to_le_bytes());
    put(&mut f, st + 12, &1u32.to_le_bytes());
    put(&mut f, st + 16, &(stroff as u32).to_le_bytes());
    put(&mut f, st + 20, &(strtab.len() as u32).to_le_bytes());
    let ds = st + 24;
    put(&mut f, ds, &0xbu32.to_le_bytes());
    put(&mut f, ds + 4, &80u32.to_le_bytes());
    put(&mut f, ds + 56, &(indoff as u32).to_le_bytes());
    put(&mut f, ds + 60, &entries.to_le_bytes());
    put(&mut f, symoff, &1u32.to_le_bytes());
    f[symoff + 4] = 0x01;
    put(&mut f, stroff, strtab);
    f
}

#[test]
fn re_mach_o_indirect_entries_are_bounded_across_overlapping_sections() -> TestResult {
    // 4096 stub sections each walking the same 1M-entry table: 4e9 reads without a total.
    let res = load_within(macho_overlapping_stub_sections(4096, 1_000_000))?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("indirect symbol entries")),
        "{:?}",
        res.map(|_| ())
    );
    // A real-sized table loads and binds the stub.
    let image = load_within(macho_overlapping_stub_sections(2, 1000))??;
    assert_eq!(image.imports.len(), 1);
    assert_eq!(image.imports[0].name, "_f");
    assert!(image.imports[0].stub.is_some());
    Ok(())
}

#[test]
fn re_pe_import_libraries_are_capped() -> TestResult {
    // 3000 import descriptors, each naming a library and one ordinal import.
    let (mut f, _, _) = pe_x64();
    const N: usize = 3000;
    let rdata_raw = 0x400usize;
    let size = 0x100 + (N + 1) * 20 + 0x100;
    let size = size.div_ceil(0x200) * 0x200;
    f.resize(rdata_raw + size, 0);
    let st = 0x44 + 20 + 240 + 40;
    put(&mut f, st + 8, &(size as u32).to_le_bytes());
    put(&mut f, st + 16, &(size as u32).to_le_bytes());
    let thunks = 0x2040u32;
    put(&mut f, rdata_raw + 0x40, &((1u64 << 63) | 7).to_le_bytes());
    put(&mut f, rdata_raw + 0x60, b"many.dll\0");
    for i in 0..N {
        let d = rdata_raw + 0x100 + i * 20;
        put(&mut f, d, &thunks.to_le_bytes());
        put(&mut f, d + 12, &0x2060u32.to_le_bytes());
        put(&mut f, d + 16, &thunks.to_le_bytes());
    }
    put(&mut f, 0x44 + 20 + 120, &0x2100u32.to_le_bytes());
    let res = load_within(f)?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("libraries")),
        "{:?}",
        res.map(|_| ())
    );
    Ok(())
}

struct NoNames;

impl decompile::Resolve for NoNames {
    fn name(&self, _: u64) -> Option<String> {
        None
    }
    fn literal(&self, _: u64) -> Option<String> {
        None
    }
    fn bytes(&self, _: u64) -> Option<&[u8]> {
        None
    }
}

#[test]
fn re_a_function_too_large_to_decompile_is_refused() -> TestResult {
    // 50k blocks, each jumping on and back to every earlier tenth block.
    let blocks: Vec<analysis::Block> = (0..50_000u64)
        .map(|i| analysis::Block {
            start: 0x1000 + i * 4,
            end: 0x1004 + i * 4,
            succs: vec![0x1004 + i * 4, 0x1000 + (i / 10) * 4],
            tail: None,
        })
        .collect();
    let f = analysis::Function {
        start: 0x1000,
        end: 0x1000 + 50_000 * 4,
        source: analysis::FunctionSource::Entry,
        thunk_of: None,
        blocks,
        insns: Vec::new(),
        truncated: false,
    };
    let res = within(BUDGET, move || {
        decompile::decompile(Arch::X86_64, &f, "f", &NoNames).map(|l| l.len())
    })
    .ok_or("the decompiler should answer within the budget")?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("too large to decompile")),
        "{res:?}"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn re_bin_ls_on_macos() -> TestResult {
    let bytes = std::fs::read("/bin/ls")?;
    let bin = analyze(bytes)?;
    let p = Project::new(bin.blake3());
    let s = bin.summary();
    assert_eq!(s.format, Format::MachO);
    assert!(s.functions > 20, "{s:?}");
    assert!(s.imports > 20, "{s:?}");
    assert!(s.strings > 20, "{s:?}");
    let stubs = bin.imports(q(200))?;
    assert!(
        stubs.items.iter().any(|i| i.stub.is_some()),
        "no stubs resolved"
    );
    let entry = s.entry.ok_or("no entry")?;
    let lines = bin.disassemble_function(&p, entry, q(200))?;
    assert!(!lines.items.is_empty());
    assert!(
        lines
            .items
            .iter()
            .any(|l| l.mnemonic == "bl" && l.operands.starts_with('_'))
    );
    let c = bin.decompile_lines(&p, entry)?;
    assert!(c.len() > 3);
    let x = bin.xrefs_from(&p, entry, q(200))?;
    assert!(x.total > 0);
    Ok(())
}

// ---------------------------------------------------------------------------
// Third review: project size, analysis memory, PE lookups
// ---------------------------------------------------------------------------

#[test]
fn re_a_project_too_large_to_read_back_is_not_serialised() -> TestResult {
    // Each comment is within its own cap, but 8,200 of them pass the file cap.
    let mut p = Project::new("b");
    let text = "a".repeat(project::MAX_RE_COMMENT_BYTES);
    for i in 0..8_200u64 {
        p.comment(i, &text)?;
    }
    let res = p.to_json();
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("remove some")),
        "{:?}",
        res.map(|j| j.len())
    );
    p.comments.retain(|&a, _| a < 1_000);
    let json = p.to_json()?;
    assert_eq!(Project::from_json(&json, "b")?, p);
    Ok(())
}

/// A PE whose `.text` is `units` functions `push rbp; mov rbp, rsp; lea rcx, [rip+str];
/// ret`, 16 bytes apart: four instructions and one reference each.
fn pe_with_many_functions(units: usize) -> Vec<u8> {
    const UNIT: usize = 16;
    let (mut f, _, _) = pe_x64();
    let text_len = (units * UNIT).div_ceil(0x200) * 0x200;
    let rdata_rva = (0x1000 + text_len).div_ceil(0x1000) * 0x1000;
    let rdata_raw = 0x200 + text_len;
    f.resize(rdata_raw + 0x200, 0);
    let st = 0x44 + 20 + 240;
    put(&mut f, st + 8, &(text_len as u32).to_le_bytes());
    put(&mut f, st + 16, &(text_len as u32).to_le_bytes());
    put(&mut f, st + 40 + 12, &(rdata_rva as u32).to_le_bytes());
    put(&mut f, st + 40 + 20, &(rdata_raw as u32).to_le_bytes());
    put(&mut f, 0x44 + 20 + 112 + 8, &[0; 8]);
    let string = PE_BASE + rdata_rva as u64;
    for i in 0..units {
        let off = 0x200 + i * UNIT;
        let addr = PE_BASE + 0x1000 + (i * UNIT) as u64;
        put(&mut f, off, &[0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x0d]);
        put(&mut f, off + 7, &rel32(addr + 11, string));
        put(&mut f, off + 11, &[0xc3, 0xcc, 0xcc, 0xcc, 0xcc]);
    }
    put(&mut f, rdata_raw, b"hello pe\0");
    f
}

#[test]
fn re_an_analysis_stops_at_its_memory_budget_before_holding_more() -> TestResult {
    // 90k functions, 360k instructions and 90k references: tens of MiB once analysed.
    let bytes = pe_with_many_functions(90_000);
    let small = bytes.clone();
    let res = within(BUDGET, move || {
        Binary::analyze(small, &Control::with_budget(8 << 20)).map(|b| b.footprint())
    })
    .ok_or("an analysis over its budget did not stop")?;
    assert!(
        matches!(&res, Err(ReError::Limit(m)) if m.contains("8 MiB")),
        "{res:?}"
    );
    // The same binary with room to spare analyses, and holds what it was charged for.
    let bin = within(BUDGET, move || analyze(bytes)).ok_or("the analysis did not finish")??;
    assert!(bin.summary().xrefs >= 90_000, "{:?}", bin.summary());
    assert!(bin.footprint() > 8 << 20);
    Ok(())
}

/// A PE with 4,096 sections listed from the highest RVA down, but for the import table,
/// with `imports` named imports, which is last in the table and above them all.
fn pe_with_many_sections(imports: usize) -> Vec<u8> {
    const N: usize = 4096;
    let st = 0x44 + 20 + 240;
    let headers = (st + N * 40).div_ceil(0x200) * 0x200;
    let imp_size = (0x100 + (imports + 1) * 8).div_ceil(0x200) * 0x200;
    let mut f = vec![0u8; headers + (N - 1) * 0x200 + imp_size];
    let (pe, _, _) = pe_x64();
    f[..st].copy_from_slice(&pe[..st]);
    put(&mut f, 0x44 + 2, &(N as u16).to_le_bytes());
    put(&mut f, 0x44 + 20 + 60, &(headers as u32).to_le_bytes());
    // Entry and code in the highest section: a lone `ret`.
    let rva_of = |i: usize| {
        if i == N - 1 {
            0x1000 + N * 0x1000
        } else {
            0x1000 + (N - 2 - i) * 0x1000
        }
    };
    put(&mut f, 0x44 + 20 + 16, &(rva_of(0) as u32).to_le_bytes());
    let imp_rva = rva_of(N - 1);
    put(&mut f, 0x44 + 20 + 112 + 8, &(imp_rva as u32).to_le_bytes());
    put(&mut f, 0x44 + 20 + 112 + 12, &40u32.to_le_bytes());
    for i in 0..N {
        let b = st + i * 40;
        let raw = headers + i * 0x200;
        let size = if i == N - 1 { imp_size } else { 0x200 };
        put(&mut f, b, b".s\0\0\0\0\0\0");
        put(&mut f, b + 8, &(size as u32).to_le_bytes());
        put(&mut f, b + 12, &(rva_of(i) as u32).to_le_bytes());
        put(&mut f, b + 16, &(size as u32).to_le_bytes());
        put(&mut f, b + 20, &(raw as u32).to_le_bytes());
        let ch: u32 = if i == 0 { 0x6000_0020 } else { 0x4000_0040 };
        put(&mut f, b + 36, &ch.to_le_bytes());
    }
    put(&mut f, headers, &[0xc3]);
    let imp = headers + (N - 1) * 0x200;
    let r = imp_rva as u32;
    put(&mut f, imp, &(r + 0x100).to_le_bytes());
    put(&mut f, imp + 12, &(r + 0x40).to_le_bytes());
    put(&mut f, imp + 16, &(r + 0x100).to_le_bytes());
    put(&mut f, imp + 0x40, b"many.dll\0");
    put(&mut f, imp + 0x80, b"\0\0f\0");
    for k in 0..imports {
        put(
            &mut f,
            imp + 0x100 + k * 8,
            &u64::from(r + 0x80).to_le_bytes(),
        );
    }
    f
}

#[test]
fn re_pe_addresses_resolve_in_any_section_order_in_logarithmic_time() -> TestResult {
    // 200k imports each looked up in the last of 4,096 sections: a linear scan per lookup
    // is 8e8 comparisons (about 2.5 s in a debug build; a binary search takes 0.1 s).
    let bytes = pe_with_many_sections(200_000);
    let started = std::time::Instant::now();
    let image = load_within(bytes)??;
    let took = started.elapsed();
    assert_eq!(image.imports.len(), 200_000);
    assert_eq!(image.imports[0].name, "f");
    assert_eq!(image.libraries, ["many.dll"]);
    assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Protections, signatures, slices, entropy
// ---------------------------------------------------------------------------

fn protection<'a>(bin: &'a Binary, name: &str) -> &'a Protection {
    let all = bin.summary().protections;
    let at = all.iter().position(|p| p.name == name);
    // Leaking the summary's rows would hide a missing row: say which one is missing.
    match at {
        Some(i) => Box::leak(Box::new(all[i].clone())),
        None => panic!("no protection row named {name}: {all:?}"),
    }
}

#[test]
fn re_an_elf_reports_pie_nx_canary_and_relro_from_its_headers() -> TestResult {
    // The fixture is a static, non-PIE executable with no PT_GNU_STACK and no RELRO.
    let (bytes, _) = elf_x86();
    let bin = analyze(bytes.clone())?;
    assert_eq!(protection(&bin, "PIE").on, Some(false));
    assert_eq!(protection(&bin, "NX").on, Some(false));
    assert_eq!(protection(&bin, "Stack canary").on, Some(false));
    assert_eq!(protection(&bin, "RELRO").on, Some(false));

    // The same file with its one load segment turned into PT_GNU_STACK (non-executable) and an
    // ET_DYN type: the stack row turns on and the file counts as a shared object.
    let mut e = bytes;
    put(&mut e, 16, &3u16.to_le_bytes());
    put(&mut e, 64, &0x6474_e551u32.to_le_bytes());
    put(&mut e, 68, &6u32.to_le_bytes());
    let bin = analyze(e)?;
    assert_eq!(protection(&bin, "PIE").on, Some(true));
    assert_eq!(protection(&bin, "NX").on, Some(true));
    Ok(())
}

#[test]
fn re_a_pe_reports_aslr_dep_and_signature_from_its_flags() -> TestResult {
    let (bytes, _, _) = pe_x64();
    let plain = analyze(bytes.clone())?;
    assert_eq!(protection(&plain, "ASLR").on, Some(false));
    assert_eq!(protection(&plain, "NX").on, Some(false));
    assert_eq!(protection(&plain, "Stack canary").on, None);
    assert_eq!(protection(&plain, "Code signature").on, Some(false));
    // DllCharacteristics: dynamic base, NX compatible, CFG; a certificate table entry.
    let mut f = bytes;
    let opt = 0x44 + 20;
    put(&mut f, opt + 70, &(0x40u16 | 0x100 | 0x4000).to_le_bytes());
    put(&mut f, opt + 112 + 4 * 8, &0x500u32.to_le_bytes());
    put(&mut f, opt + 112 + 4 * 8 + 4, &0x80u32.to_le_bytes());
    let on = analyze(f)?;
    for name in ["ASLR", "NX", "Control Flow Guard", "Code signature"] {
        assert_eq!(protection(&on, name).on, Some(true), "{name}");
    }
    Ok(())
}

/// A code signature's SuperBlob: a code directory (version 0x20400) with the given flags,
/// identifier and team, an entitlements blob, and a CMS wrapper when `cms`.
fn signature_blob(flags: u32, ident: &str, team: &str, ents: &str, cms: bool) -> Vec<u8> {
    let be = |v: u32| v.to_be_bytes();
    let mut dir = vec![0u8; 56];
    dir[0..4].copy_from_slice(&be(0xfade_0c02));
    dir[8..12].copy_from_slice(&be(0x2_0400));
    dir[12..16].copy_from_slice(&be(flags));
    let ident_off = dir.len() as u32;
    dir.extend(ident.as_bytes());
    dir.push(0);
    let team_off = dir.len() as u32;
    dir.extend(team.as_bytes());
    dir.push(0);
    dir[20..24].copy_from_slice(&be(ident_off));
    dir[48..52].copy_from_slice(&be(if team.is_empty() { 0 } else { team_off }));
    let len = dir.len() as u32;
    dir[4..8].copy_from_slice(&be(len));
    let mut blobs: Vec<(u32, Vec<u8>)> = vec![(0, dir)];
    let mut e = Vec::new();
    e.extend(be(0xfade_7171));
    e.extend(be(8 + ents.len() as u32));
    e.extend(ents.as_bytes());
    blobs.push((5, e));
    if cms {
        let mut c = Vec::new();
        c.extend(be(0xfade_0b01));
        c.extend(be(12));
        c.extend([1, 2, 3, 4]);
        blobs.push((0x1_0000, c));
    }
    let mut out = Vec::new();
    out.extend(be(0xfade_0cc0));
    let header = 12 + blobs.len() * 8;
    let total = header + blobs.iter().map(|b| b.1.len()).sum::<usize>();
    out.extend(be(total as u32));
    out.extend(be(blobs.len() as u32));
    let mut at = header as u32;
    for (kind, b) in &blobs {
        out.extend(be(*kind));
        out.extend(be(at));
        at += b.len() as u32;
    }
    for (_, b) in &blobs {
        out.extend(b);
    }
    out
}

#[test]
fn re_a_code_signature_is_read_for_kind_flags_team_and_entitlements() -> TestResult {
    use security::{SignatureKind, parse_signature};
    let ents = "<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>";
    let mut names = loader::Names::new(&str::to_string);
    let adhoc = parse_signature(
        &signature_blob(0x2 | 0x1_0000, "demo", "", ents, false),
        &mut names,
    )?
    .ok_or("an ad-hoc signature")?;
    assert_eq!(adhoc.kind, SignatureKind::AdHoc);
    assert_eq!(adhoc.identifier, "demo");
    assert_eq!(adhoc.team_id, None);
    assert!(adhoc.hardened_runtime && !adhoc.library_validation);
    assert_eq!(adhoc.entitlements.as_deref(), Some(ents));

    let signed = parse_signature(
        &signature_blob(0x1_0000 | 0x2000, "com.example.app", "ABCDE12345", "", true),
        &mut names,
    )?
    .ok_or("a signed signature")?;
    assert_eq!(signed.kind, SignatureKind::Signed);
    assert_eq!(signed.team_id.as_deref(), Some("ABCDE12345"));
    assert!(signed.hardened_runtime && signed.library_validation);

    // Not a SuperBlob, and a SuperBlob cut short: no signature, and an error, never a panic.
    assert_eq!(parse_signature(&[0u8; 16], &mut names)?, None);
    let whole = signature_blob(0x2, "demo", "", ents, false);
    for cut in [4, 11, 13, 40, whole.len() - 1] {
        assert!(
            matches!(
                parse_signature(&whole[..cut], &mut names),
                Err(ReError::Malformed(_))
            ),
            "cut at {cut}"
        );
    }
    // Entitlements over the cap are cut and say so.
    let big = "x".repeat(MAX_RE_ENTITLEMENT_BYTES + 10);
    let cut = parse_signature(&signature_blob(0x2, "d", "", &big, false), &mut names)?
        .ok_or("a long entitlement")?;
    assert!(cut.entitlements_cut);
    assert_eq!(
        cut.entitlements.map(|e| e.len()),
        Some(MAX_RE_ENTITLEMENT_BYTES)
    );
    Ok(())
}

#[test]
fn re_a_mach_o_without_a_signature_says_unsigned_and_reads_its_flags() -> TestResult {
    let bin = analyze(macho_arm64())?;
    assert!(bin.signature().is_none());
    assert_eq!(protection(&bin, "Code signature").on, Some(false));
    assert_eq!(protection(&bin, "Stack canary").on, Some(false));
    assert!(bin.summary().protections.iter().any(|p| p.name == "PIE"));
    Ok(())
}

#[test]
fn re_a_universal_file_can_be_read_one_slice_at_a_time() -> TestResult {
    let thin = macho_arm64();
    let f = fat(&thin);
    let default = analyze(f.clone())?;
    // arm64 is the default and the fixture's second slice.
    assert_eq!(default.summary().selected_slice, Some(1));
    let first = Binary::analyze_slice(f.clone(), Some(0), &Control::default())?;
    assert_eq!(first.summary().selected_slice, Some(0));
    assert_eq!(first.summary().fat_slices.len(), 2);
    assert_eq!(first.slice_start(), 0x1000);
    assert!(matches!(
        Binary::analyze_slice(f, Some(2), &Control::default()),
        Err(ReError::Unsupported(_))
    ));
    assert!(matches!(
        Binary::analyze_slice(thin, Some(0), &Control::default()),
        Err(ReError::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn re_file_bytes_and_offsets_follow_the_slice_inside_a_universal_file() -> TestResult {
    let thin = macho_arm64();
    let f = fat(&thin);
    let bin = analyze(f.clone())?;
    let off = bin.file_offset_of(MACHO_STR).ok_or("a file offset")?;
    assert_eq!(off, 0x1000 + 0x2010);
    assert_eq!(bin.file_bytes(off, 9), b"hello arm");
    assert_eq!(bin.file_bytes(0, 4), &f[..4]);
    assert_eq!(bin.file_bytes(bin.file_len() - 2, 100).len(), 2);
    assert!(bin.file_bytes(bin.file_len(), 8).is_empty());
    assert!(bin.file_bytes(u64::MAX, 8).is_empty());
    // A section's offset counts from the slice.
    let sections = bin.sections(q(20))?.items;
    let text = sections
        .iter()
        .find(|s| s.name.ends_with("__text"))
        .ok_or("__text")?;
    assert_eq!(
        bin.file_bytes(bin.slice_start() + text.file_offset, 4),
        &thin[text.file_offset as usize..][..4]
    );
    Ok(())
}

#[test]
fn re_entropy_is_low_for_code_and_zeros_and_high_for_random_bytes() -> TestResult {
    let (bytes, _) = elf_x86();
    let bin = analyze(bytes)?;
    assert_eq!(bin.section_entropy().len(), bin.summary().sections);
    assert!(bin.section_entropy().iter().all(|&e| e < 5000));
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let random: Vec<u8> = (0..300_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect();
    let blocks = entropy_blocks(&random);
    // Blocks are at least 1 KiB and there are at most 256 of them.
    assert_eq!(blocks.len(), 256);
    // A block of about a thousand random bytes measures a little under 8 bits.
    assert!(blocks.iter().all(|&e| e > 7600), "{blocks:?}");
    assert!(entropy_blocks(&vec![0u8; 100_000]).iter().all(|&e| e == 0));
    assert!(entropy_blocks(&[]).is_empty());
    Ok(())
}

//! Evidence envelope and data-flow queries over a small x86-64 program assembled here.

use super::dataflow::{Target, ValueSource};
use super::samples::*;
use super::*;
use crate::static_re::PagedReQuery;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn q(limit: usize) -> PagedReQuery {
    PagedReQuery { offset: 0, limit }
}

const STR_A: u64 = ELF_RODATA;
const STR_B: u64 = ELF_RODATA + 13;
const SINK: u64 = ELF_TEXT;
const F_CONST: u64 = ELF_TEXT + 0x40;
const F_PARAM: u64 = ELF_TEXT + 0x80;
const F_RESULT: u64 = ELF_TEXT + 0xc0;
const HELPER: u64 = ELF_TEXT + 0x100;
const F_JOIN: u64 = ELF_TEXT + 0x140;
const F_LOCAL: u64 = ELF_TEXT + 0x180;
const F_JUMP: u64 = ELF_TEXT + 0x1c0;

struct Code {
    bytes: Vec<u8>,
}

impl Code {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }
    fn here(&self) -> u64 {
        ELF_TEXT + self.bytes.len() as u64
    }
    fn raw(&mut self, b: &[u8]) -> u64 {
        let at = self.here();
        self.bytes.extend_from_slice(b);
        at
    }
    fn lea_rdi(&mut self, target: u64) -> u64 {
        let at = self.raw(&[0x48, 0x8d, 0x3d]);
        let end = at + 7;
        self.bytes.extend(rel32(end, target));
        at
    }
    fn call(&mut self, target: u64) -> u64 {
        let at = self.raw(&[0xe8]);
        self.bytes.extend(rel32(at + 5, target));
        at
    }
    fn pad_to(&mut self, addr: u64) {
        while self.here() < addr {
            self.bytes.push(0xcc);
        }
    }
}

struct Prog {
    bytes: Vec<u8>,
    call_const: u64,
    lea_const: u64,
    call_param: u64,
    mov_param: u64,
    call_result: u64,
    call_join: u64,
    call_local: u64,
    call_jump_target: u64,
}

fn program() -> Prog {
    let mut c = Code::new();
    c.raw(&[0xc3]); // sink: ret
    c.pad_to(F_CONST);
    let lea_const = c.lea_rdi(STR_A);
    let call_const = c.call(SINK);
    c.raw(&[0xc3]);
    c.pad_to(F_PARAM);
    let mov_param = c.raw(&[0x48, 0x89, 0xf7]); // mov rdi, rsi
    let call_param = c.call(SINK);
    c.raw(&[0xc3]);
    c.pad_to(F_RESULT);
    c.call(HELPER);
    c.raw(&[0x48, 0x89, 0xc7]); // mov rdi, rax
    let call_result = c.call(SINK);
    c.raw(&[0xc3]);
    c.pad_to(HELPER);
    c.raw(&[0xb8, 5, 0, 0, 0, 0xc3]); // mov eax, 5; ret
    c.pad_to(F_JOIN);
    c.raw(&[0x85, 0xf6, 0x74, 0x09]); // test esi, esi; je B
    c.lea_rdi(STR_A);
    c.raw(&[0xeb, 0x07]); // jmp J
    c.lea_rdi(STR_B);
    let call_join = c.call(SINK);
    c.raw(&[0xc3]);
    c.pad_to(F_LOCAL);
    c.raw(&[0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10]); // push rbp; mov rbp, rsp; sub rsp, 16
    c.raw(&[0x48, 0x89, 0x7d, 0xf8]); // mov [rbp-8], rdi
    c.raw(&[0x48, 0x8b, 0x7d, 0xf8]); // mov rdi, [rbp-8]
    let call_local = c.call(SINK);
    c.raw(&[0xc9, 0xc3]);
    c.pad_to(F_JUMP);
    c.raw(&[0x48, 0x89, 0xf7]); // mov rdi, rsi
    let call_jump_target = c.raw(&[0xff, 0xe0]); // jmp rax
    let rodata = b"alpha string\0beta string\0".to_vec();
    let symbols = [
        ("sink", SINK, 2u8),
        ("f_const", F_CONST, 2),
        ("f_param", F_PARAM, 2),
        ("f_result", F_RESULT, 2),
        ("helper", HELPER, 2),
        ("f_join", F_JOIN, 2),
        ("f_local", F_LOCAL, 2),
        ("f_jump", F_JUMP, 2),
    ];
    Prog {
        bytes: elf64(0x3e, F_CONST, &c.bytes, &rodata, &symbols),
        call_const,
        lea_const,
        call_param,
        mov_param,
        call_result,
        call_join,
        call_local,
        call_jump_target,
    }
}

fn analyzed(p: &Prog) -> Result<(Binary, Project), ReError> {
    let bin = Binary::analyze(p.bytes.clone(), &Control::default())?;
    let project = Project::new(bin.blake3());
    Ok((bin, project))
}

/// The cited bytes are the bytes the file holds at the cited offset.
fn assert_cites_file(bin: &Binary, c: &InsnCite) {
    let off = c.file_offset.unwrap_or(u64::MAX);
    let real = bin.file_bytes(off, usize::from(c.size));
    let hex: Vec<String> = real.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex.join(" "), c.bytes, "{c:?}");
}

#[test]
fn a_constant_string_argument_is_traced_to_the_instruction_that_loads_it() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let r = bin.value_origin(&project, p.call_const, &Target::Arg(0), true)?;
    assert_eq!(r.sources.len(), 1);
    let o = &r.sources[0];
    match &o.source {
        ValueSource::Constant { value, literal, .. } => {
            assert_eq!(*value, STR_A);
            assert_eq!(literal.as_deref(), Some("\"alpha string\""));
        }
        other => panic!("{other:?}"),
    }
    let cite = o.produced_by.as_ref().ok_or("cited instruction")?;
    assert_eq!(cite.addr, p.lea_const);
    assert!(cite.text.starts_with("lea rdi"), "{}", cite.text);
    assert_cites_file(&bin, cite);
    assert!(!r.status.is_partial(), "{:?}", r.status);
    Ok(())
}

#[test]
fn an_argument_copied_from_a_parameter_is_a_parameter_with_the_copy_listed() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let r = bin.value_origin(
        &project,
        p.call_param,
        &Target::Register("edi".into()),
        false,
    )?;
    assert_eq!(r.sources.len(), 1);
    let o = &r.sources[0];
    assert_eq!(
        o.source,
        ValueSource::Parameter {
            index: Some(1),
            location: "rsi".into()
        }
    );
    assert_eq!(o.via.len(), 1);
    assert_eq!(o.via[0].addr, p.mov_param);
    assert_cites_file(&bin, &o.via[0]);
    Ok(())
}

#[test]
fn a_call_result_and_a_spilled_local_are_followed() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let r = bin.value_origin(&project, p.call_result, &Target::Arg(0), false)?;
    match &r.sources[0].source {
        ValueSource::CallResult { callee, target } => {
            assert_eq!(callee.as_deref(), Some("helper"));
            assert_eq!(*target, Some(HELPER));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r.sources[0].via.len(), 1, "the mov rdi, rax between");

    let r = bin.value_origin(&project, p.call_local, &Target::Arg(0), false)?;
    assert_eq!(
        r.sources[0].source,
        ValueSource::Parameter {
            index: Some(0),
            location: "rdi".into()
        }
    );
    assert_eq!(
        r.sources[0].via.len(),
        2,
        "the store and the load of the local"
    );
    Ok(())
}

#[test]
fn a_value_that_differs_by_path_reports_every_source() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let r = bin.value_origin(&project, p.call_join, &Target::Arg(0), false)?;
    let mut lits: Vec<String> = r
        .sources
        .iter()
        .filter_map(|o| match &o.source {
            ValueSource::Constant { literal, .. } => literal.clone(),
            _ => None,
        })
        .collect();
    lits.sort();
    assert_eq!(lits, ["\"alpha string\"", "\"beta string\""]);
    Ok(())
}

#[test]
fn callers_pass_their_arguments_and_the_unreached_ones_make_the_answer_partial() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let r = bin.caller_args(&project, SINK, 0)?;
    // f_const, f_param, f_result, f_join and f_local call `sink`.
    assert_eq!(r.call_sites.len(), 5, "{:?}", r.call_sites);
    let by = |caller: u64| r.call_sites.iter().find(|c| c.caller == caller);
    let c = by(F_CONST).ok_or("f_const")?;
    assert_eq!(c.call_site.addr, p.call_const);
    assert_cites_file(&bin, &c.call_site);
    assert!(matches!(
        c.sources[0].source,
        ValueSource::Constant { value, .. } if value == STR_A
    ));
    assert!(matches!(
        by(F_PARAM).ok_or("f_param")?.sources[0].source,
        ValueSource::Parameter { index: Some(1), .. }
    ));
    assert_eq!(by(F_JOIN).ok_or("f_join")?.sources.len(), 2);
    assert!(!r.status.is_partial(), "{:?}", r.status);

    // Nothing calls `f_param`, and the entry point can be called from outside.
    let none = bin.caller_args(&project, F_PARAM, 0)?;
    assert!(none.call_sites.is_empty());
    assert!(none.status.is_partial());
    let entry = bin.caller_args(&project, F_CONST, 0)?;
    assert!(
        entry
            .status
            .partial_reasons
            .iter()
            .any(|r| r.contains("entry point")),
        "{:?}",
        entry.status
    );
    Ok(())
}

#[test]
fn a_parameter_lists_what_its_callers_pass_one_level_up() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    // The argument of the call in f_local is f_local's own parameter, and f_local has no caller.
    let r = bin.value_origin(&project, p.call_local, &Target::Arg(0), true)?;
    assert!(r.sources[0].callers.is_empty());
    assert!(r.status.is_partial());
    // `sink`'s own parameter, asked at its first instruction: its five callers show the values.
    let r = bin.value_origin(&project, SINK, &Target::Arg(0), true)?;
    let callers = &r.sources[0].callers;
    assert_eq!(callers.len(), 5);
    Ok(())
}

#[test]
fn an_indirect_jump_and_a_bad_register_are_reported_not_guessed() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let r = bin.value_origin(&project, p.call_jump_target, &Target::Arg(0), false)?;
    assert!(r.status.is_partial());
    assert!(
        r.status
            .partial_reasons
            .iter()
            .any(|x| x.contains("indirect jump")),
        "{:?}",
        r.status
    );
    assert!(
        bin.value_origin(
            &project,
            p.call_const,
            &Target::Register("nope".into()),
            false
        )
        .is_err()
    );
    assert!(
        bin.value_origin(&project, p.call_const, &Target::Arg(9), false)
            .is_err()
    );
    // An address inside an instruction is not an instruction.
    assert!(
        bin.value_origin(&project, p.call_const + 1, &Target::Arg(0), false)
            .is_err()
    );
    Ok(())
}

#[test]
fn each_pseudocode_line_cites_the_instruction_it_comes_from() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = Binary::analyze(bytes, &Control::default())?;
    let p = Project::new(bin.blake3());
    let ev = bin.decompile_evidence(&p, fx.main, q(100))?;
    assert!(!ev.status.is_partial(), "{:?}", ev.status);
    let mut cited = 0;
    for l in &ev.lines.items {
        let Some(addr) = l.addr else {
            assert!(l.bytes.is_none() && l.file_offset.is_none(), "{l:?}");
            continue;
        };
        cited += 1;
        let (size, bytes, off) = (
            l.size.ok_or("size")?,
            l.bytes.clone().ok_or("bytes")?,
            l.file_offset.ok_or("offset")?,
        );
        assert_eq!(Some(off), bin.file_offset_of(addr));
        let real: Vec<String> = bin
            .file_bytes(off, usize::from(size))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(real.join(" "), bytes, "{l:?}");
    }
    assert!(cited >= 5, "{ev:#?}");
    let call = ev
        .lines
        .items
        .iter()
        .find(|l| l.text.contains(&format!("FUN_{:x}();", fx.helper)))
        .ok_or("call line")?;
    assert_eq!(call.addr, Some(fx.call_site));
    // `if (eax == 0)` is the compare and the jump: the compare is the lowest instruction.
    let cond = ev
        .lines
        .items
        .iter()
        .find(|l| l.text.trim_start().starts_with("if ("))
        .ok_or("if line")?;
    assert_eq!(cond.source_is.as_deref(), Some("lowest_cited_instruction"));
    assert!(cond.addr.is_some_and(|a| a < fx.main + 0x20));
    assert!(ev.inferred.iter().any(|k| k == "pseudocode_structure"));
    assert!(ev.observed.iter().any(|k| k == "bytes"));
    Ok(())
}

#[test]
fn an_unresolved_jump_makes_the_decompile_partial_with_its_reason() -> TestResult {
    let p = program();
    let (bin, project) = analyzed(&p)?;
    let ev = bin.decompile_evidence(&project, F_JUMP, q(100))?;
    assert!(ev.status.is_partial());
    assert!(
        ev.status
            .partial_reasons
            .iter()
            .any(|r| r.contains("indirect jump")
                && r.contains(&format!("{:#x}", p.call_jump_target))),
        "{:?}",
        ev.status
    );
    let ev = bin.decompile_evidence(&project, F_CONST, q(100))?;
    assert!(!ev.status.is_partial());
    Ok(())
}

#[test]
fn names_say_where_they_come_from() -> TestResult {
    let (bytes, fx) = elf_x86();
    let bin = Binary::analyze(bytes, &Control::default())?;
    let mut p = Project::new(bin.blake3());
    let named = |p: &Project, addr: u64| -> Result<NameSource, ReError> {
        bin.functions(p, None, q(50))?
            .items
            .iter()
            .find(|f| f.addr == addr)
            .map(|f| f.named_by)
            .ok_or_else(|| ReError::NotFound("function".into()))
    };
    assert_eq!(named(&p, fx.main)?, NameSource::SymbolTable);
    assert_eq!(named(&p, fx.helper)?, NameSource::Heuristic);
    p.rename(fx.helper, "count_to_ten")?;
    assert_eq!(named(&p, fx.helper)?, NameSource::User);
    Ok(())
}

#[test]
fn an_empty_answer_says_absence_is_not_proof() {
    let partial = Status::from_reasons(vec!["later code is not listed".into()]);
    let note = absence_note(&partial);
    assert!(note.contains("not proof of absence"));
    assert!(note.contains("later code is not listed"));
    assert!(!absence_note(&Status::from_reasons(Vec::new())).contains("partial"));
}

#[test]
fn aarch64_constants_survive_a_store_and_a_load_of_a_frame_slot() -> TestResult {
    fn word(w: u32) -> [u8; 4] {
        w.to_le_bytes()
    }
    let sink = ELF_TEXT;
    let f = ELF_TEXT + 0x40;
    let mut code = Vec::new();
    code.extend(word(0xd65f_03c0)); // sink: ret
    while ELF_TEXT + code.len() as u64 != f {
        code.extend(word(0xd503_201f));
    }
    code.extend(word(0xd280_00e0)); // movz x0, #7
    code.extend(word(0xf900_07e0)); // str x0, [sp, #8]
    code.extend(word(0xf940_07e0)); // ldr x0, [sp, #8]
    let bl_at = f + 12;
    let off = (sink.wrapping_sub(bl_at) as i64 / 4) as u32 & 0x03ff_ffff;
    code.extend(word(0x9400_0000 | off)); // bl sink
    code.extend(word(0xd65f_03c0)); // ret
    let bytes = elf64(0xb7, f, &code, b"pad\0", &[("sink", sink, 2), ("f", f, 2)]);
    let bin = Binary::analyze(bytes, &Control::default())?;
    let project = Project::new(bin.blake3());
    let r = bin.value_origin(&project, bl_at, &Target::Arg(0), false)?;
    assert_eq!(r.sources.len(), 1, "{r:#?}");
    assert!(matches!(
        r.sources[0].source,
        ValueSource::Constant { value: 7, .. }
    ));
    assert_eq!(r.sources[0].via.len(), 2, "{r:#?}");
    assert_cites_file(&bin, &r.sources[0].via[0]);
    let c = bin.caller_args(&project, sink, 0)?;
    assert_eq!(c.call_sites.len(), 1);
    assert_eq!(c.register, "x0");
    Ok(())
}

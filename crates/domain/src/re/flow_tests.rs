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
    for l in &ev.evidence {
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
        .evidence
        .iter()
        .find(|l| l.text.contains(&format!("FUN_{:x}();", fx.helper)))
        .ok_or("call line")?;
    assert_eq!(call.addr, Some(fx.call_site));
    // `if (eax == 0)` is the compare and the jump: the compare is the lowest instruction.
    let cond = ev
        .evidence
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

const PROLOGUE: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10];
const STORE_Q0: &[u8] = &[0x48, 0xc7, 0x45, 0xf8, 0, 0, 0, 0]; // mov qword [rbp-8], 0
const STORE_D5: &[u8] = &[0xc7, 0x45, 0xf8, 5, 0, 0, 0]; // mov dword [rbp-8], 5
const STORE_D7_HI: &[u8] = &[0xc7, 0x45, 0xfc, 7, 0, 0, 0]; // mov dword [rbp-4], 7
const LEA_RSI_SLOT: &[u8] = &[0x48, 0x8d, 0x75, 0xf8]; // lea rsi, [rbp-8]
const LEA_RAX_SLOT: &[u8] = &[0x48, 0x8d, 0x45, 0xf8]; // lea rax, [rbp-8]
const STORE_VIA_RAX: &[u8] = &[0xc7, 0x00, 9, 0, 0, 0]; // mov dword [rax], 9
const LOAD_RDI: &[u8] = &[0x48, 0x8b, 0x7d, 0xf8]; // mov rdi, [rbp-8]
const LOAD_EDI: &[u8] = &[0x8b, 0x7d, 0xf8]; // mov edi, [rbp-8]

enum Op {
    Raw(&'static [u8]),
    Call,
}

/// One function per body, 0x40 apart after a `sink`; the result is each function's last call.
fn locals_program(bodies: &[Vec<Op>]) -> (Vec<u8>, Vec<u64>) {
    let mut c = Code::new();
    c.raw(&[0xc3]);
    let mut last_calls = Vec::new();
    let mut syms = vec![("sink".to_string(), SINK, 2u8)];
    for (n, body) in bodies.iter().enumerate() {
        let at = ELF_TEXT + 0x40 * (n as u64 + 1);
        c.pad_to(at);
        syms.push((format!("f{n}"), at, 2));
        let mut last = at;
        for op in body {
            match op {
                Op::Raw(b) => {
                    c.raw(b);
                }
                Op::Call => last = c.call(SINK),
            }
        }
        c.raw(&[0xc9, 0xc3]);
        last_calls.push(last);
    }
    let symbols: Vec<(&str, u64, u8)> = syms.iter().map(|(n, a, t)| (n.as_str(), *a, *t)).collect();
    (
        elf64(0x3e, ELF_TEXT + 0x40, &c.bytes, b"pad\0", &symbols),
        last_calls,
    )
}

fn origin_of_arg0(bytes: Vec<u8>, call: u64) -> Result<ValueOrigin, Box<dyn std::error::Error>> {
    let bin = Binary::analyze(bytes, &Control::default())?;
    let project = Project::new(bin.blake3());
    Ok(bin.value_origin(&project, call, &Target::Arg(0), false)?)
}

fn unknown_with(r: &ValueOrigin, words: &str) -> bool {
    matches!(&r.sources[0].source, ValueSource::Unknown { reason } if reason.contains(words))
}

#[test]
fn a_local_whose_address_is_taken_is_unknown_across_calls_and_stores_through_pointers() -> TestResult
{
    use Op::{Call, Raw};
    let (bytes, calls) = locals_program(&[
        // The address goes to a call that may write it.
        vec![
            Raw(PROLOGUE),
            Raw(STORE_Q0),
            Raw(LEA_RSI_SLOT),
            Call,
            Raw(LOAD_RDI),
            Call,
        ],
        // The same without the address taken: the stored constant stands.
        vec![Raw(PROLOGUE), Raw(STORE_Q0), Call, Raw(LOAD_RDI), Call],
        // A store through a pointer to the local.
        vec![
            Raw(PROLOGUE),
            Raw(STORE_Q0),
            Raw(LEA_RAX_SLOT),
            Raw(STORE_VIA_RAX),
            Raw(LOAD_RDI),
            Call,
        ],
    ]);
    let r = origin_of_arg0(bytes.clone(), calls[0])?;
    assert!(unknown_with(&r, "taken"), "{r:#?}");
    assert!(r.status.is_partial(), "{:?}", r.status);
    assert!(
        r.status
            .partial_reasons
            .iter()
            .any(|w| w.contains("address of a local")),
        "{:?}",
        r.status
    );
    let r = origin_of_arg0(bytes.clone(), calls[1])?;
    assert!(
        matches!(r.sources[0].source, ValueSource::Constant { value: 0, .. }),
        "{r:#?}"
    );
    assert!(!r.status.is_partial(), "{:?}", r.status);
    let r = origin_of_arg0(bytes, calls[2])?;
    assert!(unknown_with(&r, "through a pointer"), "{r:#?}");
    Ok(())
}

#[test]
fn a_store_of_another_width_or_overlapping_the_local_makes_it_unknown() -> TestResult {
    use Op::{Call, Raw};
    let (bytes, calls) = locals_program(&[
        // A dword store over a qword local: its upper half is stale.
        vec![
            Raw(PROLOGUE),
            Raw(STORE_Q0),
            Raw(STORE_D5),
            Raw(LOAD_RDI),
            Call,
        ],
        // A dword store inside the qword local, at its upper half.
        vec![
            Raw(PROLOGUE),
            Raw(STORE_Q0),
            Raw(STORE_D7_HI),
            Raw(LOAD_RDI),
            Call,
        ],
        // The same width and offset: the stored constant stands.
        vec![
            Raw(PROLOGUE),
            Raw(STORE_Q0),
            Raw(STORE_D5),
            Raw(LOAD_EDI),
            Call,
        ],
        // A neighbouring dword that does not touch the local.
        vec![
            Raw(PROLOGUE),
            Raw(STORE_D5),
            Raw(STORE_D7_HI),
            Raw(LOAD_EDI),
            Call,
        ],
    ]);
    for k in [0, 1] {
        let r = origin_of_arg0(bytes.clone(), calls[k])?;
        assert!(unknown_with(&r, "overlaps"), "{k}: {r:#?}");
    }
    for (k, v) in [(2, 5), (3, 5)] {
        let r = origin_of_arg0(bytes.clone(), calls[k])?;
        assert!(
            matches!(r.sources[0].source, ValueSource::Constant { value, .. } if value == v),
            "{k}: {r:#?}"
        );
    }
    Ok(())
}

#[test]
fn a_three_operand_imul_follows_its_source_register_not_its_destination() -> TestResult {
    use Op::{Call, Raw};
    // imul rax, rcx, 5; mov rdi, rax
    let (bytes, calls) = locals_program(&[vec![
        Raw(&[0x48, 0x6b, 0xc1, 0x05]),
        Raw(&[0x48, 0x89, 0xc7]),
        Call,
    ]]);
    let r = origin_of_arg0(bytes, calls[0])?;
    match &r.sources[0].source {
        ValueSource::Parameter { location, .. } => assert_eq!(location, "rcx", "{r:#?}"),
        other => panic!("{other:?}"),
    }
    assert!(!r.status.is_partial(), "{:?}", r.status);
    Ok(())
}

#[test]
fn aarch64_bfi_depends_on_both_registers_and_says_so() -> TestResult {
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
    code.extend(word(0xd280_0061)); // movz x1, #3
    code.extend(word(0xb378_1c20)); // bfi x0, x1, #8, #8
    let bl_at = f + 8;
    let off = (sink.wrapping_sub(bl_at) as i64 / 4) as u32 & 0x03ff_ffff;
    code.extend(word(0x9400_0000 | off)); // bl sink
    code.extend(word(0xd65f_03c0));
    let bytes = elf64(0xb7, f, &code, b"pad\0", &[("sink", sink, 2), ("f", f, 2)]);
    let r = origin_of_arg0(bytes, bl_at)?;
    assert!(
        r.sources
            .iter()
            .any(|o| matches!(o.source, ValueSource::Constant { value: 3, .. })),
        "{r:#?}"
    );
    assert!(
        r.status
            .partial_reasons
            .iter()
            .any(|w| w.contains("second operand")),
        "{:?}",
        r.status
    );
    Ok(())
}

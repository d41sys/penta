//! Instruction decoding for x86, x86-64 (`iced-x86`) and AArch64 (`yaxpeax-arm`).
//!
//! [`Decoder::decode`] gives the control-flow facts analysis needs (length, flow kind, the
//! direct target, an address the instruction encodes). [`format`] gives the text shown in a
//! listing. Both are pure functions of the bytes and the address, except that the AArch64
//! decoder remembers `adrp` results per register so an `adrp`+`add`/`ldr`/`str` pair yields
//! the address it builds; [`Decoder::reset`] forgets them (at every block boundary).

use iced_x86::{
    Decoder as X86Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, OpKind, Register,
};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction as ArmInsn, Opcode, Operand};

use super::loader::Arch;

/// Longest instruction any supported architecture encodes.
pub const MAX_INSN_BYTES: usize = 15;

/// How an instruction passes control on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// Unconditional direct jump to `target`.
    Jump,
    /// Conditional direct jump to `target`, else falls through.
    CondJump,
    /// Direct call to `target`, then falls through.
    Call,
    /// Jump through a register or memory.
    IndirectJump,
    /// Call through a register or memory, then falls through.
    IndirectCall,
    Return,
    /// Stops execution (trap, halt, undefined) or could not be decoded.
    Stop,
}

impl Flow {
    /// Whether the instruction ends a basic block.
    #[must_use]
    pub const fn ends_block(self) -> bool {
        matches!(
            self,
            Self::Jump | Self::CondJump | Self::IndirectJump | Self::Return | Self::Stop
        )
    }
}

/// One decoded instruction's control-flow facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    pub addr: u64,
    pub len: u8,
    pub flow: Flow,
    /// Direct branch or call target.
    pub target: Option<u64>,
    /// An address the instruction encodes for data: RIP-relative or absolute memory operand,
    /// an `adr`, an `adrp`+`add`/`ldr` pair, an AArch64 literal load.
    pub data: Option<u64>,
    /// An immediate that may be an address (x86 only); analysis keeps it only when it points
    /// into mapped non-code bytes.
    pub imm: Option<u64>,
}

/// A stateful decoder for one architecture.
#[derive(Debug)]
pub struct Decoder {
    arch: Arch,
    bits: u32,
    pages: [Option<u64>; 32],
    /// The code can be loaded anywhere, so a number in it is no address.
    position_independent: bool,
}

impl Decoder {
    #[must_use]
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            bits: if arch == Arch::X86 { 32 } else { 64 },
            pages: [None; 32],
            position_independent: false,
        }
    }

    /// Decode code that can be loaded anywhere: its immediates are numbers, never addresses.
    #[must_use]
    pub fn position_independent(mut self, yes: bool) -> Self {
        self.position_independent = yes;
        self
    }

    /// Forget register contents tracked across instructions.
    pub fn reset(&mut self) {
        self.pages = [None; 32];
    }

    /// Decode the instruction at the start of `bytes`, which sit at `addr`. `None` when the
    /// bytes do not decode (or the architecture has no decoder).
    pub fn decode(&mut self, bytes: &[u8], addr: u64) -> Option<Decoded> {
        match self.arch {
            Arch::X86_64 | Arch::X86 => {
                let mut d = decode_x86(self.bits, bytes, addr)?;
                if self.position_independent {
                    d.imm = None;
                }
                Some(d)
            }
            Arch::Aarch64 => self.decode_arm(bytes, addr),
            Arch::Other => None,
        }
    }

    fn decode_arm(&mut self, bytes: &[u8], addr: u64) -> Option<Decoded> {
        let ins = arm_decode(bytes)?;
        let pc_off = ins.operands.iter().find_map(|o| match o {
            Operand::PCOffset(off) => Some(*off),
            _ => None,
        });
        let rel = pc_off.map(|off| addr.wrapping_add_signed(off));
        let flow = match ins.opcode {
            Opcode::B => Flow::Jump,
            Opcode::Bcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ => {
                Flow::CondJump
            }
            Opcode::BL => Flow::Call,
            Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ => {
                Flow::IndirectCall
            }
            Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => {
                Flow::IndirectJump
            }
            Opcode::RET
            | Opcode::RETAA
            | Opcode::RETAB
            | Opcode::ERET
            | Opcode::ERETAA
            | Opcode::ERETAB => Flow::Return,
            Opcode::BRK | Opcode::HLT | Opcode::UDF | Opcode::Invalid => Flow::Stop,
            _ => Flow::Next,
        };
        let mut data = None;
        let target = match flow {
            Flow::Jump | Flow::CondJump | Flow::Call => rel,
            _ => None,
        };
        let dest = match ins.operands[0] {
            Operand::Register(_, r) | Operand::RegisterOrSP(_, r) => Some(usize::from(r)),
            _ => None,
        };
        match ins.opcode {
            Opcode::ADRP => {
                let page = (addr & !0xfff).wrapping_add_signed(pc_off.unwrap_or(0));
                if let Some(d) = dest.and_then(|d| self.pages.get_mut(d)) {
                    *d = Some(page);
                }
            }
            Opcode::ADR => data = rel,
            Opcode::ADD => {
                let src = match ins.operands[1] {
                    Operand::Register(_, r) | Operand::RegisterOrSP(_, r) => Some(usize::from(r)),
                    _ => None,
                };
                let imm = match ins.operands[2] {
                    Operand::Immediate(v) => Some(u64::from(v)),
                    Operand::ImmShift(v, s) => Some(u64::from(v) << s),
                    _ => None,
                };
                if let (Some(s), Some(imm)) = (src, imm)
                    && let Some(Some(page)) = self.pages.get(s)
                {
                    data = Some(page.wrapping_add(imm));
                }
                if let Some(d) = dest.and_then(|d| self.pages.get_mut(d)) {
                    *d = None;
                }
            }
            _ if pc_off.is_some() && flow == Flow::Next => {
                // Literal loads (`ldr x0, =lit`, `ldrsw`, `prfm`).
                data = rel;
                if let Some(d) = dest.and_then(|d| self.pages.get_mut(d)) {
                    *d = None;
                }
            }
            _ => {
                for op in &ins.operands {
                    if let Operand::RegPreIndex(base, off, false) = op
                        && let Some(Some(page)) = self.pages.get(usize::from(*base))
                    {
                        data = Some(page.wrapping_add_signed(i64::from(*off)));
                    }
                }
                if writes_first_operand(ins.opcode)
                    && let Some(d) = dest.and_then(|d| self.pages.get_mut(d))
                {
                    *d = None;
                }
            }
        }
        Some(Decoded {
            addr,
            len: 4,
            flow,
            target,
            data,
            imm: None,
        })
    }
}

fn writes_first_operand(op: Opcode) -> bool {
    !matches!(
        op,
        Opcode::STR
            | Opcode::STRB
            | Opcode::STRH
            | Opcode::STP
            | Opcode::STUR
            | Opcode::STURB
            | Opcode::STURH
            | Opcode::CBZ
            | Opcode::CBNZ
            | Opcode::TBZ
            | Opcode::TBNZ
    )
}

fn arm_decode(bytes: &[u8]) -> Option<ArmInsn> {
    let word = bytes.get(..4)?;
    let mut reader = U8Reader::new(word);
    InstDecoder::default().decode(&mut reader).ok()
}

fn decode_x86(bits: u32, bytes: &[u8], addr: u64) -> Option<Decoded> {
    let window = bytes.get(..bytes.len().min(MAX_INSN_BYTES))?;
    let mut dec = X86Decoder::with_ip(bits, window, addr, DecoderOptions::NONE);
    if !dec.can_decode() {
        return None;
    }
    let ins = dec.decode();
    if ins.is_invalid() {
        return None;
    }
    let flow = match ins.flow_control() {
        FlowControl::Next | FlowControl::XbeginXabortXend => Flow::Next,
        FlowControl::UnconditionalBranch => Flow::Jump,
        FlowControl::ConditionalBranch => Flow::CondJump,
        FlowControl::Call => Flow::Call,
        FlowControl::IndirectBranch => Flow::IndirectJump,
        FlowControl::IndirectCall => Flow::IndirectCall,
        FlowControl::Return => Flow::Return,
        FlowControl::Interrupt | FlowControl::Exception => {
            if ins.mnemonic() == iced_x86::Mnemonic::Int3
                || ins.mnemonic() == iced_x86::Mnemonic::Ud2
                || ins.mnemonic() == iced_x86::Mnemonic::Hlt
            {
                Flow::Stop
            } else {
                Flow::Next
            }
        }
    };
    let flow = if ins.mnemonic() == iced_x86::Mnemonic::Hlt {
        Flow::Stop
    } else {
        flow
    };
    let target = match flow {
        Flow::Jump | Flow::CondJump | Flow::Call
            if matches!(
                ins.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) =>
        {
            Some(ins.near_branch_target())
        }
        _ => None,
    };
    let mut data = None;
    let mut imm = None;
    for i in 0..ins.op_count() {
        match ins.op_kind(i) {
            OpKind::Memory => {
                if ins.is_ip_rel_memory_operand() {
                    data = Some(ins.ip_rel_memory_address());
                } else if ins.memory_base() == Register::None
                    && ins.memory_index() == Register::None
                {
                    data = Some(ins.memory_displacement64());
                }
            }
            OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64 => {
                let v = ins.immediate(i);
                if v >= 0x1000 {
                    imm = Some(v);
                }
            }
            _ => {}
        }
    }
    let len = u8::try_from(ins.len()).ok()?;
    Some(Decoded {
        addr,
        len,
        flow,
        target,
        data,
        imm,
    })
}

/// The mnemonic and operand text of the instruction at the start of `bytes`.
#[must_use]
pub fn format(arch: Arch, bytes: &[u8], addr: u64) -> Option<(String, String)> {
    match arch {
        Arch::X86_64 | Arch::X86 => {
            let bits = if arch == Arch::X86 { 32 } else { 64 };
            let window = bytes.get(..bytes.len().min(MAX_INSN_BYTES))?;
            let mut dec = X86Decoder::with_ip(bits, window, addr, DecoderOptions::NONE);
            if !dec.can_decode() {
                return None;
            }
            let ins = dec.decode();
            if ins.is_invalid() {
                return None;
            }
            let mut f = IntelFormatter::new();
            let o = f.options_mut();
            o.set_hex_prefix("0x");
            o.set_hex_suffix("");
            o.set_uppercase_hex(false);
            o.set_space_after_operand_separator(true);
            o.set_branch_leading_zeros(false);
            o.set_show_branch_size(false);
            o.set_rip_relative_addresses(false);
            let mut mnemonic = String::new();
            f.format_mnemonic(&ins, &mut mnemonic);
            let mut operands = String::new();
            f.format_all_operands(&ins, &mut operands);
            Some((mnemonic, operands))
        }
        Arch::Aarch64 => {
            let ins = arm_decode(bytes)?;
            let text = ins.to_string();
            let (m, rest) = text.split_once(' ').unwrap_or((text.as_str(), ""));
            let pc = ins.operands.iter().find_map(|o| match o {
                Operand::PCOffset(off) => Some(*off),
                _ => None,
            });
            let operands = match (pc, ins.opcode) {
                (Some(off), Opcode::ADRP) => {
                    replace_pc_token(rest, (addr & !0xfff).wrapping_add_signed(off))
                }
                (Some(off), _) => replace_pc_token(rest, addr.wrapping_add_signed(off)),
                (None, _) => rest.to_string(),
            };
            Some((m.to_string(), operands))
        }
        Arch::Other => None,
    }
}

/// Replace yaxpeax's `$+0x..`/`$-0x..` PC-relative token with the absolute address.
fn replace_pc_token(operands: &str, abs: u64) -> String {
    let Some(pos) = operands.find('$') else {
        return operands.to_string();
    };
    let tail = &operands[pos..];
    let end = tail
        .char_indices()
        .skip(1)
        .find(|(_, c)| !(c.is_ascii_hexdigit() || matches!(c, '+' | '-' | 'x')))
        .map_or(tail.len(), |(i, _)| i);
    format!("{}{abs:#x}{}", &operands[..pos], &operands[pos + end..])
}

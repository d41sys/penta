//! Disassembler workbench (Spec 03): pluggable NDJSON v2 external disassembler worker
//! supervisor (Ghidra, IDA Pro, Binary Ninja) with zero-config pure-Rust fallback, plus
//! Navigation Band, CFG, Call Graph, synchronized Hex & non-destructive PatchLedger, semantic
//! disassembly tokens, bounded recursive Xref tree, expression evaluator, and undo/redo stack.

pub mod workbench;
pub mod worker;

pub use workbench::{
    AsmToken, AsmTokenKind, BasicBlock, CallGraph, CallGraphEdge, CallGraphNode, CfgEdge,
    CfgEdgeKind, CfgGraph, HexRow, MAX_EXPR_DEPTH, MAX_READ_SLICE_BYTES, MAX_XREF_DEPTH,
    MAX_XREF_NODES, NavBandKind, NavBandSegment, PatchEntry, PatchLedger, ReMutation,
    ReMutationUndoStack, XrefDirection, XrefTreeNode, build_call_graph, build_cfg, build_hex_rows,
    build_nav_band, build_xref_tree, eval_address_expr, tokenize_instruction,
};
pub use worker::{
    DEFAULT_ORPHAN_TIMEOUT_SECS, DisasmBackend, ExternalBackendKind, ExternalWorkerBackend,
    ExternalWorkerConfig, MAX_WORKER_FRAME_BYTES, StaticEngineBackend, WORKER_METHODS,
    WorkerAuthFrame, WorkerError, WorkerInterrupt, WorkerRequest, WorkerResponse,
    WorkerResponseError, WorkerTransport, verify_worker_token,
};

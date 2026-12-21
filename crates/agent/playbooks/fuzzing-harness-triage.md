# Fuzzing & Crash Triage

## Objective
Find memory-safety and logic bugs in code you may test locally, and separate real bugs from noise (CWE-787, CWE-125, CWE-476).

## Checklist
1. Choose the target: an input parser, protocol decoder or file handler with a clear entry function.
2. Build a harness that feeds bytes to that function; gather a small, diverse seed corpus and a dictionary of tokens.
3. Run with a time and resource budget; keep the output folder inside the workspace.
4. Deduplicate crashes by stack; reproduce each; minimize the input.
5. Triage: read or write, size, controllable address or length, reachable from the real entry point.
6. Check mitigations present in the build and what each crash class means for exploitation.
7. Report reproducible bugs with the minimal input, the stack and the fix, and record the corpus for reruns.

## Penta tools
- plugin `aflpp`, action `fuzz_bounded`: a time-bounded coverage-guided fuzzing run.
- plugin `ghidra`, action `audit_imports`: find risky functions near the crash.
- plugin `qemu`, action `emulate_user_mode`: reproduce a crash in user mode.
- `code_review`: static scan of the target source.
- `record_coverage`: record the targets and run limits.

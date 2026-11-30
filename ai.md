# ExeToPs1 project handoff

## Current objective

Continue improving the **main** `ExeToPs1.ps1` implementation. The user explicitly said to leave `ExeToPs1_Small.ps1` and its drag-and-drop helper aside. Do not work on the prototype unless the user asks.

The main script inspects PE files, directly translates a limited subset of managed .NET IL, and runs supported native x86/x64 PE programs in Qiling/Unicorn. It is not a general decompiler and cannot turn every possible Windows executable into equivalent PowerShell. Do not describe universal EXE-to-PS conversion as achievable or claim full support.

## Local rules to preserve

- Never read, edit, move, or delete `aiprompts.txt`.
- Never read, edit, move, or delete a file or folder whose name contains `(M)` or `(m)`, including anything inside such a folder.
- Work in `C:\Users\tulli\Documents\GitHub\Pc Tricks` unless the user directs otherwise.
- The small prototype is out of scope for this continuation.

## Main implementation state

The active file is [`ExeToPs1.ps1`](./ExeToPs1.ps1). Recent work in the main implementation includes:

- A Unicorn invalid-instruction hook handles several AVX operations that Unicorn 2.1.3 rejects: `VINSERTF128`, common 128/256-bit `VMOV*` forms, and `VZEROUPPER`.
- Native console output is forwarded from `WriteConsoleW`, `WriteFile`, and CRT `_write` into the generated script's stdout/stderr.
- `LoadStringW/A` reads PE string resources and can fall back to a matching `.mui` satellite. It uses the EXE's `OriginalFilename`, the source/system directories, and the current UI language (with English fallbacks). Candidate paths are filtered against the local protected-path rules.
- `RtlVerifyVersionInfo` and `VerifyVersionInfoW` are emulated against the Qiling Windows profile. Major/minor comparisons use version-pair ordering so Windows 10.0 satisfies a 5.1-or-later check.
- The generated native wrapper verifies the embedded EXE payload with .NET SHA-256 instead of depending on `Get-FileHash` module auto-loading in a clean PowerShell host.
- The embedded Python runner uses Qiling 1.4.11. Qiling is installed under `%LOCALAPPDATA%\ExeToPs1\Qiling-1.4.11`; its dependencies are already installed on this machine. Initial DLL/API-set loading can take around 1–2 minutes per execution.
- Debug mode is enabled by setting `EXETOPS1_DEBUG=1` in the environment that launches a generated `_handled.ps1`. It emits API traces, AVX emulation messages, resource lookup diagnostics, version checks, invalid-memory diagnostics, and the faulting PC bytes.

## Most recent test and remaining blocker

Target used: `%TEMP%\Codex.UnicornNative\WindowsWhoAmIProbe.exe`. It is a renamed copy of the host `whoami.exe` (its version metadata says `OriginalFilename=whoami.exe`). The generated wrapper is `%TEMP%\Codex.UnicornNative\WindowsWhoAmIProbe_handled.ps1`.

Observed progress:

1. The AVX hook gets the program through the original `UC_ERR_INSN_INVALID` fault; the trace shows `VINSERTF128` and `VMOVUPS/VMOVAPS` handled.
2. The `.mui` fallback finds `C:\Windows\System32\en-US\whoami.exe.mui` and resolves string IDs 5503 and 5001.
3. The version-pair check now passes: requested `5.1`, guest `10.0`, condition `>=`.
4. Emulation then fails with an unmapped read at address `0x10`, at PC `0x18007fc5b` in the guest ntdll image. The faulting instruction is `mov edx, dword ptr [rax + 0x10]`, with `RAX=0`.

Disassembly of the matching host ntdll shows the preceding routine calls the `NtInitializeNlsFiles` syscall stub. In the host ntdll used here, that stub uses syscall number `0x106`. Unicorn returns zero for the syscall without filling the output pointer; ntdll treats zero as success, then dereferences the unset pointer. This is the next concrete problem to solve.

### Suggested next step

Intercept x64 `SYSCALL` instructions in the runner with Unicorn's `UC_HOOK_INSN`/`UC_X86_INS_SYSCALL` hook. A local Unicorn probe confirmed that this hook can set `RAX` and the emulator continues after the syscall. Identify `NtInitializeNlsFiles` robustly if possible by parsing the host `ntdll.dll` exports and their `mov eax, syscall_number` stubs; avoid hard-coding `0x106` as universal because syscall numbers vary by Windows build. For this unsupported NLS initialization, either implement the expected output structures using the host NLS data or return a failing NTSTATUS such as `STATUS_NOT_IMPLEMENTED` so ntdll follows its error/fallback branch instead of assuming a null output pointer is valid. Then rerun the probe and address the next observed API or memory fault.

After the program runs further, check whether it produces the current username and returns the expected exit code. The most recent run did **not** complete successfully; do not claim that whoami works yet.

## Useful local fixtures and logs

Known safe test directory: `%TEMP%\Codex.UnicornNative`.

- `WindowsWhoAmIProbe.exe` — renamed real Windows `whoami.exe`.
- `hostname.exe` — native hostname fixture previously used for a successful basic emulator smoke run.
- `synthetic_crt_exit7.exe` — minimal native fixture previously verified to return exit code 7 under Qiling 1.4.11.
- `whoami_versionpair_stderr.log` — last run before adding invalid-memory diagnostics; shows the passing version comparison and resulting ntdll fault.
- `whoami_memfault_stderr.log` — last detailed fault trace, including `RAX=0` and read address `0x10`.

To regenerate a wrapper, invoke the main generator with Windows PowerShell 5.1 and the executable path. Generated native wrappers then require 64-bit Python 3.10+ and the Qiling support package. For verbose debugging, launch the generated script with `EXETOPS1_DEBUG=1` inherited by its PowerShell process. Avoid starting multiple expensive Qiling runs at once.

## Verification status

- Basic native emulation: `hostname.exe` and `synthetic_crt_exit7.exe` worked in earlier runs.
- Current whoami probe: AVX, `.mui` resources, and Windows version checks advance; unresolved `NtInitializeNlsFiles` syscall causes the current failure.
- No complete cross-version or all-program support has been established.

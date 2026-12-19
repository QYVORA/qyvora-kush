# Getting Started with KUSH

Offline malware sample static analysis. KUSH is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `kush`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/kush` / `go build .`).
2. **Verify the binary** by running `kush version`.
3. **Check available commands** with `kush --help`.
4. **Run your first command (safe example):**
   ```sh
   kush recon assess --sim --profile quick
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
__              __
   / /____  _______/ /_
  / //_/ / / / ___/ __ \
 / ,< / /_/ (__  ) / / /
/_/|_|\__,_/____/_/ /_/



  Offline malware sample analysis framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

kush analyzes offline sample documents and deterministic simulations for hashes, metadata, static posture, strings, network indicators, IOC extraction and threat classification. Samples are never executed on the developer host; dynamic execution is not implemented and is refused honestly.

Commands follow the shared tier grammar
kush <tier> <module> [<action>] [target] [flags], where the tier is one of
recon, exploit, or report. Run it with no arguments to print this help;
assessment is one-shot.

Usage:
  kush [flags]
  kush [command]

Examples:
  kush recon assess --sim
```

## Example Output (excerpt)

```text
```

# ta-dah Go executor

Native Go implementation of [`core/SPEC.md`](../../core/SPEC.md), standard
library only. Its behaviour mirrors the Python reference
(`executors/python/tadah.py`): feature files and outputs are byte-identical,
and `vault.json`/`canaries.json` are semantically identical. Builds for Linux,
macOS and Windows.

## Build

```sh
cd executors/go
go vet ./...
go build -o tadah ./cmd/tadah      # tadah.exe on Windows
```

## Run

```sh
executors/go/tadah init
executors/go/tadah run INPUT OUTPUT          # scan + map + apply
executors/go/tadah restore OUTPUT' BACK
executors/go/tadah verify OUTPUT [--show]
executors/go/tadah --help
```

The core directory is `--core DIR`, else `$TADAH_CORE`, else
`<binary dir>/../../core` (symlinks resolved), else `./core`. The workspace is
`--workspace DIR`, else `$TADAH_WORKSPACE`, else `./.tadah`.

## Conformance

From the repository root:

```sh
conformance/run.sh executors/go/tadah
```

## Layout

| Path | Contents |
| --- | --- |
| `cmd/tadah/main.go` | `os.Exit(tadah.Run(os.Args[1:], os.Stdout, os.Stderr))` |
| `internal/tadah/cli.go` | `Run` (argument parsing, dispatch, exit codes), `init`, `mint` |
| `internal/tadah/core.go` | ruleset/context/workspace loading, JSON helpers, templates |
| `internal/tadah/scan.go` | file walk, detectors, terms, overlap resolution, feature files, bulk_extractor |
| `internal/tadah/mapper.go` | `map`: entities, generators, rendering, vault |
| `internal/tadah/apply.go` | `apply` / `restore` substitution and `verify` |
| `internal/tadah/prims.go` | byte primitives: ascii case, boundaries, escaping, HMAC, Luhn, validators |

`Run` never exits the process: errors are returned as exit status 1 (2 for
usage errors), so it can be driven in-process from `go test`.

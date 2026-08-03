# matrix10-eval

`matrix10-eval` runs Pharos OOAnalyzer over the Matrix10 ELF test corpus and
then measures each result with
[`ooanalyzer-eval`](https://github.com/sei-eschwartz/ooanalyzer-eval).

The repository contains four PIE executables:

- RTTI enabled, with debug symbols
- RTTI enabled, stripped
- RTTI disabled, with debug symbols
- RTTI disabled, stripped

All four binaries are analyzed. A stripped binary is evaluated against its
matching `_dbg` file, which has the same GNU build ID and supplies the symbol
table used as ground truth.

## Requirements

- Python 3.9 or newer
- [`uv`](https://docs.astral.sh/uv/)
- Docker or a Docker-compatible CLI

The default Pharos image is:

```text
ghcr.io/cmu-sei/pharos:latest
```

Override it with `--image` or the `PHAROS_IMAGE` environment variable.

## Setup

```console
$ uv sync --frozen
```

The lockfile pins the exact Git revision of `ooanalyzer-eval` as well as its
Python dependencies.

## Run the complete corpus

```console
$ uv run matrix10-eval
```

Each executable is analyzed at base address `0x400000`. The same address is
passed to `ooanalyzer-eval`, ensuring the PIE symbol addresses and OOAnalyzer
JSON addresses line up. OOAnalyzer's Prolog log level defaults to `5`; override
it with `--prolog-loglevel`.

Outputs are written under:

```text
output/
├── summary.md
└── EXECUTABLE_NAME/
    ├── facts.pl
    ├── results.pl
    ├── ooanalyzer.json
    ├── ooanalyzer.log
    ├── evaluation.md
    └── evaluation.log
```

`summary.md` links to each detailed evaluation and presents structures,
vftables, method detection recall, and micro-averaged precision/recall in a
comparison table. Failed runs are included with their error details. It
summarizes the executables selected for the current invocation.

The runner continues after an individual failure and exits nonzero if any
executable failed. Add `--fail-fast` to stop immediately.

## Common options

Preview all Docker and evaluation commands without running them:

```console
$ uv run matrix10-eval --dry-run
```

Analyze only selected fixtures:

```console
$ uv run matrix10-eval \
    oo_matrix10_elf_x64_rtti_on_dbg \
    oo_matrix10_elf_x64_rtti_on_stripped
```

Use a different Pharos image:

```console
$ uv run matrix10-eval --image ghcr.io/cmu-sei/pharos:develop
```

Use a local OOAnalyzer executable instead of Docker:

```console
$ uv run matrix10-eval --ooanalyzer /path/to/ooanalyzer
```

The local process receives host paths for the input executable and generated
artifacts. When `--ooanalyzer` is supplied, `--image` and `--docker` are
ignored.

Pass additional options directly to OOAnalyzer:

```console
$ uv run matrix10-eval --args --no-guessing
```

`--args` consumes all remaining command-line arguments, so it must come after
fixture names and every other runner option.

Reuse existing JSON outputs and rerun only the evaluations:

```console
$ uv run matrix10-eval --eval-only
```

Change the output directory, analysis base, or namespace:

```console
$ uv run matrix10-eval \
    --output-dir ./another-output \
    --base-address 0x500000 \
    --namespace matrix10
```

Run `uv run matrix10-eval --help` for the complete command reference.

## How the Docker run is isolated

For every executable, the runner starts a fresh container with:

- the `executables/` directory mounted read-only at `/input`;
- the output root mounted at `/output`;
- the host UID and GID, so generated files remain owned by the invoking user;
- `HOME=/tmp`; and
- `--rm`, so the container is discarded afterward.

OOAnalyzer stdout and stderr are captured together in `ooanalyzer.log`.
Evaluation Markdown and diagnostics are written separately.

## Development

Run the tests:

```console
$ uv run python -m unittest -v tests/test_matrix10_eval.py
```

The tests validate fixture discovery, stripped-to-debug ground-truth mapping,
Docker command construction, shared base-address handling, output summary
generation, and dry-run behavior without requiring a running Docker daemon.

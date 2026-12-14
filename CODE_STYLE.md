# Code Style Guide

Style conventions for the `ttlock-ble` Python SDK. Run
`uv run ruff format . && uv run ruff check . --fix && uv run mypy src` before
committing — all three must exit cleanly. `uv run pytest` follows.

**Always read this file before adding or restructuring code.**

## Language

- Code is written in **English**: file names, class names, function names,
  variable names, dictionary keys, identifier strings.
- The conversation language with the user can be Portuguese or anything else;
  what is committed to disk stays English.

## File organization

- **Source layout is `src/ttlock_ble/`.** Tests in `tests/`, packaging in
  `pyproject.toml`. Hatchling is the build backend.
- **One top-level class per file.** Multiple semantically related classes get
  grouped into a package directory with one class per submodule and an
  `__init__.py` re-exporting the public symbols.
  - Example: `protocol/` could contain `frame.py`, `reassembler.py`,
    plus `__init__.py`.
  - Example: `models/` could contain `virtual_key.py`, `lock_version.py`,
    `site_info.py`, plus `__init__.py`.
  - Example: `ble/` holds the link layer under `TTLockClient` — `transport.py`,
    `keep_alive.py`, `device_finder.py`, `constants.py`, plus `__init__.py`.
- **Public surface goes through the package `__init__.py`.** Anything not
  re-exported there is internal — prefix with `_` if intended to stay private.
- **TypedDicts and `type` aliases do not count as "classes"** for this rule —
  they live alongside related code.
- **Helper functions** may live in the same file as the single class that
  uses them. Module-level private helpers are prefixed `_`.

## Naming

- Public classes are `CapWords`: `TTLockClient`, `TTLockCloud`, `VirtualKey`,
  `LockVersion`, `Frame`, `FrameReassembler`.
- Exception classes end with `Error`: `TTLockError`, `CloudError`.
- Module names are `snake_case`. Subpackages are organized by concern
  (`ble`, `commands`, `constants`, `exceptions`, `models`, `protocol`).
- Private attributes / functions are prefixed with `_`.

## Ordering protocol identifiers

Any list of numeric protocol identifiers is written in **ascending numeric
order**: opcode constants (`commands/opcodes.py`), `IntEnum` members
(`LogOperate`, `LockFeature`, …), the record-type buckets in
`commands/log_record.py`, and test parametrizations keyed by such an id.
Sort by value, not by name and not by the order the upstream Java source
happens to use — a reader looking up `0x36` or record type `64` should find
it by scanning down. When a mapping groups several ids under one entry, sort
the ids inside the group and order the groups by their lowest id.

Constants that are not identifiers — header lengths, byte offsets, timeouts,
sentinels — stay grouped by concern instead.

## Typing

**Strict typing. No `Any`, no bare collection generics.** Mypy enforces this.

Banned: `typing.Any`, `object` as a value type, bare `dict` / `list` /
`tuple` / `set`, `dict[str, Any]`.

Required:

- `@dataclass` for structured records (`VirtualKey`, `LockVersion`,
  `SiteInfo`, `CloudCredentials`).
- Named `type` aliases for shared shapes.
- `frozenset[str]` / `tuple[str, ...]` for fixed string collections.
- Always type return values explicitly. Never rely on type inference for
  public APIs.
- Type-hinted module-level loggers: `log: logging.Logger = logging.getLogger(...)`.

The SDK ships a `py.typed` marker so downstream consumers get type info.

## Imports

- Always start every module with `from __future__ import annotations` so type
  hints become lazy strings.
- Same-package relative imports (`from .module import …`) are the default.
- Move type-only imports into a `TYPE_CHECKING` block:

  ```python
  from __future__ import annotations
  from typing import TYPE_CHECKING

  if TYPE_CHECKING:
      from collections.abc import Iterable
      from .models import VirtualKey
  ```

- `noqa` comments require a written justification inline. Never silence to
  "make ruff happy" — fix the underlying code.

## Docstrings

- Every public class, function, method (including `@property`) has a docstring.
- A single sentence is usually enough. Describe the *contract* or the *why*,
  not the obvious implementation.
- Module-level docstring at the top of every `.py` file.
- Avoid restating the type — the signature already does that.

## Comments

- Default to **no comments**. Add one only when the *why* is not obvious from
  the code: a hidden constraint, a workaround, a subtle invariant, a protocol
  reference.
- Never describe *what* the code does — well-named identifiers handle that.
- **No section dividers** like `# --- Frame helpers ---` to group related
  declarations. If a file has so many sections that you feel the need for
  visual separators, split it into multiple files instead.

## Logging

- Module-level logger: `log: logging.Logger = logging.getLogger("ttlock_ble.<area>")`
  (e.g. `"ttlock_ble.client"`, `"ttlock_ble.cloud"`). Don't use `__name__`
  directly — the explicit dotted name lets users scope log levels precisely.
- Use **lazy `%`-formatting**, never f-strings:

  ```python
  log.debug("Lock found: %s rssi=%d", name, rssi)             # ✓
  log.debug(f"Lock found: {name} rssi={rssi}")                # ✗
  ```

- Levels:
  - `debug` — TX/RX bytes, GATT discovery, frame payload values.
  - `info` — connection established, handshake completed, unlock success.
  - `warning` — recoverable failures (one-off connect retry, weak signal).
  - `error` / `exception` — unrecoverable. `exception` inside `except` blocks
    captures the traceback.
- Never log raw `aesKeyStr`, `unlockKey`, `adminPs`, or decrypted payloads.
  Truncate / hash if diagnostics need correlation.

## Error messages

- Format: `"Failed to <verb> <object>: <cause>"`. Keep them short and
  grep-able.
- Custom exceptions form a hierarchy: `TTLockError` (BLE / protocol failures)
  and `CloudError` (HTTP / signature / verification failures) are the public
  errors. Wrap raw `bleak`, `httpx2`, `OSError` errors at the transport
  boundary so callers only catch this hierarchy.
- Pre-validate inputs before opening a connection so user-facing errors point
  at the bad input, not a downstream traceback.

## Public API surface

- Anything imported in the package `__init__.py` is the public contract
  (`TTLockClient`, `TTLockCloud`, `VirtualKey`, `LockVersion`, `SiteInfo`).
  Renaming or removing those symbols is a `BREAKING CHANGE:`.
- Internal modules can change shape freely as long as the public re-exports
  keep working.

## Pre-commit hooks

`.pre-commit-config.yaml` defines local hooks that run the lint commands
through `uv run` (ruff format, ruff check, mypy), so the hook versions always
match the pins in `pyproject.toml`. Install once per clone:

```bash
pre-commit install
```

The hooks run the same gates as CI on every commit. Skip them only on an
emergency `git commit --no-verify` and immediately re-run the lint commands.

## Conventional commits

All commits follow [Conventional Commits](https://www.conventionalcommits.org/),
in **English**, which Release Autopilot parses to bump `pyproject.toml` `version`
and write `CHANGELOG.md`:

| Type | Meaning | Bump |
|---|---|---|
| `feat` | New feature | minor |
| `fix` | Bug fix | patch |
| `perf` | Performance improvement | patch |
| `deps` | Dependency bump | patch |
| `docs` | Documentation only | none |
| `refactor` | Refactor without behavior change | none |
| `test` | Test-only change | none |
| `ci` | CI / tooling change | none |
| `chore` | Anything else (rarely) | none |

- Subject line: imperative mood, lowercase, no trailing period.
- Use scopes when useful: `feat(ble): retry connect on first attempt`.
- A `BREAKING CHANGE:` footer (or `!` after type) bumps the major version.

## Packaging

- Build backend: `hatchling`. Wheel and sdist contain `src/ttlock_ble`.
- `requires-python = ">=3.14"`, matching the floor Home Assistant declares —
  the SDK exists to be consumed by an HA integration, so supporting older
  interpreters is theoretical. Keep `[tool.ruff] target-version` and
  `[tool.mypy] python_version` in step with it. Raising the floor drops
  support for the versions below it, so it needs a `BREAKING CHANGE:` footer
  once the package is on 1.x.
- Public dependencies: keep them minimal and use `>=` lower bounds, not
  pins.
- The `[dependency-groups] dev` group carries test-only deps.
- A `py.typed` marker ships in the wheel so consumers see type info.

## Releasing

- Release Autopilot (driven by `.github/workflows/release.yml` after a green
  CI run on `main`) keeps a release-PR up to date with the next version +
  `CHANGELOG.md`. Merging that PR triggers the publish job, which builds
  the sdist + wheel with `uv build` and uploads them to PyPI using the
  `PYPI_API_TOKEN` repository secret.
- Don't manually edit `pyproject.toml` `version` — Release Autopilot owns it.

## Testing

- Tests live in `tests/`. `uv run pytest` runs the suite. Aim for high
  coverage on protocol/crypto/cloud layers since they're the byte-level
  surface most likely to regress silently.
- The suite is network- and hardware-free: BLE and HTTP are mocked at the
  boundary, and byte-level assertions use synthetic golden fixtures derived
  with the SDK's own protocol/crypto helpers.

## Linting and verification

- Ruff, mypy, and pytest are all configured in `pyproject.toml`:
  `[tool.ruff.lint]` uses `select = ["ALL"]` with a short list of justified
  ignores; `[tool.mypy]` runs `strict = true`; `[tool.pytest.ini_options]`
  carries the coverage flags
  (`--cov=src/ttlock_ble --cov-report=term-missing --cov-fail-under=90`)
  in `addopts`, so `uv run pytest` enforces the gate. Raise the 90 % gate
  as BLE/HTTP mocked coverage grows.
- Run the lint and test gates directly:

  ```bash
  uv run ruff format --check .
  uv run ruff check .
  uv run mypy src
  uv run pytest
  ```

  CI mirrors this: `.github/workflows/ci.yml` calls the reusable
  `python-lint.yml` (ruff + mypy) and `python-test.yml` (pytest) workflows
  from `roquerodrigo/workflows`, and `codeql.yml` runs static analysis.

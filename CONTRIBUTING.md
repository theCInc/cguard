# Contributing

Thanks for contributing to `cguard`.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

`cguard` keeps **zero runtime dependencies**. Please do not add third-party packages to `project.dependencies`.

## Verification Before Opening a PR

```bash
python3 -m unittest discover -s tests -v
python3 -m cguard bench
python3 -m cguard demo
```

Optional checks (when dev extras are installed):

```bash
ruff check cguard tests examples
mypy cguard
```

## Guidelines

- Add focused regression tests for every new policy operator, injection signature, redaction pattern, or grounding edge case.
- Run `python3 -m cguard bench` and ensure benign cases keep **zero false positives** when adding detection heuristics.
- Never use `eval()`, `exec()`, or shell-interpolated subprocess calls.
- Keep documentation honest about limitations and measured results.

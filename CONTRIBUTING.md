# Contributing to headervet

Zero-dependency HTTP security header auditor for nginx/Apache/Caddy/Express configs, response dumps and live URLs. Thanks for helping improve it.

## Development setup

Requires Python 3.10 or newer. The runtime has zero third-party dependencies;
pytest is only needed to run the test suite.

```bash
git clone https://github.com/xuange-hu/headervet
cd headervet
pip install -e .
pip install pytest
python -m pytest
```

`headervet --help` should work from the checkout after installation.

## Ground rules

- **Keep the runtime zero-dependency.** New checks must run on the Python
  standard library alone.
- **Evidence first.** Every finding should point at concrete evidence
  (file, line, and the exact pattern or value that triggered it), and the
  text and JSON reports must stay consistent with each other.
- **Be honest about limits.** If a check cannot decide something, say so in
  the report instead of guessing.
- **Use synthetic examples.** Never paste real secrets, tokens, private code,
  or production data into issues, tests, or pull requests.

## Issues

Before opening an issue, check whether it is already reported. A useful
report includes: the command you ran, a minimal synthetic input that
reproduces the problem, the output you got, and the output you expected.

For security vulnerabilities, do not open a public issue — see
[SECURITY.md](SECURITY.md).

## Pull requests

- Keep each pull request focused on one change.
- Add or update tests for behavior changes, and make sure
  `python -m pytest` passes.
- Update the README (and README_CN.md where practical) if user-facing
  behavior, flags, or output formats change.
- Note user-visible changes under `[Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md).
- Describe what changed and why, and call out anything you could not verify.

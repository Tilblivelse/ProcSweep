# Security policy

ProcSweep runs with administrator rights, so security problems in it matter.

## Reporting a vulnerability

Please report privately through GitHub: **Security tab > Report a vulnerability** on this repository.
Do not open a public issue for security problems, and do not attach unredacted ProcSweep reports
(they contain hostnames, user names and file paths).

## Verifying what you run

- Releases are tagged from `main`; every push runs the automated test suite on a fresh Windows VM.
- Check that the version tag you use points to a commit with a green test run.
- Download from this repository only.

# Security Policy

## Supported versions

The latest release on the `main` branch receives security fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
private vulnerability reporting on this repository, or by opening a
minimal issue that describes the impact without including exploit
details.

## Security model — read this first

- BlindShield raises the cost of copying client-side code. It does not
  and cannot make shipped code secret.
- The mapping file (`*.mapping.json`) and build seed are owner secrets:
  anyone holding them can reverse the renaming. Never ship them.
- Anti-tamper signals are designed to fail soft; BlindShield does not
  hard-block end users.
- A transform that changes program behaviour is treated as a security
  bug: the equivalence harness exists to catch exactly that.

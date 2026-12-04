# Security policy

This is experimental research code. Kaiburr is not standardized, the TLS groups
use private-use code points, and neither the cryptographic design nor this
implementation has been independently audited. Do not rely on it to protect
real data. See `docs/DESIGN.md` for the known limits and
`docs/VALIDATION.md` for what has and has not been verified.

## Supported versions

Only the latest release and the default branch receive fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, through **Report a
vulnerability** on the repository's GitHub *Security* tab, rather than in a
public issue. Include the affected version or commit, the OpenSSL version,
compiler and CPU, and a reproducer if you have one.

Examples of what is in scope: memory-safety errors, wrong results, secret
material that is released, retained or distinguishable by timing, failures that
are not handled as documented, and departures from `docs/HYBRID-PROTOCOL.md`.

Weaknesses in the Kaiburr scheme itself concern its authors as well; see
<https://eprint.iacr.org/2026/2730>. Weaknesses in OpenSSL should be reported to
the OpenSSL project.

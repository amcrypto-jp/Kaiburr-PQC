# Security policy

Please report vulnerabilities privately using **Report a vulnerability** in the repository's Security tab. Include the component, affected version or commit, platform, and a minimal reproducer when available. For interoperability failures, include the parameter set or TLS group and both peers' software versions. [Private reporting](https://github.com/amcrypto-jp/Kaiburr-PQC/security/advisories/new)

The default branch and the latest release receive fixes. The implementations and private-use TLS and age profiles are experimental. The provider and Rust workspace document the tests performed and the limits of their validation. [Provider security policy](openssl-provider/SECURITY.md) · [Provider validation](openssl-provider/docs/VALIDATION.md) · [Rust validation](rust/README.md#wire-profile-and-assurance) · [age profile](rust/age-plugin-kaiburr/SPEC.md)

Findings about the Kaiburr scheme also concern the paper's authors. [Kaiburr paper](https://eprint.iacr.org/2026/2730)

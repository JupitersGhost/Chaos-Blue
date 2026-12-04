# Security Policy

Chaos Blue (aoi-harvest) is an ongoing work in progress and an independent research project. It has not been externally audited. Please read [THREAT_MODEL.md](THREAT_MODEL.md) and the Known limitations section of the [README](README.md) first: issues listed there are already known.

## Reporting a vulnerability

Please report security issues privately through GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for an unfixed vulnerability.

Useful details:

- the version (`Cargo.toml`) or commit you tested
- what an attacker needs (network position, local user, root, physical access)
- steps or a proof of concept, and what you expected instead

## In scope

- the `aoi-harvest` daemon in `src/`, including its HTTP API, pairing and session handling
- key minting, the vault format, the signed ledger and `verify-ledger`
- entropy conditioning, health tests and credit accounting
- the Aoi-ChaosField firmware in `firmware/`, including its serial frame authentication
- the scripts in `tools/`

## Out of scope

- attacks that require root on the host running Aoi (listed as a non-goal in the threat model)
- weaknesses in the upstream RustCrypto, `fips205` or Embassy crates themselves (please report those upstream)
- the limitations already listed in the README

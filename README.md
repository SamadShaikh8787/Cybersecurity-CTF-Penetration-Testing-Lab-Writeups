# Cybersecurity CTF & Penetration Testing Lab Writeups

Hands-on writeups for CTF challenges and security labs — full exploit chains, payloads, and tooling.

## Index

| Challenge | Platform | Technique | Writeup |
|---|---|---|---|
| **SnapArchive v1.4.2** | FlagYard | tar argument injection → `--checkpoint-action=exec` RCE → `sizeBytes` side-channel exfil | [SnapArchive-FlagYard/](SnapArchive-FlagYard/) |

## Featured

- **[SnapArchive (FlagYard) — Blind RCE without a callback](SnapArchive-FlagYard/README.md)** — user-controlled `files[]` array reaches GNU tar's argv; checkpoint actions give `sh -c` execution; since every request runs in a fresh environment, the archive's reported `sizeBytes` becomes a 6-bytes-per-request covert channel to dump `env` and capture the flag.

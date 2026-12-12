<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner.svg">
    <img src="assets/banner-light.svg" alt="vps-ready: secure a fresh server without locking yourself out" width="100%">
  </picture>
</p>

<div align="center">

**Secure a fresh Debian or Ubuntu server without locking yourself out.**<br>
One static binary: audit, a plan you read first, and a safety timer that undoes SSH and firewall changes unless a new login confirms.

<pre>
✅ Rolls back unless a new SSH login confirms   ✅ Plan first, journaled rollback after
✅ 34 audit controls, JSON and CI exit codes    ✅ SSH only over Tailscale or WireGuard
✅ Reads effective state (sshd -T, nft, ss)     ✅ Signed releases, no telemetry
</pre>

<p>
<a href="https://github.com/bhimrazy/vps-ready/actions/workflows/ci.yml"><img src="https://github.com/bhimrazy/vps-ready/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <a href="https://crates.io/crates/vps-ready"><img src="https://img.shields.io/crates/v/vps-ready.svg" alt="crates.io"></a> <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0"></a> <img src="https://img.shields.io/badge/rust-stable%20(MSRV%201.98)-orange.svg" alt="Rust stable, MSRV 1.98"> <a href="#supported-platforms"><img src="https://img.shields.io/badge/Debian%2012%2F13%20%7C%20Ubuntu%2022.04%2F24.04%2F26.04-supported-green.svg" alt="Debian 12/13, Ubuntu 22.04/24.04/26.04"></a>
</p>

<p>
<a href="https://vps-ready.bhimraj.com.np/docs/"><b>User docs</b></a> &bull; <a href="#quick-start">Quick start</a> &bull; <a href="#how-a-run-works">How it works</a> &bull; <a href="#safety-guarantees">Safety</a> &bull; <a href="#supported-platforms">Platforms</a> &bull; <a href="#documentation">Design docs</a> &bull; <a href="#contributing-and-security">Contributing</a>
</p>

</div>

> [!NOTE]
> vps-ready is at **v0.8** and works on Debian 12/13 and Ubuntu 22.04/24.04/26.04 with systemd: `detect` and `audit` (34 controls), and `plan`, `apply`, `confirm` and `rollback` for [twelve modules](#what-it-does). Expect breaking changes before 1.0.

<!-- site:start -->
## Quick start

On the server, as root. Installation is three steps on purpose: download, read, run.

```console
# curl -fsSLO https://github.com/bhimrazy/vps-ready/releases/download/v0.8.0/install.sh
# less install.sh
# sh install.sh
```

The script checks the SHA-256, and verifies the signature if `cosign`, or a logged-in `gh`, is installed. It stops on failure; see `--skip-verify`.

Then run `sudo vps-ready` with no arguments. This is the guided setup: it looks at the server, recommends a profile, asks a few plain questions (what the server runs, the admin user, private access for SSH through Tailscale or WireGuard, which ports to open), shows the plan, and applies it behind the safety timer. At the end it prints the command that repeats the same setup without questions. It needs a terminal; in a script or a pipe the bare command prints help.

The same steps without the questions, each of which you can run on its own:

```console
# vps-ready detect
# vps-ready audit                 # failures and unknowns; --all also lists the passing controls
# vps-ready plan                  # what would change, and why; nothing is written
# vps-ready apply                 # kernel settings and automatic updates: shows the plan, asks, then applies
# vps-ready apply --profile minimal   # also an admin user, SSH hardening and a firewall; waits for a confirm
# vps-ready confirm               # from a NEW SSH login, to keep the changes
# vps-ready rollback --last       # restores the previous state
# vps-ready modules               # what each module does; `modules ssh.server` explains one
```

With `--profile minimal` (or `web`), and in the wizard, `apply` ends like this, with your own admin, address and port:

```text
Changes are live. To keep them, open a NEW terminal on your computer and run
this to show you can still log in:

    ssh -t -o ControlPath=none -p 22 admin@203.0.113.10 sudo vps-ready confirm

If no new session confirms by 14:07:30 UTC (5:00 left), every change is rolled back.
More time: sudo vps-ready confirm --extend
```

Run that command from a new terminal. If the new login works, `confirm` succeeds and `apply` exits 0. If it does not, wait: after 5 minutes (or at the next boot) every change is rolled back and the old login works again.

<p align="center">
  <img src="assets/demo.png" alt="A real session in a Debian 13 VM, in three terminal windows. The end of sudo vps-ready audit: 21 passed, 5 failed, 1 unknown and 1 skipped of 28 controls, with 2 failures that have an automatic fix. sudo vps-ready plan: a kernel.sysctl drop-in that sets kernel.kptr_restrict and kernel.yama.ptrace_scope from 0 to 1 (fixes KRN-001 and KRN-004) and an updates.auto drop-in for apt, each labeled reversible. sudo vps-ready apply, answered y: four progress lines, verify ok, the transaction ID with the rollback command, and an audit of 15 controls after apply, all passing" width="88%">
  <br><sub>A real session in a Debian 13 VM: the end of <code>audit</code>, all of <code>plan</code>, and <code>apply</code> from its prompt on (it prints the same plan first).</sub>
</p>

The command is also installed as `vpsready`, without the hyphen. With Rust installed you can build from source instead: `cargo install vps-ready --locked`. Each release also has `.deb` packages for Debian and Ubuntu (checked against `checksums.txt`) and an SBOM. There is no apt repository: the binaries and `.deb` packages come from GitHub releases. The trust model of each install channel is in [the release doc](docs/release.md).

## Why

You buy a VPS, get `root@ip`, and want to deploy something. Before that you should do about fifteen setup steps: a sudo user with a key, SSH hardening, a firewall that also covers Docker, automatic security updates, sane kernel settings, logging. In practice people follow an old blog post, run a random script as root, lock themselves out of SSH, or end up with a firewall that silently ignores their containers.

Auditors report problems and leave the fixes to you. Configuration management fixes them but assumes a control node and has no lockout timer or undo. vps-ready is for the single server in between, and it proves you can still log in before it keeps a change.

## What it does

| Command | What happens | Status |
|---|---|---|
| `vps-ready` | The guided setup on a terminal: recommends a profile, asks a few questions, then plans and applies it like `apply`. Prints help when stdin or stdout is not a terminal | available |
| `vps-ready detect` | Read-only facts: distro, init system, virtualization, effective SSH config, listening ports, whether Docker is present | available |
| `vps-ready audit` | Checks the host against controls with stable IDs (for example `SSH-002`), each with the reason it matters. Lists only failed and unknown controls, and `--all` adds the rest. Text or JSON (`--json`, always complete); exits 0 only when no control fails or is unknown | available |
| `vps-ready plan` | A diff of every file and setting that would change, with a one-line reason for each | available |
| `vps-ready apply` | Snapshots originals, validates, writes atomically and rolls back if anything fails. Changes that could lock you out arm a safety timer first and wait for a confirm. Exit codes: 0 applied or confirmed, 1 failed or rolled back, 2 error, 3 rollback did not complete, 4 still pending (you pressed Ctrl-C while it waited; the timer keeps running) | available |
| `vps-ready confirm` | Run from a **new** SSH login, as the admin, to prove the new configuration works (no code to type). Without it, the change reverts automatically. `--extend` adds time | available |
| `vps-ready rollback` | Restores the previous state from the transaction journal (`--last` or `--txn ID`); `vps-ready history` lists transactions | available |
| `vps-ready modules [ID]` | Lists the modules and whether each applies to this server; with an ID, why it matters, its params and the audit controls it fixes. No root needed. `--json` too | available |
| `vps-ready export cloud-init` | Turns a profile into `user-data` that hardens a new server at first boot, before anyone logs in, with `apply --deadman=off` (`--checksums` from the release; no network call) | available |
| `vps-ready wireguard-config [PEER]` | Prints the client config of each `net.wireguard` peer, to paste into the device's WireGuard app with its own private key | available |

Hardening is grouped into modules:

| Module | What it does | Fixes | Safety timer |
|---|---|---|---|
| `user.admin` | A login user other than root, with your SSH keys (copied from the account you logged in with, or given in a profile) and sudo | needed before root login is turned off | yes |
| `ssh.server` | One drop-in, `/etc/ssh/sshd_config.d/00-vps-ready.conf`, that turns off root and password logins and the other failing settings; reloads sshd. The port stays 22 | `SSH-001` to `SSH-007` | yes |
| `firewall.inbound` | Drops unsolicited inbound traffic in vps-ready's own nftables table, always allowing every current SSH port; Docker's and fail2ban's rules stay untouched. `FW-003` (low) lists every port open to the internet and fails on any beyond SSH, 80, 443 and WireGuard's port, so a port you add to `allow` for a service stays visible | `FW-001` | yes |
| `ssh.bruteforce` | fail2ban's `sshd` jail, reading the journal and banning in nftables | `SSH-008` | no |
| `kernel.sysctl` | Safer kernel and network settings | `KRN-*`, `NET-*` | no |
| `updates.auto` | Automatic security updates with `unattended-upgrades` | `UPD-001` | no |
| `net.tailscale` | Tailscale from its own apt repository, `tailscaled` running, and a tailnet login from a root-only auth key file (never Tailscale SSH, never the tailnet's DNS) | none | no |
| `net.wireguard` | A WireGuard interface, `wg0`, for admin access to this host only: a private key generated on the host that never leaves it, peers by public key, the client config printed for each device | `NET-008` | under `ssh_via = "wg0"` |
| `net.tunnel` | A Cloudflare Tunnel connector for a remotely-managed tunnel: `cloudflared` from Cloudflare's apt repository, run as vps-ready's own sandboxed unit with the tunnel's token from a root-only file, so a website needs no inbound port | none | no |
| `deploy.docker` | Docker Engine from Docker's own apt repository, with safer defaults: published ports bind to 127.0.0.1, `live-restore`, local log rotation | none (`FW-002` reports ports still published publicly) | no |
| `deploy.proxy` | Caddy from its official apt repository as a reverse proxy with automatic HTTPS for the sites you list; with `behind_tunnel = true`, plain HTTP on loopback only for a Cloudflare Tunnel, with no certificate and no public port | none | no |
| `deploy.user` | A login for CI that can run one command, with your keys | none | no |

Profiles pick the modules: **minimal** is `user.admin`, `ssh.server`, `firewall.inbound` (SSH only), `kernel.sysctl` and `updates.auto`; **web** adds ports 80 and 443 (TCP, and UDP for HTTP/3) and `ssh.bruteforce` and `deploy.docker`; **private** is the `web` hardening without Docker and with no open port, and `ssh_via = "vpn"`: you extend it with `net.tailscale` or `net.wireguard`, apply it once to set up the VPN, then again from a login through the VPN to close public SSH. For a website, the wizard can add `net.tunnel` and `deploy.proxy`'s `behind_tunnel` to it, so no port is open at all. A profile file can extend any of them and set your own admin name and keys. A plain `apply`, without `--profile` or `--module`, leaves the modules that can lock you out (and `ssh.bruteforce`, which installs packages) out, so it changes only kernel settings and automatic updates. `net.tailscale`, `net.wireguard`, `net.tunnel`, `deploy.proxy` and `deploy.user` are in no built-in profile: you add them in a profile file. `firewall.inbound`'s `ssh_via` accepts SSH only on one interface (`tailscale0`, `wg0` or one you set up), and the confirm must then come through it. A **paranoid** profile may come after 1.0; backups are out of scope.

## How a run works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works.png">
    <img src="assets/how-it-works-light.png" alt="Three phases. 1, detect and audit (available now): reads live state, reports controls, read-only. 2, plan and apply (available now): a readable diff of every change, then snapshot, validate and atomic write, rolled back on any failure; rollback --last undoes a transaction and history lists them. 3, confirm or revert (available now): SSH and firewall changes arm a safety timer and are reverted unless confirmed from a new SSH login." width="100%">
  </picture>
</p>

If any step inside `apply` fails, the engine restores the snapshots in reverse order before it ever reaches the confirm step. For the modules that can lock you out, the engine arms the safety timer **before the first change**, so even a crash or a dropped connection mid-apply is rolled back. The full design is in [the design doc](docs/design.md#dead-man-switch).

## Safety guarantees

The engine is built around these rules, so they hold for every module rather than being left to each one.

- **Guard against lockouts.** Passwords and root login are not disabled until a keyed sudo user has logged in from a fresh session. The firewall always allows the SSH port that is actually in use.
- **Confirm from a new connection.** Your open terminal proves nothing, because sshd reloads and conntrack keep existing sessions alive. The safety timer reverts the admin user, SSH and firewall changes unless you confirm from a new SSH login within 5 minutes (`--deadman 1m` to `30m`), even if the tool or the terminal is gone, and even across a reboot. tmux, screen, mosh and connections shared through `ControlMaster` count as old.
- **Show, then do.** Nothing changes without a plan you can read. Every change carries a reversibility label: reversible, or partial when rollback leaves part of it in place (an installed package, a created user's home).
- **Effective state over file state.** Checks use `sshd -T`, `/proc/sys`, `apt-config`, `nft` and `ss`, not a guess at what a config file means.
- **Drop-ins, not edits.** The tool owns files like `/etc/ssh/sshd_config.d/00-vps-ready.conf` and never rewrites your `sshd_config` in place. That is also what beats cloud-init re-enabling passwords.
- **Docker- and cloud-aware.** Container ports bypass ufw and firewalld by default; `ip_forward=0` kills Docker; cloud metadata must stay reachable. vps-ready handles each of these instead of only warning about it.
- **No telemetry and no self-update.** vps-ready itself uses the network only for apt, for `tailscale up` if you configure Tailscale, and to look up the domains you list for Caddy.

## Supported platforms

| Family | Distros | Firewall | Init | Status |
|---|---|---|---|---|
| Debian | Ubuntu 22.04, 24.04, 26.04; Debian 12, 13 | nftables (its own table; not applied while ufw or firewalld is active) | systemd | since v0.2; Ubuntu 26.04 in the test matrix from v0.8.0 |
| RHEL | Rocky and Alma 9, 10; Fedora | firewalld | systemd | later |
| Alpine | 3.2x | nftables | OpenRC | later |

Architectures: x86_64 and aarch64, as static musl binaries. Windows, BSD, Kubernetes nodes and fleet management are out of scope.

<!-- site:end -->

## Documentation

| Doc | What is inside |
|---|---|
| [User docs](https://vps-ready.bhimraj.com.np/docs/) | Install, quick start, guides, and the commands and security controls reference |
| [Design](docs/design.md) | Scope and principles, how the engine and the dead-man switch work, the security model, the decisions and their reasons, and how it is tested |
| [Supply chain and release](docs/release.md) | How users can trust a root tool: signing, provenance, reproducible builds, install script; the release checklist |
| [M7 plan](docs/m7-plan.md) | The accepted plan from v0.7.0 to v1.0.0 |

The roadmap lives in the [GitHub milestones](https://github.com/bhimrazy/vps-ready/milestones): M0 skeleton, M1 read-only `detect` and `audit` (v0.1.0), M2 engine and safe modules (v0.2.0), M3 SSH, firewall and dead-man switch (v0.3.0), M4 interactive wizard (v0.4.0), M5 deployment readiness (v0.5.0), M6 private access (v0.6.0), M7 web through a tunnel (v0.7.0), Ubuntu 26.04, packaging and security fixes (v0.8.0), then `config.toml`, drift, SARIF and JUnit output and a JSON Schema (v0.9.0).

## Development

Install [rustup](https://rustup.rs). `rust-toolchain.toml` pins the stable channel plus clippy, rustfmt and the two musl targets; `Cargo.toml` sets edition 2024 and MSRV 1.98.

```sh
git clone https://github.com/bhimrazy/vps-ready.git
cd vps-ready
make check          # fmt, clippy with warnings denied, tests, cargo-deny
cargo run -p vps-ready -- detect
```

| Target | What it does |
|---|---|
| `make check` | The local pre-push check: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo deny check`. CI also builds the docs, checks the MSRV and builds the musl targets |
| `make test` | The test suite: unit tests with the fake `Runner` and `Fs`, snapshot tests with `insta` |
| `make build-musl` | Static release builds for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` |
| `make deny` | Dependency checks: advisories, licenses, banned crates and allowed sources |

The code is a Cargo workspace with three crates: `crates/vps-ready` (library plus thin binary), `crates/vpsready` (the same command under the alias name) and `crates/sshd-config` (a standalone reader for `sshd_config` and `sshd -T`, [published on crates.io](https://crates.io/crates/sshd-config)). All system access goes through two traits, `Runner` and `Fs`, so every module is tested against fakes before it ever touches a real machine. The layout and the reasoning are in [the design doc](docs/design.md#repo-layout).

## Contributing and security

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers setup, the DCO sign-off, how a module is added, and what tests each kind of change needs. Lint policy: clippy defaults, plus `unwrap`, `expect` and `panic` denied outside tests.

Please report security issues, including anything that could lock a user out, through [GitHub private vulnerability reporting](https://github.com/bhimrazy/vps-ready/security/advisories/new) as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

# Segmentor

**Segmentor** is a small, fast TCP connect scanner for validating network
segmentation. Point it at a list of `ip:port` targets, give it (optionally) the
subnets you expect them to live in, and it reports which of those ports are
actually reachable — grouped by the source IP your machine egressed from and by
the subnet the target belongs to.

Under the hood it is a single Rust binary (`segmentor`) that opens real TCP
connections (no raw sockets, no root required), rate-limits per host, retries
only silent ports with backoff, and can calibrate its own timeouts from measured
round-trip times.

## Features

- **TCP connect scan** of any number of `ip:port` targets (IPv4 and IPv6)
- **Subnet attribution** — every open port is tagged with the CIDR from your
  subnet list that contains the host (or `unmatched`)
- **Source-IP grouping** — results are grouped by the local egress address the
  kernel chose for each target, which shows which network path (vantage point)
  a result came from
- **Automatic RTT calibration** per subnet: a fast first attempt, with a longer
  backoff cap for silent ports (or pin fixed timeouts with `--timeout`)
- **Retries with escalating timeouts** for ports that do not answer
- **Multiple passes** with optional delay, to catch hosts/ports that flap
- **Bounded load**: capped host concurrency and a per-host connection rate
- **Reports**: human-readable stdout summary, CSV (default), optional JSON
- **Benchmark mode** to preview the per-subnet timeouts before scanning

## Download

Pre-built archives are attached to the
[Releases](https://github.com/Tim-Hoekstra/Segmentor/releases) page. Each
platform gets a `.tar.gz` and a `.zip`:

| Platform | Archive | Binary inside | Status |
| --- | --- | --- | --- |
| Linux x86-64 | `segmentor-linux.{tar.gz,zip}` | `segmentor-linux` (static, no dependencies) | Stable |
| Windows x86-64 | `segmentor-beta-windows.{tar.gz,zip}` | `segmentor-beta-windows.exe` | **Beta** — built on CI, not yet tested |
| macOS Intel (x86-64) | `segmentor-beta-macos-x86_64.{tar.gz,zip}` | `segmentor-beta-macos-x86_64` | **Beta** — built on CI, not yet tested |
| macOS Apple Silicon (arm64) | `segmentor-beta-macos-arm64.{tar.gz,zip}` | `segmentor-beta-macos-arm64` | **Beta** — built on CI, not yet tested |

```sh
# Linux
curl -LO https://github.com/Tim-Hoekstra/Segmentor/releases/download/v0.1/segmentor-linux.tar.gz
tar -xzf segmentor-linux.tar.gz
./segmentor-linux --help
```

On Windows, unpack `segmentor-beta-windows.zip` and run
`segmentor-beta-windows.exe` from `cmd` or PowerShell. On macOS, pick the
archive for your Mac — `x86_64` for Intel, `arm64` for Apple Silicon
(`uname -m` tells you) — unpack it, and `chmod +x` the binary first
(Gatekeeper may ask you to confirm the unsigned binary in System Settings →
Privacy & Security).

The Windows and macOS builds are produced by the
[release workflow](.github/workflows/release.yml) and may have rough edges —
please open an issue if something does not work.

`SHA256SUMS.txt` on the release lists the checksums of every archive.

## Security

Found a vulnerability? Please report it privately:
[GitHub private vulnerability reporting](https://github.com/Tim-Hoekstra/Segmentor/security/advisories/new)
— see [SECURITY.md](SECURITY.md). Do not open a public issue for security
problems.

## Build from source

You need a Rust toolchain (1.70 or newer; install via
[rustup](https://rustup.rs/) if you do not have one):

```sh
git clone https://github.com/Tim-Hoekstra/Segmentor.git
cd Segmentor
cargo build --release
```

The binary is at `segmentor/target/release/segmentor`. Run the unit tests with:

```sh
cargo test
```

### Install to `/usr/local/bin` (or anywhere on your `PATH`)

```sh
sudo install -m 0755 target/release/segmentor /usr/local/bin/segmentor
# or, for the current user only:
install -Dm 0755 target/release/segmentor ~/.local/bin/segmentor
```

Then verify with `segmentor --help`.

## Usage

```
segmentor --hosts <hosts.txt> [--subnets <subnets.txt>] [options]
```

| Option | Description | Default |
| --- | --- | --- |
| `--hosts <FILE>` | **Required.** Targets to scan, one `ip:port` per line | — |
| `--subnets <FILE>` | CIDR list for range attribution. Without it, no range column is reported | — |
| `--csv <FILE>` | CSV report output path | `segmentor-report.csv` |
| `--json [FILE]` | Also write a JSON report | `segmentor-report.json` |
| `--timeout <DUR\|auto>` | First-attempt timeout (`1000ms`, `2s`, `1m`) or `auto` to calibrate from the median RTT | `auto` |
| `--max-timeout <DUR>` | Backoff cap: the longest the final retry waits | `2000ms` |
| `--concurrency <N>` | Max hosts scanned at once (1–50) | `50` |
| `--rate <N>` | Max connection attempts/sec per host (1–200) | `200` |
| `--retries <N>` | Re-probe no-response ports with an escalating timeout (0–10) | `3` |
| `--passes <N>` | Run the whole scan N times and report the union of reachable ports (1–20) | `1` |
| `--pass-delay <DUR>` | Wait between passes (`30s`, `2m`) to sample the network over time | `0` |
| `--safe` | In auto mode, subnets that couldn’t be calibrated fall back to the slowest measured subnet’s timeout instead of the global average | off |
| `--random` | Scan each host’s ports in random order | off |
| `--benchmark` | Sample RTT per subnet, print recommended timeouts, and exit | off |
| `--benchmark-samples <N>` | Max `ip:port` pairs to probe when calibrating | `600` |
| `--no-progress` | Disable the live progress/ETA line | auto |
| `-h`, `--help` | Show help | — |

A run prints a source-IP → subnet → host → open-ports report, writes a CSV with
the columns `source_ip,subnet,host,port` (the `subnet` column is omitted when no
subnet list was given), and optionally a JSON report with a summary block and
one entry per reachable host.

### `auto` timeouts and `--safe`

Calibration is automatic: with the default `--timeout auto`, Segmentor samples
up to 4 hosts per subnet (capped by `--benchmark-samples`, 600 by default)
before scanning, and gives each subnet its own fast first-attempt timeout and
backoff cap. `--benchmark` only prints that plan and exits without scanning.

A subnet is *conclusive* when at least 3 of its sampled probes answered. The
rest — a subnet with very few targets, or one where every probe was filtered —
cannot be calibrated, so they need a fallback:

- **Default:** the **global average** timeout, computed from every answered
  probe across all subnets.
- **`--safe`:** the **slowest conclusive subnet’s** timeout (the largest base
  and cap). Slower, but biased toward completeness: a genuinely slow subnet
  that could not be sampled keeps its open ports visible instead of timing out.

Subnets that calibrated themselves always use their own measured values; `--safe`
only changes the fallback for the unmeasurable ones. If no subnet is conclusive,
both modes use the same conservative defaults (base 500 ms, cap 2000 ms).

### Input files

**IP list (`--hosts`)** — one `ip:port` per line. IPv6 literals work too
(`[::1]:443` or `::1:443`). Blank lines and anything after `#` are ignored.
Malformed lines are skipped with a warning; the scan continues with the valid
ones.

```text
# hosts.txt
10.20.1.5:22
10.20.1.5:443
10.20.1.5:3306
10.20.2.20:80
```

**Subnet list (`--subnets`)** — CIDRs (newline-, comma-, or space-separated).
Bare addresses are treated as host routes (`/32` or `/128`). A host is
attributed to the first subnet that contains it; hosts in none are reported as
`unmatched`.

```text
# subnets.txt
10.20.0.0/24   # corporate users
10.20.1.0/24   # corporate servers
10.20.2.0/24   # DMZ
10.20.3.0/24   # management network
```

## Examples

The [`examples/`](examples/) directory contains a small, made-up dataset you can
use to try the syntax:

- `examples/hosts.txt` — example `ip:port` targets in RFC 1918 private ranges
- `examples/subnets.txt` — the matching subnet list, with comments
- `examples/top-ports.txt` — the top 100 TCP ports by nmap-services frequency

```sh
segmentor --hosts examples/hosts.txt --subnets examples/subnets.txt \
    --csv report.csv --json
```

Typical output (stderr shows calibration/progress, stdout the report):

```text
Source IP: 10.20.1.50
  Range: 10.20.1.0/24
    Host 10.20.1.5: 22, 443
    Host 10.20.1.6: 22

CSV report written to report.csv (7 row(s))
summary: 14 host(s) scanned, 3 reachable, 7 open port(s), 1.24s
```

Other useful invocations:

```sh
# Preview per-subnet timeouts without scanning
segmentor --hosts examples/hosts.txt --subnets examples/subnets.txt --benchmark

# Catch hosts that flap: 3 passes, 30 seconds apart, union of results
segmentor --hosts hosts.txt --passes 3 --pass-delay 30s

# Fixed timeouts on a slow link
segmentor --hosts hosts.txt --timeout 2s --max-timeout 5s --retries 2

# Gentler scan
segmentor --hosts hosts.txt --concurrency 10 --rate 25 --random
```

## How it works (briefly)

1. Targets are grouped per host so every requested port for a host is scanned
   in one task; host concurrency is bounded by `--concurrency`.
2. In `auto` mode, a balanced sample of target addresses is probed first to
   measure RTT per subnet. The median sets the fast first-attempt timeout
   (clamped 150–500 ms) and the slowest sample sets the backoff cap
   (clamped 2–5 s). Subnets without enough answered samples fall back to the
   global average, or to the slowest measured subnet with `--safe`.
3. Each port gets one initial attempt. Ports that answer (open or RST-closed)
   are settled immediately; only silent ports are retried up to `--retries`
   times with a timeout that grows toward `--max-timeout`.
4. Open ports are unioned across `--passes` and written to the reports.

## Legal / responsible use

Only scan hosts you own or have explicit written permission to test. An
unauthorised port scan may be illegal and can trigger IDS/IPS alarms. Keep
`--rate` and `--concurrency` modest on sensitive networks.

## License

MIT — see [LICENSE](LICENSE).

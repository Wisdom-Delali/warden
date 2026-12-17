# Warden: Windows network & privacy monitor

Warden shows **which programs and Windows services are talking to the network**, scores each connection
for risk with transparent local heuristics, lets you **block programs, services or destinations** with
Windows Firewall rules, and **exports anything it can't classify** as structured JSON for review
(by you, or by Claude Code).

Nothing leaves your machine. Warden makes no network calls of its own: no reputation APIs, no reverse
DNS lookups, and no CRL fetches during signature checks.

## Features

| Area | What it does |
|---|---|
| **Dashboard** | Active connections, programs online, high/medium risk, unclassified, telemetry, bytes up/down; top risks, running data-collecting services, top uploaders |
| **Connections** | Every socket and recent flow with program, PID, hosting services, hostname, endpoint, bytes, signature, risk score and the findings that produced it |
| **Apps** | Per-program roll-up (connections, destinations, bytes, worst risk) |
| **Services** | All Windows services, annotated where they are known data collectors (DiagTrack, WerSvc, InventorySvc, lfsvc…), with their live internet traffic |
| **Firewall Rules** | One-click block app / service / destination; custom rules (direction, action, protocol, program, service, addresses, ports); enable, disable or delete. Only rules in the `Warden` group are ever touched |
| **Review Export** | Snapshot export plus a continuous daily log of unclassified connections, de-duplicated and redacted, with a `CLAUDE.md` that tells Claude Code how to review them |

## How detection works

Each connection is evaluated by small, independent rules (`src/Warden.Core/Threats/ThreatEngine.cs`).
The score is the sum of their weights, capped at 100.

| Rule | Weight | Signal |
|---|---|---|
| `signature.invalid` | 50 | Tampered or untrusted Authenticode signature |
| `signature.unsigned` | 25 | No embedded or catalog signature |
| `path.suspicious` | 25 | Runs from Temp, Downloads, Public, the Recycle Bin, the Startup folder or the ProgramData root |
| `port.suspicious` | 30 | Backdoor/Tor/IRC/RDP-out ports (4444, 9050, 6667, 3389…) |
| `list.blocklist` | 70 | Destination on your blocklist |
| `traffic.upload` | 20 | Over 25 MB sent and at least 3× more sent than received (exfiltration shape) |
| `listen.exposed` | 30 | Unsigned program listening on all interfaces |
| `dns.none` | 10 | Raw-IP connection with no observed DNS lookup (browsers exempt: DoH) |
| `process.new` | 10 | Program first seen on the network in the last 24 h |
| `list.telemetry` | 5 | Known telemetry/analytics endpoint |

**Classification** (evaluated in this order): Blocklisted → Listening / Local → Suspicious (score ≥ 50)
→ Telemetry → Expected (allowlisted, or signed binary + resolved hostname + low score) → **Unclassified**.
Unclassified is the deliberate fallback: if the engine can't explain a connection, a human should look at it.

## Reviewing unclassified connections with Claude Code

1. Leave **auto-log** on (the default), or press **Export snapshot now** on the *Review Export* tab.
2. Files land in `%LOCALAPPDATA%\Warden\exports\` alongside a `CLAUDE.md` describing the schema and review procedure.
3. Run:
   ```powershell
   cd "$env:LOCALAPPDATA\Warden\exports"
   claude "Review the latest Warden export following CLAUDE.md"
   ```
4. Destinations you decide are fine go into `%LOCALAPPDATA%\Warden\lists\allowlist.txt`, or use **Trust destination** in the app.

Each entry contains the program name, redacted path, **SHA-256**, signature status and signer, hosted
services (with their known purpose), the destination host/IP/port, bytes, occurrences, and the findings.
Even redacted, an export is effectively a browsing history. Treat it accordingly.

## Custom lists

Put any of these in `%LOCALAPPDATA%\Warden\lists\` (plain domains, CIDRs or hosts-file format; restart to reload):

- `telemetry*.txt`: extra telemetry/tracking destinations
- `blocklist*.txt`: destinations you consider hostile (e.g. a threat feed you trust)
- `allowlist*.txt`: destinations you have reviewed and accept

## Building

Requires the .NET 8 SDK. The app targets Windows 10 1809+ / Windows 11 and must run as administrator.

```powershell
dotnet build Warden.sln -c Release
dotnet test tests/Warden.Core.Tests
dotnet publish src/Warden.App -c Release -r win-x64 --self-contained true -o publish
```

CI (`.github/workflows/build.yml`) runs the engine tests on Linux and builds, tests and publishes the
Windows app on `windows-latest`, uploading `Warden-win-x64` as an artifact.

## Architecture

```
Warden.Core      net8.0, platform-neutral, unit-tested
  Engine/        MonitorEngine (merges socket tables + ETW flows), MonitorService (loop), DnsMap, FlowTable
  Threats/       ThreatEngine + rules
  Firewall/      FirewallRuleSpec (validation), FirewallSafety (guard rails), IFirewallManager
  Export/        UnclassifiedExporter, Redactor, UnclassifiedAutoLogger
  Lists/         HostList, IpClassifier, KnownServices, embedded telemetry list
  Storage/       SafeFile (reparse-point-safe writes), SeenStore
Warden.Windows   Win32/ETW/COM implementations
  Native/        SocketTables (GetExtendedTcp/UdpTable), ServiceEnumerator, ProcessInfo, SignatureVerifier
  Etw/           EtwTrafficMonitor (kernel TCP/IP + DNS-Client providers)
  WindowsFirewallManager (INetFwPolicy2 COM), WindowsProcessResolver, FileHasher
Warden.App       WPF + MVVM (CommunityToolkit.Mvvm), manual composition root in App.xaml.cs
```

### Data sources

- **Socket tables** (`GetExtendedTcpTable`/`GetExtendedUdpTable`): which process owns which socket now, including listeners.
- **ETW kernel TCP/IP events**: per-flow byte counts, plus connections too short-lived for polling to catch. TraceEvent's `FixupData` replaces the unreliable header PID with the payload PID.
- **ETW `Microsoft-Windows-DNS-Client`, event 3008**: passive IP → hostname mapping.
- **Service Control Manager** (`EnumServicesStatusEx`): maps each service to its hosting PID, which is how `svchost.exe` traffic is attributed to services.
- **WinVerifyTrust**: embedded signatures, then Windows security catalogs (most OS binaries are catalog-signed; skipping this step would flag every `svchost.exe` as unsigned).

### Security decisions

- **Firewall via COM, never `netsh`/PowerShell**: there is no command line to inject into. Every field is validated (`FirewallRuleSpec.Validate`) before it reaches the OS.
- **Ownership fence**: Warden only lists, changes or deletes rules whose name starts with `Warden: ` *and* whose grouping is `Warden`.
- **Guard rails**: Warden refuses to one-click block `svchost.exe`, `lsass.exe` and other core binaries; it warns on LAN, CDN and core-networking-service blocks; and it rejects rules that would match everything.
- **Elevated writes into a user-writable folder**: `SafeFile` refuses junctions and symlinks, which blocks a non-admin process from redirecting Warden's admin-level writes (a classic local privilege escalation).
- **Bounded memory**: the flow table, DNS map and connection tracking are capped and pruned, so a connection flood can't exhaust RAM.
- **No outbound calls**: revocation checks are off and URL retrieval is cache-only during signature verification.

## Known limitations (read before trusting it)

- **The whole UI runs elevated.** That is acceptable for v1 but not the right end state. The proper design is a **Windows service** (LocalSystem) that owns ETW and the firewall, plus an **unprivileged UI** talking to it over a named pipe with an ACL restricted to the interactive user. That shrinks the attack surface (WPF, parsers, dialogs) running as admin. It is the top item on the roadmap.
- **Firewall rules are allow-by-default.** Windows' default outbound policy is *allow*, so Warden blocks only what you tell it to. A "default deny + prompt on new program" mode (what simplewall and Portmaster do) needs the WFP API and is a much bigger project.
- **Detection is heuristic.** Malware that is signed, lives in Program Files and talks to a normal-looking domain over 443 will score low. Warden makes activity *visible*; it is not an EDR or antivirus.
- **Per-service traffic in shared `svchost.exe` processes can't be split.** Every service in the process shows the combined traffic (flagged as `Shared`).
- **Only one kernel ETW session can exist per machine.** Starting Warden takes over the "NT Kernel Logger" session from other tools using it.
- **DNS-over-HTTPS hides hostnames.** Browsers using DoH show raw IPs.
- **IP blocks are weak against CDNs.** Block the program instead.

## Roadmap

1. Split into a privileged service and an unprivileged UI (named pipe, ACL'd).
2. Signed MSIX/MSI installer; sign the binaries.
3. A WFP-based "ask on first connection" mode.
4. Persistent history (SQLite) with per-app timelines.
5. Optional, opt-in hash lookups (VirusTotal) behind an explicit privacy toggle.

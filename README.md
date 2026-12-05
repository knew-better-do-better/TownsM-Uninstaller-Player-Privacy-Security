# TownsM Uninstaller — Player Privacy & Security Notice

**December 4, 2026 | Community-led, independent review**

> Players should never have to surrender the privacy or security of their personal computers to join a FiveM roleplay server.

## Why this project exists

No FiveM community should require players to install an **unverified third-party launcher** or advertise an anti-cheat integration that it cannot substantiate. Server owners should be transparent about what software is installed, what privileges it requires, what information it collects, where that information is sent, and how players can completely uninstall it.

In particular, claiming that a launcher includes **Easy Anti-Cheat (EAC)** when it does not would be misleading. In our static review of the supplied TownsM launcher archive, we found **no direct evidence of communication with EAC or integration with its SDK**. The dump references a separate `towns-ac.dll` and configuration file, but those components were not available for analysis. Consequently, the EAC claim remains unverified; this finding does not prove that no component of the complete product uses EAC.

This uninstaller is intended to help players who no longer trust the launcher remove its identifiable application files and prevent the removed launcher from being run again. It is not a FiveM ban-bypass tool, and it is not affiliated with Towns, FiveM, or Easy Anti-Cheat.

## Reported outbound network destinations

The supplied analysis information reports the following three remote IP addresses:

| IP address | Reported detection ratio | Reported ASN | Reported country | Network allocation |
|---|---:|---:|---|---|
| `162.159.36.2` | 0/92 | 13335 | — | Cloudflare |
| `23.220.103.166` | 0/92 | 20940 | US | Akamai |
| `23.220.103.172` | 0/92 | 20940 | US | Akamai |

The purpose of each individual connection and the actual data transferred are **not established** in the supplied evidence. The launcher implements outbound HTTP requests, JSON POST requests, and bearer-token authorization. A traced authentication method serializes and writes a request body to a server. Therefore, it has the technical capability to transmit information, including sensitive information that it obtains or receives. It also handles account-related authentication data.

The fact that an IP appears in an analysis report is **not proof of private-data exfiltration, malicious ownership, or a previously undisclosed data recipient**. These addresses fall within major infrastructure providers' published address allocations; shared CDN and proxy addresses may serve many different organizations. A detection ratio of 0/92 is the reported scanner result, not a guarantee of safety, and does not establish what application traffic contained.

**Transparency is the priority:** the publisher should identify the actual application hostnames, purposes, data categories, recipients, retention practices and verification evidence for users. Without a process-attributed network capture and verified data categories, the three destinations should be treated as leads for investigation rather than proven malicious servers.

## Reported process observations

The supplied report lists the following process and command-line observations. Account names have been normalized to `<USER>` for privacy.

```text
"C:\Users\<USER>\Desktop\TownsM.exe"
C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost
C:\Windows\System32\svchost.exe -k NetworkService -p
C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}
C:\Windows\system32\lsass.exe
C:\Windows\system32\services.exe
C:\Windows\system32\svchost.exe -k LocalService -s W32Time
C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p
C:\Windows\system32\svchost.exe -k UnistackSvcGroup
"C:\Users\<USER>\Desktop\TownsM.exe" -install
"C:\Users\<USER>\Desktop\TownsM.exe" /install
"C:\Users\<USER>\Desktop\TownsM.exe" /load
```

### Reported process tree

```text
6036 - "C:\Users\<USER>\Desktop\TownsM.exe"
660  - C:\Windows\system32\services.exe
  796  - C:\Windows\system32\svchost.exe -k DcomLaunch -p
  1732 - C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}
  5816 - C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}
  1060 - C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}
  5880 - C:\Windows\System32\svchost.exe -k NetworkService -p
  736  - C:\Windows\system32\svchost.exe -k LocalService -s W32Time
  1784 - C:\Windows\system32\svchost.exe -k UnistackSvcGroup
  2256 - C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost
  2412 - C:\Windows\system32\lsass.exe
  2728 - C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p
2904 - TownsM.exe
516  - "C:\Users\<USER>\Desktop\TownsM.exe" -install
7128 - "C:\Users\<USER>\Desktop\TownsM.exe" /install
908  - "C:\Users\<USER>\Desktop\TownsM.exe" /load
```

Process IDs are specific to the reported test session. The tree shows several ordinary Windows processes under `services.exe`, not established as direct children of TownsM. A process appearing in a sandbox report does not prove that the launcher created, injected into, or accessed its memory. In particular, the presence of LSASS is not proof of credential theft. The command-line variants are observations, not verification that each installer switch is supported.

**Do not terminate or delete Windows services, svchost.exe, DllHost.exe, lsass.exe, services.exe, or their files.**

## Behavior-analysis flags

The supplied Malware Behavior Catalog screenshot shows these category headings:

- Anti-behavioral analysis (OB0001)
- Anti-static analysis (OB0002)
- Collection (OB0003)
- Command and control (OB0004)
- Credential access (OB0005)
- Defense evasion (OB0006)
- Discovery (OB0007)
- Impact (OB0008)
- Exfiltration (OB0010)
- Persistence (OB0012)
- Privilege escalation (OB0013)
- File system (OC0001), process (OC0003), data (OC0004) and cryptography (OC0005)

Specific visible entries include:

| Reported behavior | Catalog ID |
|---|---|
| Hijack execution flow | F0015 |
| Process injection | E1055 |
| Create directory | C0046 |
| Delete file | C0047 |
| Delete directory | C0048 |
| Get file attributes | C0049 |
| Set file attributes | C0050 |
| Read file | C0051 |
| Write file | C0052 |
| Move file | C0063 |
| Generate pseudo-random sequence | C0021 |
| Use API for pseudo-random generation | C0021.003 |
| Encrypt data | C0027 |

These are reported behavior-classification entries, not independently confirmed attacks. Some headings are collapsed and do not show specific underlying events; their presence alone does not demonstrate credential access, command and control, or exfiltration. Installer-related file operations and cryptography can also have legitimate uses. The execution-flow hijacking, injection and persistence classifications deserve review of the original events, process attribution and call stacks before a conclusion is drawn.

## Reported filesystem and registry observations

The supplied file-access report includes these TownsM-related paths:

```text
%LOCALAPPDATA%\TownsM
%LOCALAPPDATA%\Microsoft\CLR_v4.0\UsageLogs\TownsM.exe.log
%USERPROFILE%\Desktop\TownsM.exe
%USERPROFILE%\Desktop\TownsM.INI
%USERPROFILE%\Desktop\TownsM.exe.config
%USERPROFILE%\Downloads\TownsM.exe
%USERPROFILE%\Downloads\TownsM.INI
%USERPROFILE%\Downloads\TownsM.exe.config
%USERPROFILE%\SystemResources\TownsM.exe.mun
C:\Windows\assembly\NativeImages_v4.0.30319_64\TownsM\
```

The static launcher dump independently identifies the default installation directory `%LOCALAPPDATA%\TownsM`, its internal `.ota` updater directory, references to installation staging data, and `TownsM.lnk`.

The supplied file report is headed **Files opened**. It does not demonstrate that every listed path was created or written by TownsM. It also contains many ordinary Windows and .NET runtime files, which must not be deleted. The registry report is headed **Registry keys opened**, and includes application-specific AppID, compatibility and Image File Execution Options lookups for TownsM.exe, alongside many standard Windows, .NET, cryptography and COM keys. Opening or looking up a registry key does not establish that it was modified or used for persistence.

## What this uninstaller removes

The utility performs an offline, targeted scan and allows the user to select specific removal candidates.

- **Primary installation:** `%LOCALAPPDATA%\TownsM`. Removing this directory includes its application files, installed client components, local settings and nested updater files, including hidden and dot-prefixed folders such as `.ota`.
- **Confirmed TownsM-specific candidate directories:** additional common application locations and matching staging directories are removable only when appropriate application markers are identified.
- **Launcher shortcuts:** exact `TownsM.lnk` files found in recognized Desktop and Start Menu locations.
- **Hidden files and folders within selected installations:** the utility scans these entries as part of the directory tree, includes them in the removal of the selected installation and reports examples before deletion.

A name-only match outside the confirmed installation directory is review-only. Symbolic links, junctions, and other reparse points are not followed. The user selects the displayed paths and explicitly confirms removal; permission errors and locked files are reported rather than bypassed.

### What must be checked separately

The reported standalone Desktop/Downloads installer copies and sidecar files, user-specific resource paths, .NET usage logs, Windows native-image caches, registry entries, downloaded components installed outside the searched locations, services, drivers and scheduled tasks are **not automatically removed by this version**. Some of these are Windows-managed records rather than private application data. If a known downloaded installer is no longer needed, review or remove it separately after preserving any necessary evidence. Do not delete shared system files or generic anti-cheat components.

This tool does not promise removal of every possible artifact or modification on a PC. It preserves system records and does not attempt to alter hardware identifiers, conceal execution history or bypass anti-cheat.

## How removal affects network communications

Closing the program ends its active connections, and removing the installed launcher prevents that copy from being started again. Removing the associated installation and its updater files also prevents those removed components from making future requests.

However, the supplied uninstaller **does not create firewall rules** or forcibly terminate other processes. It does not block the three reported IPs system-wide, revoke server-side sessions, or remove any information already transmitted to remote services. Other installed or running components could still make network requests.

Global IP blocking is not included because the reported addresses are part of shared infrastructure and a blanket block can disrupt unrelated websites and applications. If an immediate network safety concern exists, disconnect the affected machine from the network and preserve evidence. After cleanup, use a trusted security scan and process-specific network monitoring to verify that no unwanted application is still communicating.

## Usage

**Requires Windows and Python 3.10 or newer.** No third-party Python packages are needed.

1. Extract the package into a separate folder outside the TownsM installation.
2. If you believe the computer is compromised, preserve any evidence first. Run `Scan_TownsM.cmd` for a non-destructive inventory.
3. Close TownsM, the game and any updater.
4. Run `Uninstall_TownsM.cmd`.
5. Review the candidate list and select only the application folders or shortcuts you want removed.
6. Type `REMOVE TOWNSM` to confirm permanent deletion.
7. Run `Scan_TownsM.cmd` again to confirm the selected items are no longer present.

The optional local inventory report can be generated using:

```powershell
py -3 townsm_uninstaller.py --report scan.json
```

## Final recommendation

Players deserve transparency, an effective opt-out, a verifiable anti-cheat claim, and an uninstall process that does not leave unauthorized software running. Until the complete TownsM client, its anti-cheat module and its actual network traffic have been independently reviewed, avoid treating unverified security claims as a guarantee. The evidence supports a targeted security investigation, not a definitive claim that the launcher steals private information or is malware.

If you suspect data theft or unauthorized access, uninstalling is only one step. Preserve evidence, isolate the affected system if needed, scan the PC using trusted security software, and revoke sessions or change potentially exposed credentials from a clean device.

## Evidence and reference sources

- Supplied TownsM Ghidra archive: static launcher code, metadata and disassembly review.
- Supplied process list, process tree, IP/ASN observations and Malware Behavior Catalog screenshot: reported analysis results, not independently reproduced.
- Supplied file-access and registry-open reports: `message1.txt` and `message2.txt`; selected excerpts above are anonymized.
- [Cloudflare published IP ranges](https://www.cloudflare.com/ips/) — includes the range containing 162.159.36.2.
- [Cloudflare explanation of shared proxy IPs](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/) — explains why IP ownership alone does not establish a particular origin service.
- [ARIN network allocation for 23.192.0.0/11](https://whois.arin.net/rest/net/NET-23-192-0-0-1.html) — identifies the range containing both reported 23.220.103.x addresses as allocated to Akamai Technologies.

**Testing limitation:** Only the uninstaller's core filesystem logic was tested in disposable fixture directories. It has not been validated on a live Windows installation of TownsM. No live Towns server was contacted while preparing this README.

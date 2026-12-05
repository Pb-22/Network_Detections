# WinRM validation and capture provenance

The current Notice candidate was exercised on Zeek 9.0.0 and 9.0.1 with the same captured inputs and configuration. Each replay ran offline in a bounded container with networking disabled. Both versions produced the same decisions.

## Native Windows controls

Six original captures cover:

- Native WinRS with Kerberos, including a fresh session repeat.
- Native PowerShell remoting with Kerberos, including a fresh session repeat.
- Native WinRS with NTLM.
- Native PowerShell remoting with NTLM.

Independent TCP/HTTP reassembly found 80 requests and the four native layouts listed in the [main comparison](README.md#the-four-observed-native-windows-layouts). Each version observed all 80 HTTP requests and emitted zero Notices. The exact header names and their wire order remained unchanged during testing.

These controls establish the captured client and authentication combinations. Additional Windows builds, proxy paths and management products can be added as separate controls.

## External PcapHub captures

The [PcapHub WinRM tag](https://pcaphub.com/tags/winrm) listed three captures from `trypcaphub`. Sign in to PcapHub to download the originals. The source URLs and SHA-256 values below identify the exact files used for replay.

| Publisher capture | Packets | Independently framed `/wsman` requests | Notices per version |
| --- | ---: | ---: | ---: |
| [WinRM Lateral Movement with Post-Exploitation Reconnaissance](https://pcaphub.com/trypcaphub/winrm-lateral-movement-with-post-exploitation-reconnaissance) | 566 | 108 | 1 |
| [WinRM Remote Management Commands](https://pcaphub.com/trypcaphub/winrm-remote-management-commands) | 2,105 | 421 | 3 |
| [Nmap Service Scan Against Windows Server (RDP and WinRM Open)](https://pcaphub.com/trypcaphub/nmap-service-scan-against-windows-server-rdp-and-winrm-open) | 115 | 0 | 0 |

Both management captures declare `Python WinRM client` and use the same two Python layouts. The source pages describe Windows target servers. Their packet evidence expands the Python client comparison set.

The Nmap original contains zero packets on TCP/5985 or TCP/5986. An independent TShark port filter confirmed that census.

### Original capture hashes

Lateral movement / reconnaissance:

```text
5832568c9611a8af65e5440d1a15ede188b99b3259f39fda35aa4a85e4b0e430
```

Remote management:

```text
73c9598e413cb6441393ae17ebd7ec03faedef2f21b991dc33ff7751dafe542e
```

Nmap service scan:

```text
e9a7b58448f3a908c4a0b1d6c5f9308c1b9bdd4c67474d14d31378c63fe3125f
```

The originals remain with the publisher and in the private evidence archive. This directory publishes the comparison and provenance; the interactive preview uses a separate synthetic capture.

## Replay and parser checks

The replay used the current candidate and stock Zeek on each version. The candidate's standard HTTP observations matched stock output after randomized UID/FUID identities were excluded. The candidate emitted through `notice.log` and kept the custom WinRM log count at zero.

Independent framing found zero truncated packets, IPv4 fragments, TCP stream gaps, conflicting overlap bytes or HTTP boundary errors in the management streams. Recorded invalid TCP checksums were counted, and the offline Zeek commands consistently used `-C` while preserving the original files.

Zeek observed all 529 independently framed requests. Its HTTP rows include response status fields for 102 of 108 and 419 of 421 independently framed responses in the two management traces. Stock and candidate output had the same response visibility. The findings in this trial matched known request header layouts.

## Synthetic preview and focused controls

The [Try Zeek preview](https://try.zeek.org/#/tryzeek/saved/04fb550903664a8891cab98f6efdab8d) contains five synthetic connections using documentation addresses:

| Source | Case | Expected Notices |
| --- | --- | ---: |
| `192.0.2.10` | Native compatible layout | 0 |
| `192.0.2.11` | Python layout with `Microsoft WinRM Client` User-Agent | 1 |
| `192.0.2.12` | Unrecognized completed request and matching response | 1 |
| `192.0.2.13` | `/ordinary` on TCP/5985 | 0 |
| `192.0.2.14` | `/ordinary` on TCP/80 | 0 |

The focused suite has 13 cases on each tested version. It covers native quiet behavior, a change from native to Python headers within a connection, repeated findings and suppression, unrelated paths, header bounds, truncated unknown requests, response association, nested MIME and configured approved profiles. Seven assertion groups verify process success, finding counts, client evidence, analyst wording, MIME isolation and standard Notice output.

Current candidate source SHA-256:

```text
10f75c7fdf792511512cf1d8f4889e779ef1da4b972c58d126bd6fd4aaf78913
```

Public synthetic capture SHA-256:

```text
b328fa58ad18bd6a6ca8586b3af6aa1402c935fca630a21de2b716ec1e461cd0
```

The saved source, capture reference and Notice text matched the retained evidence. A browser Run produced the two expected findings.

## Sensor qualification

The next deployment checks are the intended engine's event/parser behavior, approved management tooling, and background CPU, memory, packet drops and log volume on the intended policy stack. The current evidence establishes offline trigger and quiet behavior for the controls above.

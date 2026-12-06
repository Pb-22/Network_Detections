# WinRM client header comparison

Header order separated the tested native Windows WinRM clients from the Python clients, including Python requests that advertised `Microsoft WinRM Client` as their User-Agent. The useful signal was the arrangement of the request headers.

The native WinRS and PowerShell controls produced 80 requests across four known layouts and stayed quiet. Two external WinRM captures contributed 529 requests from Python clients and produced one Notice per source/destination pair after suppression. Both Zeek 9.0.0 and 9.0.1 produced the same results.

## Suricata Ruby layout rule

The [Suricata rule and explanation](Suricata/README.md) identify the two captured Ruby compatible WinRM request layouts, including requests advertising `Microsoft WinRM Client`. The page contains the exact loadable rule, matching conditions and measured comparisons with existing endpoint, user agent and PSVersion rules. In the controlled Suricata 8.0.8 replay, it matched all 30 Ruby requests and stayed quiet on the 80 native Windows requests and the Ansible control.

## Start with the header layout

A common native Windows request in the controls used:

```text
Connection,Content-Type,User-Agent,Content-Length,Host
```

The Python requests in the external captures used:

```text
Host,User-Agent,Accept-Encoding,Accept,Connection,Content-Type,Content-Length
```

The differences give an analyst concrete evidence:

- The native layouts put `Host` last; the Python layouts put it first.
- The Python examples put `Accept-Encoding` and `Accept` immediately after `User-Agent`.
- Python puts `User-Agent` near the beginning. The native layouts place it after `Content-Type`, or after `Authorization` when that field is present.
- The Python authenticated layout appends `Authorization` after `Content-Length`. The native authenticated layouts place it between `Content-Type` and `User-Agent`.

These are ordinary HTTP fields. Their combination, spelling and wire order provide the client implementation pattern used by the matcher.

## A familiar User-Agent can accompany a different layout

The lab comparison included a Python WinRM client that declared `Microsoft WinRM Client`. Its surrounding headers retained the sequence observed in the Python clients. The [interactive preview](https://try.zeek.org/#/tryzeek/saved/04fb550903664a8891cab98f6efdab8d) includes this combination as a synthetic control.

The external PcapHub management captures declared `Python WinRM client` and used the same Python layout families already present in the catalog. The two sets of examples show why the header comparison is a main part of the detection: the declared client string and the observed request layout can be evaluated together.

Legitimate Ansible management in the lab also shared the Python layout. A finding gives the analyst a reason to identify the source's management role and initiating automation.

## The four observed native Windows layouts

The native comparison used six original captures: WinRS and PowerShell remoting, fresh session repeats, and Kerberos/NTLM controls. Every one of their 80 requests matched one of these layouts.

### A. Content-Length (50 requests)

```text
Connection,Content-Type,User-Agent,Content-Length,Host
```

### B. Content-Length with Authorization (27 requests)

```text
Connection,Content-Type,Authorization,User-Agent,Content-Length,Host
```

### C. Chunked (2 requests)

```text
Connection,Transfer-Encoding,Content-Type,User-Agent,Host
```

### D. Chunked with Authorization (1 request)

```text
Connection,Transfer-Encoding,Content-Type,Authorization,User-Agent,Host
```

C and D occurred in the PowerShell controls. The exact sequences above are the captured native client baselines used by the matcher. The [reference map](REFERENCES.md) relates their fields to Microsoft's protocol and HTTP API documentation.

## The Python layouts in the external captures

The two PcapHub management captures contained these arrangements.

### Base Python layout: 399 requests

```text
Host,User-Agent,Accept-Encoding,Accept,Connection,Content-Type,Content-Length
```

### Python layout with Authorization: 130 requests

```text
Host,User-Agent,Accept-Encoding,Accept,Connection,Content-Type,Content-Length,Authorization
```

The broader lab catalog includes additional Python request phases. For example, the tested encrypted pypsrp client also used versions of this sequence with `Content-Length` immediately after `Connection`. The catalog keeps those observed variants separate.

## Current Notice preview

Open the [saved Try Zeek example](https://try.zeek.org/#/tryzeek/saved/04fb550903664a8891cab98f6efdab8d), leave Zeek 9.0.0 selected, and click **Run**. The synthetic PCAP is already attached. Open the **notice** output tab to inspect the two findings. `DEMO-NOTES.zeek` identifies each positive and quiet control.

The current standalone preview observes HTTP requests to `/wsman` on TCP/5985. Known native layouts stay quiet. Recognized alternative layouts raise `WinRMVisibility::Unusual_Client`; an unrecognized layout requires a completed request and its matching final HTTP response.

A Python finding reads:

```text
WinRM access using a Python-style HTTP client
```

Its details show the observed header order and User-Agent, then direct the analyst to check approved Python automation such as Ansible and ask the source host owner to identify the initiating script. The internal fingerprint key stays in the matcher.

Findings use the standard `notice.log` stream. The preview creates one candidate Notice per connection, and the Notice framework suppresses repeated source/destination/port findings for one hour. `quiet_profiles` selects approved catalog labels. Header collection and tracked connection counts have explicit bounds.

## Replay results

These are results from the current Notice candidate on both tested Zeek versions.

| Capture group | WinRM endpoint requests | Notices per version |
| --- | ---: | ---: |
| Six native WinRS/PowerShell controls | 80 | 0 |
| PcapHub lateral movement / reconnaissance | 108 | 1 |
| PcapHub remote management commands | 421 | 3 |
| PcapHub Nmap service scan | 0 | 0 |

The remote management capture contacts three destinations, producing three findings after suppression. The Nmap file contains zero packets on TCP/5985 or TCP/5986 and exercises the quiet path for traffic outside the detector scope.

The [validation guide](VALIDATION.md) records the source captures, replay method, integrity checks and expected outcomes. The public preview is an offline validated review candidate. Sensor adoption starts with engine compatibility, a baseline of expected management tools and background resource measurements on the intended policy stack.

## Investigating a finding

1. Identify the source's management role and the destination it accessed.
2. Compare the observed client family and User-Agent with the automation expected from that source.
3. Ask the source host owner to identify the initiating process, script or management job.
4. Pivot by the Notice UID into `http.log` and related connection records to review timing, responses and repeated access.

Approved automation and security testing are useful competing explanations. Source role, account context and surrounding activity guide escalation.

## Documentation and evidence

- [Validation and capture provenance](VALIDATION.md)
- [Microsoft and HTTP reference map](REFERENCES.md)
- [Interactive Notice preview](https://try.zeek.org/#/tryzeek/saved/04fb550903664a8891cab98f6efdab8d)

# WinRM client header comparison

Header order separated the tested native Windows WinRM clients from the Python clients, including Python requests that advertised `Microsoft WinRM Client` as their User-Agent. The useful signal was the arrangement of the request headers.

The native WinRS and PowerShell controls produced 80 requests across four known layouts and stayed quiet. Two external WinRM captures contributed 529 requests from Python clients and produced one Notice per source/destination pair after suppression. Both Zeek 9.0.0 and 9.0.1 produced the same results.

## Suricata rules

The [Suricata rule and explanation](Suricata/README.md) identify the two captured Ruby compatible WinRM request layouts, including requests advertising `Microsoft WinRM Client`. The page contains the exact loadable rule, matching conditions and measured comparisons with existing endpoint, user agent and PSVersion rules. In the controlled Suricata 8.0.8 replay, it matched all 30 Ruby requests and stayed quiet on the 80 native Windows requests and the Ansible control.

The [Metasploit Rex rule and explanation](Suricata/Rex/README.md) cover the separate Rex HTTP layout, including the configured benign Python matching control and its interpretation. The rule and its wrapped HTML guide are available in that directory.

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

## Suricata coverage and the Ruby layout rule

The Zeek detector compares several client layouts and adds the observed header order, user agent and triage context to a Notice. The Suricata rule below provides a focused signature for the captured Ruby layout. The two serve different uses: Zeek supplies the broader client comparison, while Suricata exposes one specific profile as a directly loadable rule.

### Existing Suricata coverage

We reviewed the complete predicates of seven WinRM rules in EveBox and replayed the exact revisions against the retained client captures on Suricata 8.0.8.

| Existing rule | What it selects | Boundary for this client comparison |
| --- | --- | --- |
| [ET 2026849, rev 4](https://rules.evebox.org/pub/et/open/2026849) | A client POST with a URI starting `/wsman?` | The tested native PowerShell requests have that query form; the Ruby requests use bare `/wsman`. |
| [ET 2026850, rev 5](https://rules.evebox.org/pub/et/open/2026850) | The exact user agent `Microsoft WinRM Client` | Native Windows, Ruby, Rex and `evil-winrm-py` all advertised that string in the comparison. |
| [PAW 3321493, rev 1](https://rules.evebox.org/pub/pawpatrules/3321493) | An encrypted multipart wrapper marker on a WinRM request | The marker occurs in native and alternative client requests. |
| [PAW 3321494, rev 1](https://rules.evebox.org/pub/pawpatrules/3321494) | The declared Kerberos encrypted message wrapper | It describes message wrapping rather than a distinct client layout. |
| [PAW 3321495, rev 1](https://rules.evebox.org/pub/pawpatrules/3321495) | The declared SPNEGO encrypted message wrapper | The message calls this NTLM, but SPNEGO can select Kerberos or NTLM. |
| [PAW 3321496, rev 1](https://rules.evebox.org/pub/pawpatrules/3321496) | An encrypted WinRM request whose agent excludes `Microsoft WinRM Client` | It excludes the tested Ruby requests and matches the legitimate Ansible control. |
| [PAW 3321497, rev 1](https://rules.evebox.org/pub/pawpatrules/3321497) | An encrypted WinRM request whose URI lacks `?PSVersion` | Native WinRS also uses bare `/wsman`, so this condition includes ordinary native management. |

The five PAW rules share HTTP/1.1, a client POST, `/wsman` in the URI, destination port 80 or 5985, and a particular encrypted multipart header marker. Their actual evidence is the request and its declared wrapper. Successful authentication requires additional acceptance evidence from the exchange.

We also checked adjacent coverage. [ET 2033712, rev 1](https://rules.evebox.org/pub/et/open/2033712) includes the `Python PSRP Client` agent, but requires an Exchange autodiscover request on port 443 or 444. That is a different scope from ordinary `/wsman` management.

### The measured gap

The table below gives unsuppressed Suricata alert records from the same controlled captures, replayed on 6 December 2026. These counts are separate from the Zeek Notices and their suppression policy above.

| Signature | Ruby: 30 requests | Native WinRS: 30 requests | Native PowerShell: 50 requests | Ansible: 11 requests |
| --- | ---: | ---: | ---: | ---: |
| 2026849, rev 4 | 0 | 0 | 50 | 0 |
| 2026850, rev 5 | 30 | 30 | 50 | 0 |
| 3321496, rev 1 | 0 | 0 | 0 | 8 |
| 3321497, rev 1 | 26 | 24 | 0 | 8 |
| **9955012, rev 3: Ruby header layout** | **30** | **0** | **0** | **0** |

The Ruby row is labeled with its current public SID. The original comparison used local SID 1000211 revision 3; feed admission preserves its matching options and revision, with current focused replay recorded separately.

The existing agent conditions either include native Windows alongside Ruby or exclude Ruby alongside native Windows. The condition requiring absence of PSVersion observes wrapped Ruby traffic, but also wrapped native WinRS traffic. The new rule adds a distinction based on the complete captured header arrangement.

Both Ruby layouts begin with `User-Agent`, permit `Authorization` immediately afterward, then place `Content-Type`, `Accept`, `Date`, `Content-Length` and `Host` in that order. The rule leaves values opaque within those header lines, so a Microsoft user agent does not hide the surrounding Ruby compatible layout.

### The Suricata rule

[Download the exact loadable rule](Suricata/ruby-winrm.rules). SID 9955012, revision 3. This hunting profile is distributed in [pb-22/open](../feed/) disabled by default, alongside the disabled Rex profile. It replaces local SID 1000211; do not co-load both generations. See [selection and replay instructions](Suricata/README.md#default-selection).

```suricata
# alert http any any -> $HOME_NET any (msg:"HUNTING: WinRM request with Ruby compatible HTTP header layout"; flow:established,to_server; http.method; content:"POST"; bsize:4; http.uri; content:"/wsman"; startswith; nocase; pcre:"/^(?:\?|\z)/R"; http.header_names; content:"|0d 0a|Accept|0d 0a|Date|0d 0a|Content-Length|0d 0a|Host|0d 0a 0d 0a|"; endswith; fast_pattern; pcre:"/\A\r\nUser-Agent\r\n(?:Authorization\r\n)?Content-Type\r\nAccept\r\nDate\r\nContent-Length\r\nHost\r\n\r\n\z/"; http.header.raw; pcre:"/\AUser-Agent:[^\r\n]*\r\n(?:Authorization:[^\r\n]*\r\n)?(?:[^\r\n]+\r\n){5}\r\n\z/"; reference:url,docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-names; classtype:misc-activity; sid:9955012; rev:3; metadata:created_at 2026_12_06, updated_at 2026_12_06, deployment Internal, mitre_tactic_id TA0008, mitre_technique_id T1021_006;)
```

The method must be exactly POST, and the normalized URI must be `/wsman`, with an optional query. The suffix of header names containing `Accept`, `Date`, `Content-Length` and `Host` supplies a 40 byte fast pattern. An anchored expression checks the complete sequence. A raw header check then enforces the six or seven physical header lines and the final blank line. This closes the cases involving duplicate fields and incomplete headers that the parser's projected header names alone can admit.

The accepted rule matched all 30 requests in the two original Ruby captures. It stayed quiet in the other 13 captures, covering 80 native Windows requests, pywinrm, pypsrp, Ansible, `evil-winrm-py` and Rex. A further 35 constructed cases produced 17 alerts across 16 positive cases and zero alerts in 19 negative cases. Single mode and autofp with two detection workers agreed. The [detailed rule guide](Suricata/README.md) explains the conditions, and the [validation summary](Suricata/validation.json) binds the results to the exact rule.

### Part 2 scope and remaining work

The Ruby rule is the first completed Suricata contribution. Part 2 also includes the Rex request profile and an assessment of readable WinRM command responses. The Ruby results above establish the scope of that rule; they do not conclude the remaining work.

The existing signatures already supply URI, declared user agent and encrypted wrapper observations. Each additional rule needs a useful distinction and its own control results. Avoiding duplicate broad predicates is a selection criterion, rather than a conclusion that no more Suricata rules are worthwhile.

The Rex assessment now has its own controlled rule results. Its separate header layout rule matched all 25 requests in the three Rex captures and stayed quiet across the other 12 captures, including the 80 native Windows requests and the Ansible control. Its 35 constructed boundary cases also passed in single mode and autofp with two detection workers.

A configured benign Python `http.client` request also reproduced the Rex compatible layout with four headers and produced one profile alert. That exchange used an inert local HTTP fixture rather than a WinRM command or authentication exchange. This matching control establishes an important limit: the rule observes a compatible request arrangement, not a unique Rex process identity or maliciousness. The readable response assessment below remains the next Part 2 item.

Readable command responses form a separate assessment. When a client seals SOAP or PSRP, the outer headers remain visible while the command content is opaque. A rule for readable responses needs visible message evidence and appropriate controls. That assessment will determine whether another useful signature is supported.

Part 2 concludes after these remaining candidates have a supported outcome: a tested rule, existing coverage that serves the goal, or a documented reason to leave a candidate outside the rule set. Legitimate automation remains part of the controls throughout.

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

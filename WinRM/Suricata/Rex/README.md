# Metasploit Rex WinRM

Metasploit uses the Rex HTTP client in its WinRM transport.[^rex] This rule selects POST requests to `/wsman` whose header names follow either of the two captured Rex compatible arrangements. It recognizes that arrangement even when the request advertises `Microsoft WinRM Client`.

A benign Python HTTP client also reproduced the arrangement with four headers and matched. The useful evidence is a compatible request layout, rather than a unique Rex process identity or an attack verdict.

Message: HUNTING: WinRM request with Rex compatible HTTP header layout<br>
SID: 9955011, revision 1<br>
Default selection: disabled<br>
Tested engine: Suricata 8.0.8<br>
Direction: established HTTP request to maintained `$HOME_NET`, any HTTP port<br>
Context: Windows Remote Management, T1021.006, TA0008.[^attack]

## Signature

[Loadable rule](rex-winrm.rules) · [Wrapped HTML guide](rex-winrm.html)

```suricata
# alert http any any -> $HOME_NET any (msg:"HUNTING: WinRM request with Rex compatible HTTP header layout"; flow:established,to_server; http.method; content:"POST"; bsize:4; http.uri; content:"/wsman"; startswith; nocase; pcre:"/^(?:\?|\z)/R"; http.header_names; content:"|0d 0a|Content-Type|0d 0a|Content-Length|0d 0a 0d 0a|"; endswith; fast_pattern; pcre:"/\A\r\nHost\r\nUser-Agent\r\n(?:Authorization\r\n)?Content-Type\r\nContent-Length\r\n\r\n\z/"; http.header.raw; pcre:"/\AHost:[^\r\n]*\r\nUser-Agent:[^\r\n]*\r\n(?:Authorization:[^\r\n]*\r\n)?(?:[^\r\n]+\r\n){2}\r\n\z/"; reference:url,docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-names; classtype:misc-activity; sid:9955011; rev:1; metadata:created_at 2026_12_07, updated_at 2026_12_07, deployment Internal, mitre_tactic_id TA0008, mitre_technique_id T1021_006;)
```

## Rule selection

SID 9955011 is distributed as a commented rule and stays disabled by default. To select it through suricata-update, add this SID to your existing enable.conf:

```text
9955011
```

Then update without requesting a sensor reload:

```sh
suricata-update --enable-conf /etc/suricata/enable.conf --no-reload
```

For a standalone or Bench test, remove the leading comment marker from a local copy of the definition. The remaining rule bytes and its SID stay the same.

## Matching conditions

The two captured header-name sequences are:

```text
Host,User-Agent,Content-Type,Content-Length
Host,User-Agent,Authorization,Content-Type,Content-Length
```

1. `http.method` and `bsize:4` require exactly POST.
2. The normalized URI begins `/wsman`, ignoring path case. The relative expression starts immediately after that literal and admits only the end or a query delimiter. `/wsmanx` and subscription subpaths stay outside the scope.
3. A 34 byte header-name suffix containing Content-Type and Content-Length is the selected fast pattern. The anchored name expression checks the complete four or five field arrangement and exact name casing.[^headers]
4. The raw header grammar requires Host, User-Agent, one optional Authorization line, exactly two further nonempty header lines and the final blank line. The projected-name check supplies their Content-Type/Content-Length identities and order. The raw check rejects duplicate fields and incomplete headers that a normalized name buffer can otherwise admit.[^raw]

All conditions use the same HTTP transaction. Values remain opaque within each header line. There is no authentication decoding, command-body inspection, custom flow state or suppression threshold. A complete matching header can alert while the body is short.

## Results against existing coverage

The original-capture tests contain 25 requests across three Rex cases: 11, 10 and 4 requests. Five have Authorization in the captured name sequence and twenty do not. With the rule explicitly selected, it matched all 25 requests and stayed quiet across the other 12 captures, including 80 native Windows requests, Ansible, pywinrm, pypsrp, `evil-winrm-py` and the Ruby controls. Single mode and autofp with two detection workers agree.

| Signature | Rex: 25 requests | Native WinRS: 30 requests | Native PowerShell: 50 requests | Ansible: 11 requests |
| --- | ---: | ---: | ---: | ---: |
| ET 2026849 rev 4, query-bearing endpoint | 0 | 0 | 50 | 0 |
| ET 2026850 rev 5, Microsoft agent | 25 | 30 | 50 | 0 |
| PAW 3321496 rev 1, non-Microsoft agent | 0 | 0 | 0 | 8 |
| PAW 3321497 rev 1, encrypted wrapper without PSVersion | 17 | 24 | 0 | 8 |
| **9955011 rev 1, Rex compatible layout** | **25** | **0** | **0** | **0** |

These are unsuppressed Suricata alert records from the selected controlled captures and the retained vendor revisions. The comparison shows added discrimination for these request layouts. It does not measure local prevalence or maliciousness. The Ruby rule retains its separate 30 matching requests when co-loaded; all seven existing vendor rules also retain their recorded per-SID counts.

The 35 constructed cases contain 51 requests and 425 full captured frames. The 14 positive cases produce 18 alerts; the 21 negative cases produce zero. They cover both arrangements, changed values, URI normalization, HTTP/1.0 and 1.1, ports 80/5985/8888, segmentation, pipelining, duplicate fields, extra or reordered fields, wrong endpoints, split predicates, body decoys and partial messages. A complete header with a short body alerts; an incomplete header stays quiet. [Validation results](validation.json) record the original-client and constructed cases, their capture hashes and actual counts.

## The benign matching control

An actual Python standard library `http.client` request sent to an inert local `/wsman` fixture server produced Host, User-Agent, Content-Type and Content-Length in exactly this order. It produced one profile alert with a different, benign user agent. We explicitly supplied the user agent, content type and body length, and disabled automatic Accept-Encoding. The library added Host and serialized the request. This demonstrates that a configured benign producer can reproduce the layout; it does not describe every default standard library request. The exchange used an inert HTTP fixture rather than a WinRM operation or authentication exchange.

The actual loopback capture also produced one profile alert after checksum normalization, with full checksum verification. The original and derived capture hashes are recorded in [validation](validation.json). Application bytes, addresses, timing and lengths remained unchanged; the derivative changes only checksum fields and explicitly recorded PCAP capture metadata.

This matching benign producer is part of the result. A finding calls for identifying the initiating process, management purpose and authorization. Source/destination context, authentication evidence and host activity establish whether the access is expected.

## Coverage and inspection cost

The rule requires visible HTTP request headers. It can observe headers around a sealed WinRM body, while ordinary TLS requires a decrypted or post-termination inspection point. Header folding, added fields, different name casing or another serialization order changes this exact fingerprint. HTTP recognition remains a prerequisite on nonstandard ports.

Engine analysis identifies application-transaction inspection and the 34 byte header-name fast pattern. The validators are anchored; the raw grammar consumes a fixed number of lines. An 11 request profiling smoke produced 11 checks and matches. The native control had no attributed rule row. The Ansible nonmatch profile emitted an invalid matches:-9 counter in Suricata 8.0.8, so it has no cost score. Representative performance and local benign prevalence require their own measurements.

## Replay

Start with [the Rex layout positive capture](../../pcap/rex-layout-positive.pcap). It contains one complete constructed request. The distributed disabled rule produces zero alerts; an explicitly enabled copy produces one.

| Capture | Default | Explicitly enabled |
| --- | ---: | ---: |
| [Rex layout positive](../../pcap/rex-layout-positive.pcap) | 0 | 1 |
| [Extra header control](../../pcap/rex-layout-negative-extra-header.pcap) | 0 | 0 |
| [Configured benign Python client](../../pcap/rex-layout-benign-python.pcap) | 0 | 1 |

From this directory, the constructed positive can be replayed with the selected standalone copy:

```sh
mkdir -p replay
suricata -c /etc/suricata/suricata.yaml -S rex-winrm.rules -r ../../pcap/rex-layout-positive.pcap -l replay --runmode single --set vars.address-groups.HOME_NET=198.51.100.20
```

The actual benign client capture uses loopback 127.0.0.1 instead of the constructed server 198.51.100.20. [Capture provenance and hashes](../../pcap/cases.json) distinguish that checksum-only derivative from the constructed controls. The original authentication sessions remain private.

## References

[^headers]: [Suricata 8.0.8: http.header_names](https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-names), names, order and delimiters.
[^raw]: [Suricata 8.0.8: http.header.raw](https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-raw), raw request headers.
[^attack]: [MITRE ATT&CK v20: Windows Remote Management](https://attack.mitre.org/versions/v20/techniques/T1021/006/), protocol and lateral-movement context.

[^rex]: [Metasploit Rex WinRM transport](https://github.com/rapid7/metasploit-framework/blob/master/lib/net/winrm/rex_http_transport.rb), the transport adapter using `Rex::Proto::Http::Client`.

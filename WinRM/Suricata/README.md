# WinRM requests with a Ruby compatible HTTP header layout

This rule identifies HTTP POST requests to `/wsman` whose header names follow either of two Ruby compatible layouts observed in the client comparison. It uses the order, spelling and placement of the headers, including `Date`, to distinguish these requests from the tested native Windows and python clients. It also recognizes the tested Ruby requests when they advertise `Microsoft WinRM Client`.

## Rule

[Download the loadable signature](ruby-winrm.rules).

SID: **9955012**, revision **3**. Tested engine: **Suricata 8.0.8**. Classification: `misc-activity`.

```suricata
# alert http any any -> $HOME_NET any (msg:"HUNTING: WinRM request with Ruby compatible HTTP header layout"; flow:established,to_server; http.method; content:"POST"; bsize:4; http.uri; content:"/wsman"; startswith; nocase; pcre:"/^(?:\?|\z)/R"; http.header_names; content:"|0d 0a|Accept|0d 0a|Date|0d 0a|Content-Length|0d 0a|Host|0d 0a 0d 0a|"; endswith; fast_pattern; pcre:"/\A\r\nUser-Agent\r\n(?:Authorization\r\n)?Content-Type\r\nAccept\r\nDate\r\nContent-Length\r\nHost\r\n\r\n\z/"; http.header.raw; pcre:"/\AUser-Agent:[^\r\n]*\r\n(?:Authorization:[^\r\n]*\r\n)?(?:[^\r\n]+\r\n){5}\r\n\z/"; reference:url,docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-names; classtype:misc-activity; sid:9955012; rev:3; metadata:created_at 2026_12_06, updated_at 2026_12_06, deployment Internal, mitre_tactic_id TA0008, mitre_technique_id T1021_006;)
```

## Default selection

SID 9955012 is included in the [pb-22/open feed](../../feed/) as a commented definition, disabled by default. It replaces local SID 1000211; do not co-load both generations. To select this hunting profile, add `9955012` to your existing enable.conf, then run `suricata-update --enable-conf /etc/suricata/enable.conf --no-reload`. Test the resulting ruleset before deployment.

The [public positive and extra-header control](../pcap/README.md) are constructed, inert requests without Authorization. Default loading is quiet; explicit selection produces one positive alert and zero on the extra-header control.

## The observed layouts

Without an Authorization header:

```text
User-Agent,Content-Type,Accept,Date,Content-Length,Host
```

With Authorization immediately after User-Agent:

```text
User-Agent,Authorization,Content-Type,Accept,Date,Content-Length,Host
```

The native controls begin with `Connection`. The python layouts begin with `Host` and include their own arrangements of `Accept-Encoding`, `Accept` and `Connection`. The broader comparison is in the [WinRM guide](../README.md).

## The gap in existing rules

The existing rules supply endpoint, user agent and message-wrapping observations. This signature adds a specific client layout that remains visible when the declared user agent matches the native Microsoft string.

The following are actual alert counts from the same controlled captures, replayed on 6 December 2026 using the listed revisions. The Ruby row uses its current public SID; those historical executions used the matching-equivalent local SID 1000211 revision 3. Each column represents the complete named capture group; these are unsuppressed transaction alerts.

| Signature | Ruby: 30 requests | Native WinRS: 30 requests | Native PowerShell: 50 requests | Ansible: 11 requests |
| --- | ---: | ---: | ---: | ---: |
| [2026849 rev 4: URI starts /wsman?](https://rules.evebox.org/pub/et/open/2026849) | 0 | 0 | 50 | 0 |
| [2026850 rev 5: exact Microsoft user agent](https://rules.evebox.org/pub/et/open/2026850) | 30 | 30 | 50 | 0 |
| [3321496 rev 1: agent excludes Microsoft WinRM Client](https://rules.evebox.org/pub/pawpatrules/3321496) | 0 | 0 | 0 | 8 |
| [3321497 rev 1: encrypted wrapper without ?PSVersion](https://rules.evebox.org/pub/pawpatrules/3321497) | 26 | 24 | 0 | 8 |
| **9955012 rev 3: Ruby compatible header layout** | **30** | **0** | **0** | **0** |

- The exact-agent rule 2026850 observes both native Windows and Ruby requests because both advertise the same string.
- The unusual-agent rule 3321496 excludes that Microsoft string, so it stays quiet on the tested Ruby requests while alerting on the Ansible control.
- The missing-PSVersion rule 3321497 observes wrapped Ruby requests, but also wrapped native WinRS requests that use bare `/wsman`.
- This rule matches both observed Ruby arrangements, including their Authorization states, while keeping these native and Ansible controls quiet.

This is a measured improvement for distinguishing the captured Ruby layout. The existing signatures retain their broader informational uses. Legitimate Ruby automation can use the same layout, and other implementations can reproduce it.

## How the signature works

1. `flow:established,to_server` selects an established HTTP client request to the maintained `$HOME_NET`; the rule permits internal initiating hosts and uses no custom asset variable.
2. `http.method` plus `bsize:4` requires exactly `POST`.
3. The normalized URI starts with `/wsman`, ignoring path case. The relative expression requires the next byte to be `?` or the URI to end, so `/wsmanx` and subscription subpaths stay outside the scope.
4. `http.header_names` supplies the ordered header names. The 40 byte `Accept`, `Date`, `Content-Length`, `Host` suffix is the selected fast pattern. An anchored expression checks the complete sequence with one optional Authorization header.[^headers]
5. The raw header check requires the User-Agent line, one optional Authorization line, five further nonempty header lines and the final blank line. It rejects duplicate fields that the parsed name buffer can merge, and a partial header exposed at EOF.[^raw]

The method, URI and header buffers belong to the same HTTP transaction. Header values are opaque within their lines; the rule performs no authentication decoding or command-body parsing. A complete matching header can therefore alert even when the body is short.

## Validation

The accepted rule matched all 30 requests in two original Ruby client captures. It stayed quiet in the other 13 captures, covering 80 native Windows requests, pywinrm, pypsrp, Ansible, evil-winrm-py and Rex. The Rex requests have a different layout and belong to a separate client profile.

A further 35 constructed cases exercised both header arrangements, changed values, URI normalization, HTTP/1.0 and 1.1, ports 80, 5985 and 8888, segmentation, pipelining, duplicate fields, extra or reordered headers, body-only decoys and cross-request predicate splits. The 16 positive cases produced 17 alerts and all 19 negative cases stayed quiet. Single mode and autofp with two detection workers agreed.

The exact rule also passed when co-loaded with the seven reviewed existing WinRM rules. Their per-SID counts remained unchanged. [The validation summary](validation.json) binds these results to the rule digest and separates original-client and constructed evidence. The original authentication captures remain private.

The feed-admission checks replayed the current public identity separately: C3 and R3 produced 15 Ruby alerts each, while the D1B native and A1 Ansible controls produced zero. The compact constructed positive produced one alert and the extra-header control zero in both single and autofp modes after selection; both stayed quiet by default. The original 115-execution campaign retains its original rule digest in validation.json. SID and disabled-comment equivalence, rather than a claimed new full campaign, links that historical evidence to the current rule.

For a standalone or Bench test, remove the leading comment marker from a local copy. The remaining bytes, SID and revision stay the same. Include 198.51.100.20 in replay HOME_NET for the constructed fixtures.

## Investigating an alert

Identify the source process, its Ruby/WinRM libraries and the management operation. Compare the activity with approved automation, then review destination authentication and process evidence. The header arrangement supports a client-profile observation; the surrounding investigation establishes authorization and impact. ATT&CK T1021.006 supplies the Windows Remote Management context.[^attack]

## Coverage and inspection cost

The signature uses visible HTTP request headers, including message headers around an encrypted WinRM body. Ordinary TLS requires a decrypted or post-termination inspection point. Added fields, header folding, changed header-name casing or a different serialization order fall outside this exact layout. There is no embedded suppression threshold.

Engine analysis selected the 40 byte header-name suffix for MPM and application-transaction inspection. The validators are anchored, and the raw check consumes a fixed number of lines. Representative fleet cost and local prevalence are separate from the controlled replay results.

## Related rule

[Metasploit Rex WinRM](Rex/README.md) documents the separate Rex HTTP layout. The Ruby and Rex signatures use different header arrangements and keep their own validation results.

## References

[^headers]: [Suricata 8.0.8: http.header_names](https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-names), ordered-field matching and buffer delimiters.
[^raw]: [Suricata 8.0.8: http.header.raw](https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html#http-header-raw), raw request-header inspection.
[^attack]: [MITRE ATT&CK v20: Windows Remote Management](https://attack.mitre.org/versions/v20/techniques/T1021/006/), protocol and lateral-movement context.

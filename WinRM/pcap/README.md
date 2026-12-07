# WinRM Rule Captures

Start with [the Rex layout positive](rex-layout-positive.pcap). It contains one complete constructed request with the target header arrangement. The distributed rule is disabled by default, so direct loading produces zero alerts; an explicitly enabled copy produces one.

| Capture | Origin | Default alerts | Explicitly enabled alerts |
| --- | --- | ---: | ---: |
| [Rex layout positive](rex-layout-positive.pcap) | Constructed request, Authorization absent | 0 | 1 |
| [Extra header control](rex-layout-negative-extra-header.pcap) | Constructed request with an extra Date field | 0 | 0 |
| [Benign Python layout](rex-layout-benign-python.pcap) | Actual configured Python HTTP client to an inert loopback server, checksum corrected derivative | 0 | 1 |

The constructed server is 198.51.100.20. The actual benign capture uses loopback 127.0.0.1 and an inert HTTP fixture rather than a WinRM command or authentication exchange. Include the relevant destination in the replay HOME_NET. All values in these files are inert, and the original authentication sessions remain private.

The benign derivative preserves application bytes, addresses, timing and lengths; only IPv4/TCP checksum fields and PCAP global snaplen metadata differ from its original. [The case index](cases.json) records exact hashes, provenance and expected counts. [The rule guide](../Suricata/Rex/README.md) explains the matching conditions and loading options.

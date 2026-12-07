# Network_Detections

This repository is a collection of network detections organized alongside test PCAPs that I created.

## Test with a PCAP first

Start in a subject's capture guide, download a ready PCAP and inspect or replay it. Python generators and automated regression runners are optional reproduction tools. The [PE](pe-disguise/pcap/), [WebDAV PE](webdav-pe/pcap/), [iodine](iodine/), [dnscat2](dnscat2/), [EarthWorm](Earthworm/) and [Modbus](modbus/write%20errors/) guides identify a first capture and its expected Zeek results. Each guide distinguishes captured, derived and synthetic traffic.

In most cases, the PCAPs are minimal but realistic enough to exercise the included detections and the behaviors or IoCs described in recent threat intelligence reporting.

Where useful, links to the original articles or local PDF copies may be included for reference. Those articles are not my work and, when included, are provided for informational purposes only.

If you want to test these detections yourself, you may find tools like **Suricata Bench** useful for Suricata rules and **zeek-try-cluster** useful for Zeek scripts.

EarthWorm directories:

- `Earthworm/`: detection material for reverse SOCKS handshakes and requests.
- `Pygmy-Goat-Earthworm/`: followup detection for the pool number, with `ew-test-07` through `ew-test-10`.

Additional detection packages:

- [`RedFlick/`](RedFlick/): published ET Open check in and User-Agent rules, synthetic PCAP, and visual explainer.
- [`DCSync/`](DCSync/): DRSUAPI replication detection, authentic lab captures, and packet walkthrough.
- [`WMI/`](WMI/): rules for encoded WMI command output and combined recovery inhibition, positive and negative captures, and replay results.
- [`WinRM/`](WinRM/): client header comparison, Notice preview, Ruby and Metasploit Rex Suricata rules, capture replay results and Microsoft protocol references.
- [`Certipy/`](Certipy/): certificate authentication packet evidence, including [PKINIT-U2U](Certipy/PKINIT-U2U/). Its maintained detector and replay suite are in [Pb-22/zeek-detections](https://github.com/Pb-22/zeek-detections).
- [`iodine/`](iodine/): native DNS and Raw UDP tunnel captures, a fragmentation test, and two negative controls with expected Zeek Notice results.
- [`dnscat2/`](dnscat2/): ready DNS carrier session captures derived from native lab traffic, with documented endpoint replacement and expected Zeek results.
- [`pe-disguise/`](pe-disguise/): a Zeek detector for PE files advertised as documents or images, with ready test PCAPs and scripts to reproduce and replay them.
- [`webdav-pe/`](webdav-pe/): a Zeek detector for complete PE retrieval by a declared WebDAV client, with ready synthetic PCAPs, portable tests and documented coverage limits.

## Pb-22 Open Suricata feed

The [Pb-22 Open Suricata Feed](feed/) distributes eight independently maintained rules, six active and both Rex and Ruby disabled by default, with test fixtures, deterministic generation, checksums and Suricata 8 validation results. The feed uses the BSD-3-Clause license.

The downloadable feed uses SIDs `9955000-9955003` and SIDs `9955009-9955012` within the `9955000-9959999` range allocated to Pb-22. Rex hunting SID `9955011` and Ruby hunting SID `9955012` are commented out and require explicit selection. The [repository SID map](feed/sid-map.csv) also lists DCSync and the EarthWorm rules that use Lua in their individual directories, plus BPFDoor SID `9955008`, which is disabled by default. These additional rules are not automatically included in the aggregate feed. ET Open supplies RedFlick, so this independent feed excludes it.

For Suricata 8.0.8 or later, subscribe through the indexed source:

```sh
suricata-update update-sources
suricata-update enable-source pb-22/open
suricata-update --no-reload
```

The final command writes the updated ruleset without requesting a reload. Apply local rule selection filters before updating and test the result before deployment. See the [feed guide](feed/) for validation and configuration details.

Subscription feed URL:

https://raw.githubusercontent.com/Pb-22/Network_Detections/main/feed/suricata/pb22.rules

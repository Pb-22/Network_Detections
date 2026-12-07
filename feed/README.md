# Pb-22 Open Suricata Feed

The Pb-22 Open Suricata Feed provides independently maintained rules for network threat detection and hunting. Packet captures, documentation and reproducible validation support the rules in the feed.

## Source and SID allocation

The source identifier is `pb-22/open`. [SID allocation PR #56](https://github.com/sidallocation/sidallocation.org/pull/56) merged on November 19, 2026, allocating `9955000–9959999` to Pb-22. The current feed uses `9955000–9955003` and `9955009–9955012`.

The feed is listed as `pb-22/open` in the [Suricata Rule Index](https://www.openinfosecfoundation.org/rules/index.yaml). The indexed source requires Suricata 8.0.8 or later.

The feed contains independently published rules with unique SIDs and can be selected alongside ET Open.

## Subscription feed URL

https://raw.githubusercontent.com/Pb-22/Network_Detections/main/feed/suricata/pb22.rules

The raw GitHub URL supplies the maintained rule file.

## Included rules

The feed distributes eight definitions: six active by default and the Rex and Ruby hunting profiles commented out.

| SID | Detection | Validation fixture | Observed alerts |
|---:|---|---|---:|
| 9955000 | Possible Sliver age and minisign material | `Sliver_Pivot-minisign_signature/scenario12_age_minisign.pcap` | 4 |
| 9955001 | CAV3RN DNS channel selection | `Cav3rn/pcap/Cav3rn.pcap` | 1 |
| 9955002 | CAV3RN DNS deployment ID freshness | `Cav3rn/pcap/Cav3rn.pcap` | 1 |
| 9955003 | CAV3RN DNS deployment ID recovery | `Cav3rn/pcap/Cav3rn.pcap` | 1 |
| 9955009 | WMI style certutil command output encoding | `WMI/pcap/separate/authentic-execution.pcap` | 1 |
| 9955010 | WMI style combined recovery inhibition command | `WMI/T1490-Inhibit-System-Recovery/pcaps/combined-vss-bcd.pcap` | 1 |
| 9955011 | Rex compatible WinRM header layout, disabled by default | `WinRM/pcap/rex-layout-positive.pcap` | 0 by default; 1 when selected |
| 9955012 | Ruby compatible WinRM header layout, disabled by default | `WinRM/pcap/ruby-layout-positive.pcap` | 0 by default; 1 when selected |

## Validation

The generated feed passed:

- deterministic build and checksum verification;
- Suricata 8.0.8 `-T` syntax validation;
- offline file replay with six rules enabled and both WinRM profiles disabled by default;
- zero Rex and Ruby alerts on the distributed default and the expected matching and quiet controls after explicit selection;
- zero alerts on the RedFlick control;
- four Sliver hunting alerts on the retained proof capture;
- one alert for each CAV3RN DNS branch;
- one WMI encoding alert on the authentic execution and seven on the combined capture in both `single` and `autofp` modes;
- one recovery inhibition alert on the combined action fixture in both `single` and `autofp` modes, zero on split actions and one on the documented control with a different interface;
- one separate WMI encoding alert on the recovery positive and different interface captures, which retain that request from the source conversation;
- clean rule loading with zero warnings or errors.

[Validation results](validation-results.json) record the exact feed digest, engine version, address groups and alert counts for each replay. Configure address groups for the monitored network when selecting the feed.

The [SID map](sid-map.csv) lists the current and previous IDs for all thirteen mapped repository rules. Replace each previous SID generation with its mapped current rule.

The aggregate enables the original six rules and includes Rex (`9955011`) and Ruby (`9955012`) as disabled definitions. DCSync (`9955004`) and EarthWorm (`9955005–9955007`) have separate packages. EarthWorm uses the Lua scripts supplied with its package. BPFDoor (`9955008`) is commented out by default.

[WMI encoding](../WMI/) documents sixteen cases, including six intended positives and a matching control with a different interface. The combined capture produces seven alerts. [Recovery inhibition](../WMI/T1490-Inhibit-System-Recovery/Suricata/) documents sixteen positives, twenty four quiet negatives and a matching control with a different interface. The retained results show the matching boundaries for both rules.

## Source acquisition

[Acquisition results](acquisition-results.json) record isolated suricata-update 1.3.8 tests of the exact feed input. The updater preserves all eight definitions and leaves Rex and Ruby disabled, producing 390 active merged rules: six feed rules and 384 distribution rules. Selecting either SID 9955011 or 9955012 through enable.conf produces 391 active rules; selecting both produces 392. All four merged files passed Suricata 8.0.8 loading with zero failures or skips and no reload. The earlier indexed HTTP acquisition is retained in the same record as historical evidence.

## Select the Rex hunting rule

The Rex definition begins with a comment marker. Add 9955011 to your existing enable.conf to opt in, then run:

```sh
suricata-update --enable-conf /etc/suricata/enable.conf --no-reload
```

[The Rex guide](../WinRM/Suricata/Rex/README.md) includes the complete rule, a positive capture, the extra header quiet control and the actual benign matching producer.

## Select the Ruby hunting rule

The Ruby definition is also commented out. Add `9955012` to your existing enable.conf and use the same `--enable-conf ... --no-reload` command above. [The Ruby guide](../WinRM/Suricata/README.md) includes the complete rule and constructed positive/extra-header controls. Local SID 1000211 is the previous identity, not an additional rule to load. Legitimate Ruby automation and other clients reproducing this layout can match.

## Build

Run:

```text
python3 tools/build_suricata_feed.py
python3 tools/build_suricata_feed.py --check
sha256sum --check feed/SHA256SUMS
```

Edit `feed/source/pb22.rules` and run the builder to regenerate `feed/suricata/pb22.rules` and its checksums.

## Subscribe with suricata-update

Refresh the source index, enable `pb-22/open` and update the rules:

```sh
suricata-update update-sources
suricata-update enable-source pb-22/open
suricata-update --no-reload
```

The updater includes the feed's active rules. Configure local enable/disable filters before the final command to select the rules you want. That command writes the updated ruleset without requesting a reload. Test the result before deploying it through your usual process.

## License

The feed files under `feed/` use the [BSD-3-Clause license](LICENSE).

# WebDAV PE test captures

Start with [webdav-http-positive-pe32.pcap](webdav-http-positive-pe32.pcap). It should produce one WebDAV_PE::Executable_Retrieval Notice. Download and inspect it directly, or use the replay command in the [detector guide](../README.md).

Every file contains constructed TCP/HTTP traffic and inert PE header models. They use documentation addresses. These are synthetic inputs rather than native WebClient captures or vendor programs. The manifest binds each exact filename, frame count, hash and expected result. The public focused suite is separate from the wider private evaluation.

## Expected results

| Capture | Frames | Notices | Purpose |
| --- | ---: | ---: | --- |
| [webdav-http-positive-pe32.pcap](webdav-http-positive-pe32.pcap) | 13 | 1 | Declared MiniRedir GET retrieves a complete inert PE32 object. |
| [webdav-http-positive-pe64.pcap](webdav-http-positive-pe64.pcap) | 13 | 1 | AMD64 header variant. |
| [webdav-http-positive-arm64.pcap](webdav-http-positive-arm64.pcap) | 13 | 1 | ARM64 header variant. |
| [webdav-http-positive-honest-cpl.pcap](webdav-http-positive-honest-cpl.pcap) | 13 | 1 | A CPL name does not exclude matching outer PE bytes. |
| [webdav-http-positive-no-extension.pcap](webdav-http-positive-no-extension.pcap) | 13 | 1 | The predicate uses bytes and client evidence, not a suffix. |
| [webdav-http-positive-document-name.pcap](webdav-http-positive-document-name.pcap) | 13 | 1 | The URI suffix does not replace structural checks. |
| [webdav-http-positive-escaped-target.pcap](webdav-http-positive-escaped-target.pcap) | 13 | 1 | Preserve the exact raw target separately from the native unescaped URI. |
| [webdav-http-negative-ordinary-client.pcap](webdav-http-negative-ordinary-client.pcap) | 13 | 0 | The same PE object with an ordinary client declaration stays quiet. |
| [webdav-http-negative-missing-agent.pcap](webdav-http-negative-missing-agent.pcap) | 13 | 0 | The required client declaration is absent. |
| [webdav-http-negative-invalid-agent.pcap](webdav-http-negative-invalid-agent.pcap) | 13 | 0 | A matching prefix alone does not satisfy the numeric version syntax. |
| [webdav-http-negative-duplicate-agent.pcap](webdav-http-negative-duplicate-agent.pcap) | 13 | 0 | Two client declarations make this request ineligible. |
| [webdav-http-negative-duplicate-host.pcap](webdav-http-negative-duplicate-host.pcap) | 13 | 0 | The request has two Host fields. |
| [webdav-http-unsupported-range.pcap](webdav-http-unsupported-range.pcap) | 13 | 0 | Range retrieval stays outside the complete object profile. |
| [webdav-http-negative-error-status.pcap](webdav-http-negative-error-status.pcap) | 13 | 0 | PE bytes in a failed response do not qualify. |
| [webdav-http-unsupported-duplicate-length.pcap](webdav-http-unsupported-duplicate-length.pcap) | 13 | 0 | The profile requires one Content-Length field. |
| [webdav-http-unsupported-chunked.pcap](webdav-http-unsupported-chunked.pcap) | 15 | 0 | Chunked responses remain an explicit coverage limit. |
| [webdav-http-unsupported-gzip.pcap](webdav-http-unsupported-gzip.pcap) | 13 | 0 | Decoded bytes do not prove successful gzip stream completion. |
| [webdav-http-unsupported-multipart.pcap](webdav-http-unsupported-multipart.pcap) | 13 | 0 | Multipart response bodies stay outside this profile. |
| [webdav-http-negative-short-body.pcap](webdav-http-negative-short-body.pcap) | 13 | 0 | Delivered bytes fall short of the declaration. |
| [webdav-http-negative-stream-gap.pcap](webdav-http-negative-stream-gap.pcap) | 17 | 0 | A missing TCP body span prevents completion. |
| [webdav-http-negative-mz-text.pcap](webdav-http-negative-mz-text.pcap) | 15 | 0 | An MZ prefix alone is insufficient. |
| [webdav-http-negative-nt-signature.pcap](webdav-http-negative-nt-signature.pcap) | 13 | 0 | The NT signature is invalid. |
| [webdav-http-negative-section-past-end.pcap](webdav-http-negative-section-past-end.pcap) | 13 | 0 | A raw section extent exceeds the complete object. |
| [webdav-http-unsupported-header-bound.pcap](webdav-http-unsupported-header-bound.pcap) | 13 | 0 | The required header lies beyond the prefix bound. |
| [webdav-http-positive-fragmented.pcap](webdav-http-positive-fragmented.pcap) | 93 | 1 | Request fields and body headers cross packet boundaries. |
| [webdav-http-positive-interim-response.pcap](webdav-http-positive-interim-response.pcap) | 15 | 1 | The final response follows an informational response. |
| [webdav-http-positive-long-overlay.pcap](webdav-http-positive-long-overlay.pcap) | 2061 | 1 | A large inert overlay preserves bounded prefix collection. |
| [webdav-http-negative-persistent-context-borrowing.pcap](webdav-http-negative-persistent-context-borrowing.pcap) | 19 | 0 | A later ordinary PE cannot borrow a previous DAV request identity. |
| [webdav-http-negative-pipeline-context-borrowing.pcap](webdav-http-negative-pipeline-context-borrowing.pcap) | 19 | 0 | Pipelined requests keep their own declarations. |
| [webdav-http-positive-two-pipelined-transfers.pcap](webdav-http-positive-two-pipelined-transfers.pcap) | 19 | 2 | Two qualified requests produce two findings on one connection. |
| [webdav-http-positive-concurrent-clients.pcap](webdav-http-positive-concurrent-clients.pcap) | 26 | 1 | Only the qualified transaction matches across concurrent clients. |
| [webdav-http-positive-ordinary-header-pressure.pcap](webdav-http-positive-ordinary-header-pressure.pcap) | 1933 | 1 | Ordinary incomplete headers do not occupy full PE context slots. |
| [webdav-http-positive-escaped-header-pressure.pcap](webdav-http-positive-escaped-header-pressure.pcap) | 1933 | 1 | The selected escaped target retains its own raw bytes under ordinary pressure. |
| [webdav-http-positive-raw-cache-pressure.pcap](webdav-http-positive-raw-cache-pressure.pcap) | 1933 | 1 | A full raw target cache does not block a selected plain target. |
| [webdav-http-positive-response-before-request-body.pcap](webdav-http-positive-response-before-request-body.pcap) | 15 | 1 | Header completion admits the request before the later GET body ends. |
| [webdav-http-known-miss-after-early-response.pcap](webdav-http-known-miss-after-early-response.pcap) | 27 | 1 | The first transfer matches; native transaction bookkeeping loses the later intended retrieval after the late GET body. Intended retrievals: 2; observed Notices: 1. This is a known miss, not a benign control. |

## Interpret zero results

Some zero results are ordinary client or non PE controls. Others exercise missing evidence, unsupported framing, ambiguous metadata, bounds or incomplete visibility. Those skipped inputs do not establish benign intent or complete coverage. Read category and intended_notices in manifest.json.

The known miss capture first completes a PE response before its GET body, then continues with ordinary and declared DAV requests. Native bookkeeping loses later association in the pinned engines. The runner reports this result separately instead of treating one observed Notice as proof that both intended retrievals matched.

## Reproduction

The [test guide](../tests/README.md) provides the generator and replay commands. Generators supplement these ready captures. Keep SHA256SUMS and manifest.json with the files when checking a downloaded copy.

# PE retrieval by a declared WebDAV client

This Zeek script reports a complete HTTP PE download when the owning GET declares Microsoft-WebDAV-MiniRedir. It checks the response bytes and binds the finding to native HTTP and file records. The Notice is WebDAV_PE::Executable_Retrieval.

The finding records retrieval activity. Use host evidence and surrounding traffic to determine whether the transfer was expected and whether the file ran. Legitimate software delivery through this client can produce the same finding.

## Start with a PCAP

Download [the primary PE32 test](pcap/webdav-http-positive-pe32.pcap). It should produce one Notice. All public captures contain constructed TCP/HTTP traffic and inert PE header models. They contain documentation addresses and no vendor programs or private native traffic.

With Zeek installed, run this from the repository root:

```sh
repo="$PWD"
mkdir ../webdav-pe-replay
cd ../webdav-pe-replay
zeek -C -r "$repo/webdav-pe/pcap/webdav-http-positive-pe32.pcap" "$repo/webdav-pe/Zeek/main.zeek"
```

Zeek writes its logs in the new directory. The [capture guide](pcap/README.md) lists the other inputs and their expected results. The [test guide](tests/README.md) gives the automated command and fixture reproduction steps.

## Files

- Zeek/main.zeek validates requests, associates response files, collects bounded headers and emits the Notice.
- Zeek/pe-prefix.zeek exposes the shared prefix sizing function.
- Zeek/pe.zeek checks PE structure and complete object lengths.
- Zeek/filename.zeek supplies shared limits and byte utilities. Its retained filename parser supports other consumers; this WebDAV predicate does not use a filename to qualify the download.
- pcap/ contains 36 ready synthetic tests and their manifest.
- tests/ contains the portable runner, inert fixture generator and evidence checks.
- [PERFORMANCE.md](PERFORMANCE.md) describes the controlled evaluation, measured tradeoffs and remaining misses.

Keep the four Zeek files together. This bundle includes its own PEFileDisguise helpers. Loading it together with pe-disguise/Zeek/main.zeek currently fails on duplicate shared declarations. Run these bundles in separate engines until a shared helper integration has been qualified.

The matching reader notes live under [website-notes/webdav-pe/Zeek](../website-notes/webdav-pe/Zeek/). They explain the source operations, required files and Notice arguments.

## Detection path

The script validates each GET's outer request headers before admitting a full context. It requires one nonempty Host and one User-Agent matching Microsoft-WebDAV-MiniRedir followed by a numeric dotted version. Duplicate fields, missing evidence and request ranges stay outside this profile.

Admission happens at header completion, even when the request has no Content-Type field. A server may finish its response before a GET request body arrives. Waiting for the whole request body would miss that valid response order.

For the owning response, the script requires status 200, identity encoding, one valid Content-Length and one outer responder file. It checks exact MZ and NT signatures, supported PE32/PE32+ machine and magic pairs, bounded header tables and coherent section and certificate extents. I386, AMD64 and ARM64 are supported. Trailing overlays are allowed. A DLL, CPL, document suffix or absent suffix can qualify because the predicate uses outer bytes rather than the filename.

The script emits its Notice after both HTTP and file completion agree with the declaration. UID, transaction depth and FUID keep the evidence with the native response record. A previous PROPFIND on another connection cannot supply the client evidence for this GET. The declared User-Agent remains spoofable; it identifies a request claim rather than authenticating a Windows process.

## Notice fields

The message is:

```text
Complete PE retrieved by a declared Windows WebDAV client
```

The downloader appears as src and the server as dst. The file travels from responder to originator. The sub field carries the evidence class, UID, transaction depth, FUID, method, status, raw URI, authority, declared client, accepted PE format and observed/declared byte counts. URI, authority and User-Agent values use hexadecimal so punctuation cannot create extra evidence fields.

The structural checks establish this bounded PE profile. Windows loader acceptance, Authenticode trust and execution require other evidence.

## Selectivity and known misses

Ordinary HTTP PE downloads, DAV documents, outer archives and malformed PE controls stay quiet in the focused tests. Benign PE delivery through the declared client remains an intended activity positive. Production false positive and false negative rates have not been measured.

Chunked, compressed, range, multipart and close delimited responses remain coverage limits. Pinned native API probes accepted some malformed chunk terminals and incomplete gzip trailers as normal completion, so clean counters alone could not support the strict complete object claim. HTTP bodies also need visible plaintext or an appropriate decryption path.

The [known miss capture](pcap/webdav-http-known-miss-after-early-response.pcap) demonstrates a native bookkeeping limit after an early response and late GET body. The first intended download matches. Subsequent persistent requests can lose native request/response association, and the later intended retrieval is missed. The public runner reports this case separately as known_miss_reproduced rather than calling every test green.

Other clients, unsupported PE layouts, lost capture bytes and policy bounds can also cause misses. Stock Zeek 9.0.0 and 9.0.1 have been exercised; vendor builds and combined production policies require their own checks. Publication makes the source available and leaves sensor policy unchanged.

## Resource bounds

The full context cap is 128 with a two minute creation expiry. A separate raw target cache admits at most 128 entries of at most 4096 bytes each. It preserves original escaped targets and fails closed if those bytes expire or cannot be retained. Ordinary requests do not occupy full PE context slots.

The policy caps header fields at 128, evidence values at 4096 bytes, retained prefixes at 64 KiB per file, sections at 96 and declared objects at 256 MiB. Full admission, raw cache and expiry limits can skip eligible activity. Exported WebDAV_PE::health counters expose those outcomes and current/peak ownership.

The collector copies only required PE header bytes. An early negative filter rejects impossible MZ/NT preconditions, while every possible positive still uses the unchanged full validator. After prefix resolution it removes only its own DATA_EVENT callback. Other consumers continue receiving the complete file.

These limits describe owned policy state, not total Zeek memory. Native HTTP records and small released records have their own lifetimes. See the measured CPU and RSS results before drawing conclusions about whole process cost.

## References

- [WebDAV, RFC 4918](https://www.rfc-editor.org/rfc/rfc4918.html)
- [HTTP message framing, RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html)
- [Microsoft PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Zeek HTTP events](https://docs.zeek.org/en/v9.0.1/scripts/base/bif/plugins/Zeek_HTTP.events.bif.zeek.html)
- [Pinned HTTP header completion event](https://github.com/zeek/zeek/blob/v9.0.1/src/analyzer/protocol/http/events.bif#L162-L185)

# Microsoft references for the WinRM header comparison

The comparison uses two kinds of evidence: original captures establish the exact client layouts, and Microsoft/HTTP documentation explains the fields, authentication behavior and framing. The main writeup labels the four native layouts as observed WinRS/PowerShell request patterns.

## Reference map

| Reference | What it establishes | How it relates to the comparison |
| --- | --- | --- |
| [MS-WSMV 2.2.9.1.1.1: HTTP Headers](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/3d957d6c-d5cf-4b7e-8bbe-4e7c68a089de) | Fields for `NegotiateEncryptedMessage`, Content-Length, Authorization establishment and multipart encryption content types; incorporates RFC 2616 section 4.2. | Defines field behavior within that message type. |
| [MS-WSMV 4.5: Encryption Example](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/c6fbab1d-01bc-4733-8710-eeea99cb3b80) | An encrypted request declaring `User-Agent: Microsoft WinRM Client`. | Corroborates the client string and supplies another illustrative header layout. |
| [MS-WSMV introduction](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/90422a55-c14b-45c7-845e-864c698e7cb4) | Identifies normative sections and informative examples. | Keeps protocol requirements and illustrative serialization in their proper roles. |
| [WinHttpSendRequest](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpsendrequest) | Content-Length and Transfer-Encoding are mutually exclusive. | Supports the two framing families represented by the native captures. |
| [Authentication in WinHTTP](https://learn.microsoft.com/en-us/windows/win32/winhttp/authentication-in-winhttp) | Authentication headers can be generated and added automatically when resending a request. | Supports the observed changes in header membership during negotiation. |
| [WinHTTP option flags](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags#winhttp_option_user_agent) | The application can set the User-Agent and override it through APIs for request headers. | Explains why the advertised client string is evaluated with the request layout. |
| [WinHttpAddRequestHeaders](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpaddrequestheaders) | Clients can add headers and control the request they send. | Supports client control of header construction. |
| [RFC 2616 section 4.2](https://www.rfc-editor.org/rfc/rfc2616.html#section-4.2) and [RFC 9110 section 5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3) | Header name casing and the ordering of differently named fields have the documented HTTP semantics. | The matcher uses their original serialization as an implementation fingerprint. |

## Microsoft's illustrative ordering

MS-WSMV section 4.5 displays this header sequence for its request:

```text
Authorization,Content-Encoding,User-Agent,Content-Type,Host,Content-Length,Connection
```

Its values include `Microsoft WinRM Client`, `Connection: Keep-Alive`, `Content-Encoding: SLDC` and an encrypted multipart Content-Type. Its path is `/wsman/subscriptions/<GUID>`.

This is broader WS-Management subscription context. The captured controls in the main comparison use the `/wsman` WinRS/PowerShell path and the four measured layouts. The catalog keeps each layout associated with its tested request paths and implementations.

## Authentication and framing context

WinHTTP can add Authorization during security context establishment. The capture tables record field membership and wire order.

The three chunked PowerShell requests in the native controls carried encrypted multipart bodies and received HTTP 204. Their transport observations support native layout variants C and D. Mapping them to the specific operation remains a followup to those captured observations.

Microsoft describes separate operation and direction rules: [remote shell verb restrictions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/94475a2e-7cdf-4112-a4bd-cd59c0917b7b) address chunked requests, while [robust operation response generation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/c982e455-2d4c-4707-a1c2-7de81f402143) describes chunked server responses. Those scopes stay separate from the exact client header sequences used for matching.

## Reviewed specification

The [Microsoft publication page](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/055dc36b-db2a-41ae-a47b-82cbfa0b4a92) lists MS-WSMV protocol revision 36.0, dated April 23, 2024. The reviewed PDF was `v20240423`.

PDF SHA-256:

```text
daaf76d096fdfdb0a6b111bc0511d7eb8b3fb20b78376838dcd56d7de7f604e2
```

The evidence archive retains the publication, source page snapshots, native capture identities and verified quotations. See the [main comparison](README.md) and [validation guide](VALIDATION.md) for matching inputs and replay results.

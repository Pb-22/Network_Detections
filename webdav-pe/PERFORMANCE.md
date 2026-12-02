# Evaluation and performance

The accepted source reduces avoidable request state and fixes three reproduced admission losses. The controlled measurements show lower CPU and peak RSS on ordinary and mixed traffic, with small costs on other workloads. Treat the results as offline observations of the stated inputs.

## Functional evaluation

The private evaluation ran 189 cases on stock Zeek 9.0.0 and 9.0.1. It preserved five native Windows captures, used 31 genuine artifact controls from eight source organizations and added constructed boundary and resource cases. The control produced 47 expected Notices; the candidate produced 50. Three cases restored a selected retrieval while ordinary incomplete headers or the separate raw target cache occupied state.

An intermediate version waited for request body completion. A response before that body finished exposed a new miss, so the accepted version admits at validated request header completion instead. The regression remains in the public fixture set.

The public suite has its own 36 synthetic cases. Thirty five meet intended behavior and one reproduces the shared native bookkeeping miss described below. The private 189 case matrix and the public focused suite are different evaluations. Static artifact diversity also differs from independent native application workflows.

## Measured final comparison

The final phase ran 24 timed engines: three alternating control/candidate pairs for each workload. CPU values show median [minimum,maximum] seconds. RSS changes compare median peak RSS for each engine.

| Synthetic workload | Control CPU | Candidate CPU | Median CPU change | Median peak RSS change |
| --- | --- | --- | ---: | ---: |
| 80,000 ordinary GETs | 16.446 [15.909,16.967] | 15.381 [15.190,15.791] | -6.47% | -19.25 MiB |
| 30,000 MiniRedir documents and PE lookalikes | 10.470 [10.249,10.923] | 10.369 [10.251,10.401] | -0.96% | +2.07 MiB |
| 24,000 mixed/concurrent transactions | 6.761 [6.576,6.865] | 6.260 [6.202,6.502] | -7.41% | -4.77 MiB |
| Segmented long PE bodies | 2.699 [2.683,2.756] | 2.742 [2.722,2.830] | +1.61% | +0.52 MiB |

Ordinary and mixed CPU ranges separated in this small run. The other CPU ranges overlap, and the segmented PE workload was slightly slower. Three pairs do not establish a general speedup or a live traffic capacity.

Each fresh engine child used the same pinned Zeek 9.0.1 image, one CPU quota, fixed logical CPU affinity, 4 GiB limit and ordinary log settings. Linux wait4 supplied that exact child's CPU and peak RSS. Monotonic wall time included engine fork/exec and excluded Docker CLI/container startup. Empty input startup controls remained separate. Timed runs loaded no extra profiler, byte observer or instrumented source.

Expected tuple and body counts matched in all 24 samples. Notice, HTTP and file joins agreed. The runs recorded no missing bytes, overflow, timeouts, analyzer violations or engine stderr. Earlier stock/control characterization and intermediate candidate timings remain separate from this final comparison. The public focused suite reproduces the functional models, not the private performance workloads or vendor artifact evaluation.

## Signal interpretation

The Notice establishes a complete PE retrieval by a request declaring the selected client. A legitimate software transfer can satisfy every condition. Production false positive and false negative rates remain unmeasured; the finite negative controls establish only their own outcomes.

Private native Windows retrievals used separate connections for OPTIONS, PROPFIND and GET. The GET itself carried the client declaration. That observation motivated binding this predicate to the owning GET and its response rather than requiring earlier negotiation on the same connection. Existing PE over WebDAV detections are prior art; this script applies a bounded structure and completion profile to that activity.

## Remaining misses

The strict response profile requires identity encoding and one Content-Length. Native API probes accepted some malformed terminal chunk lines and partial gzip trailers as normal completion, so the attempted framing expansion could not support the same completeness claim. Chunked/gzip, ranges, multipart, other clients, unsupported PE layouts, capacity limits, expiry and unavailable body visibility remain explicit boundaries.

One separate diagnostic sent an early PE response, then the delayed GET body, then further persistent requests. Both control and candidate produced only the first of two intended findings. Native request bookkeeping inserted a record for the late body and lost later response association. The public known miss capture retains that sequence and reports one observed Notice against two intended retrievals. It records an unresolved native limitation rather than an introduced candidate regression.

Broader native client workflows, representative work prevalence, combined vendor policies and decrypted TLS require their own qualification. Source publication does not enable a sensor or establish malicious execution.

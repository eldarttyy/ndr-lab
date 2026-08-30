# 0001 — Camera segment originated traffic outside the permitted path

**Rules:** Suricata sid 9000001, 9000002; Zeek notice `Segmentation::Camera_Egress`
**Segment:** camera VLAN (10.20.10.0/24)
**Policy counterpart:** `fwpolicy` rules `camera-block-lateral`, `camera-block-egress`

## Why this is close to false-positive-free

The camera segment is an allow-list of exactly two flows: RTSP/RTP to the video
management server, and DNS/NTP to core services. That is the entire legitimate
behaviour of the segment, and it is written down in the firewall policy, so a
detection can be the negation of it rather than a guess about what bad looks
like. Detections written against a documented policy are the cheap ones — the
expensive ones are on segments where nobody can say what normal is.

## What it fired on

| Date | Source | Destination | Verdict |
| --- | --- | --- | --- |
| _fill in_ | | | |

## Tuning

- Initial version alerted per packet and produced thousands of events from one
  misconfigured device. Added `threshold: type limit, track by_src, count 1,
  seconds 300` — one alert per source per five minutes. The signal is *that a
  device is doing it*, not how many packets it managed.
- NTP to the core services host is permitted by policy and was excluded via the
  `!$VMS_HOST` match rather than a suppression, so the rule stays readable next
  to the policy it mirrors.

## Follow-up

When this fires for real, the flow records answer the question the alert cannot:
had that pair ever talked before? `make flows` over the retained nfcapd files,
filtered to the source, is the check.

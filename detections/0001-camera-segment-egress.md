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

## Verification

`make demo` builds a capture in which the camera segment does one permitted
thing and two forbidden ones, then replays it through the live rule set:

```
9000001  10.20.10.55:40001 -> 10.20.30.14:445   camera VLAN originated traffic to a non-VMS destination
9000002  10.20.10.55:40002 -> 8.8.8.8:443       camera VLAN attempted egress to the internet
9000003  203.0.113.9:40003 -> 10.20.10.55:80    non-VMS host originated toward the camera segment
```

The result that matters more is the one not printed: `10.20.10.55 -> 10.20.40.10:554`,
the permitted RTSP path, is in the same capture and generates no alert. A
detection that cannot stay quiet on the traffic it is supposed to permit is not
a detection, it is a pager.

## Seen on the live span

| Date | Source | Destination | Verdict |
| --- | --- | --- | --- |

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

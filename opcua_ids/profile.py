"""
Builds normal-behavior profiles for OPC UA structure and
statistics detection.
"""

from opcua_decode import decode_request_frame
from detector_stats import peak_msg_rate


class StructProfile:
    def __init__(self):
        self.known_services = set()
        self.known_nodes = set()

    def __repr__(self):
        return (
            "StructProfile("
            f"known_services={sorted(self.known_services)}, "
            f"known_nodes={len(self.known_nodes)})"
        )


def build_struct_profile(normal_messages):
    # normal_messages are already per-frame (see the note in
    # detector_struct.struct_detect) -- decode each message directly,
    # not through split_uatcp_frames.
    p = StructProfile()
    for m in normal_messages:
        try:
            event = decode_request_frame(m["raw"])
        except Exception:
            continue
        if not event:
            continue
        p.known_services.add(event["service"])
        if event["kind"] == "read":
            p.known_nodes.update(event["nodes"])
        elif event["kind"] == "write":
            p.known_nodes.update(w["node"] for w in event["writes"])
    return p


class StatsProfile:
    def __init__(self):
        self.normal_peak_rate = 0.0
        self.rate_threshold = 0.0
        self.window_sec = 1.0
        self.multiplier = 3.0

    def __repr__(self):
        return (
            "StatsProfile("
            f"normal_peak_rate="
            f"{self.normal_peak_rate:.2f}, "
            f"rate_threshold="
            f"{self.rate_threshold:.2f}, "
            f"window_sec="
            f"{self.window_sec:.1f})"
        )


def build_stats_profile(
    normal_messages,
    window_sec=1.0,
    multiplier=3.0
):
    p = StatsProfile()

    p.window_sec = window_sec
    p.multiplier = multiplier

    p.normal_peak_rate = (
        peak_msg_rate(
            normal_messages,
            window_sec
        )
    )

    p.rate_threshold = (
        p.normal_peak_rate
        * multiplier
    )

    return p
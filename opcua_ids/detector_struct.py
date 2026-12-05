"""
Structure-based OPC UA detector.

Checks one raw OPC UA TCP payload against a structure profile learned
from normal training traffic.
"""

from opcua_decode import decode_request_frame


def struct_detect(raw, profile):
    try:
        event = decode_request_frame(raw)
    except Exception:
        return "malformed_frame"

    if event is None:
        return None  # HEL/ACK/OPN/CLO or an unsupported service -- not this detector's concern

    if event["service"] not in profile.known_services:
        return "unknown_service"

    if event["kind"] == "read":
        for node in event["nodes"]:
            if node not in profile.known_nodes:
                return "invalid_node"

    elif event["kind"] == "write":
        for write in event["writes"]:
            if write["node"] not in profile.known_nodes:
                return "invalid_node"

    return None
"""Emit only low-cardinality fields, even for unexpected input."""


def handler(event, context):
    method = event.get("method")
    return {
        "schema": 2,
        "outcome": "accepted" if event.get("ok") is True else "denied",
        "method": method if method in ("GET", "POST") else "OTHER",
    }

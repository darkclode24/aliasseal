"""Default to a minimal event before a reviewed release is available."""


def handler(event, context):
    return {"schema": 1, "outcome": "accepted" if event.get("ok") is True else "denied"}

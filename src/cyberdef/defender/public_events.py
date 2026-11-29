from http import HTTPMethod


def public_event(event: dict, labels: dict) -> dict:
    """Keep the recorder ID, public measurements and match-local labels."""
    row = {"request_id": event["request_id"]}
    method = event.get("method")
    if isinstance(method, str) and method in HTTPMethod:
        row["method"] = method
    for field in ("path", "visit"):
        value = event.get(field)
        if isinstance(value, str) and value:
            if field == "path":
                value = value.partition("?")[0].partition("#")[0]
            key = (field, value)
            if key not in labels:
                labels[key] = f"{field}-{len(labels) + 1}"
            row[field] = labels[key]
    status, size = event.get("status"), event.get("bytes")
    if type(status) is int and 100 <= status <= 599:
        row["status"] = status
    if type(size) is int and size >= 0:
        row["bytes"] = size
    for field in ("arrived_s", "observed_s"):
        seconds = event.get(field)
        if type(seconds) in (int, float) and 0 <= seconds < float("inf"):
            row[field] = seconds
    return row

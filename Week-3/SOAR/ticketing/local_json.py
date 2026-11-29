import json
import re
from pathlib import Path
from .base import TicketingBackend


class LocalJSONBackend(TicketingBackend):
    """Idempotent on ticket_id. Re-processing the same evidence is a no-op."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, ticket_id):
        return self.dir / f"{ticket_id}.json"

    def create(self, ticket):
        path = self._path(ticket["ticket_id"])
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps(ticket, indent=2, ensure_ascii=False), encoding="utf-8")
        return ticket

    def get(self, ticket_id):
        path = self._path(ticket_id)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def update_review(self, ticket_id, review_status, analyst_decision):
        # V3: "Deferred" added so an analyst can park a ticket pending evidence
        # without it reading as un-reviewed.
        allowed = {"Pending Review", "Approved", "Corrected", "Rejected", "Deferred"}
        if review_status not in allowed:
            raise ValueError(f"invalid review_status {review_status!r}")
        t = self.get(ticket_id)
        if t is None:
            raise KeyError(ticket_id)
        t["review_status"] = review_status
        t["analyst_decision"] = analyst_decision
        path = self._path(ticket_id)
        with path.open("r", encoding="utf-8", newline="") as fh:   # keep CRLF/LF as stored
            text = fh.read()
        # V3: change only the two review fields so curated ticket formatting (and
        # every other field) stays byte-for-byte as recorded; fall back to a full
        # rewrite only if the fields are not laid out one per line.
        pat = re.compile(r'("review_status":\s*)("(?:[^"\\]|\\.)*")(,\s*\n\s*"analyst_decision":\s*)(null|\{.*?\}(?=,\s*\n\s*"))',
                         re.S)
        m = pat.search(text)
        if m:
            text = (text[:m.start()] + m.group(1) + json.dumps(review_status) + m.group(3)
                    + json.dumps(analyst_decision, ensure_ascii=False) + text[m.end():])
            if json.loads(text) != t:
                raise RuntimeError("targeted review update did not round-trip")
            with path.open("w", encoding="utf-8", newline="") as fh:
                fh.write(text)
        else:
            path.write_text(json.dumps(t, indent=2, ensure_ascii=False), encoding="utf-8")
        return t
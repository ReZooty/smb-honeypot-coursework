"""Bounded rolling counters for accepted live connections only."""
import time
from collections import OrderedDict, deque

SHARES = {
    "Public": {"budget.txt": b"Training archive: read only.\r\n",
               "memo.txt": b"Demo memo\r\n"},
    "Archive": {"notes.txt": b"Demo notes\r\n"},
    "Projects": {"plan.txt": b"Demo plan\r\n"},
}
WINDOW, BURST, ENUM = 10, 5, 3


class Activity:
    def __init__(self):
        self.by_ip = OrderedDict()

    def observe(self, ip, action, share=None, now=None):
        now = time.monotonic() if now is None else now
        starts, names = self.by_ip.pop(ip, (deque(maxlen=BURST), OrderedDict()))
        self.by_ip[ip] = starts, names
        if len(self.by_ip) > 1024:
            self.by_ip.popitem(last=False)
        while starts and now - starts[0] >= WINDOW:
            starts.popleft()
        while names and now - next(iter(names.values())) >= WINDOW:
            names.popitem(last=False)
        if action == "connected":
            starts.append(now)
            if len(starts) == BURST:
                return "frequent_connections"
        if action == "tree" and share:
            names[share] = now
            names.move_to_end(share)
            if len(names) > ENUM:
                names.popitem(last=False)
            if len(names) >= ENUM:
                return "multiple_shares"


def classify(actions, flags, alerts):
    reasons = set(flags)
    for act in actions:
        if act in ("write_budget_denied", "write_denied", "modify_open_denied"):
            reasons.add("write_attempt")
        if act in ("delete_denied", "rename_denied"):
            reasons.add(act.split("_")[0] + "_attempt")
    reasons.update(alerts)
    high = bool(alerts or reasons.intersection({"delete_attempt", "rename_attempt"}))
    return {"level": "HIGH" if high else "MEDIUM" if reasons else "INFO",
            "reasons": sorted(reasons)}


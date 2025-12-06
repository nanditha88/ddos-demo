# mitigation.py
import time
from collections import defaultdict

class Mitigator:
    """
    Simple in-memory mitigation:
      - per-IP sliding rate limit (requests per minute)
      - temporary blocklist with expiration
    """

    def __init__(self, rate_limit_per_minute=600, block_duration_seconds=300):
        self.rate_limit = rate_limit_per_minute
        self.block_duration = block_duration_seconds
        self.ip_counters = defaultdict(lambda: {"count":0, "window_start": time.time()})
        self.blocked = {}  # ip -> (expires_ts, reason)

    def _cleanup(self):
        now = time.time()
        to_delete = [ip for ip,(exp,_) in self.blocked.items() if exp <= now]
        for ip in to_delete:
            del self.blocked[ip]

    def is_blocked(self, ip):
        self._cleanup()
        return ip in self.blocked

    def block_ip(self, ip, reason="auto"):
        expires = time.time() + self.block_duration
        self.blocked[ip] = (expires, reason)
        print(f"Blocked {ip} for {self.block_duration}s reason={reason}")

    def allow_request(self, ip):
        """
        Return (allowed:bool, note:str)
        """
        if self.is_blocked(ip):
            return False, "blocked"

        now = time.time()
        c = self.ip_counters[ip]
        window_start = c['window_start']
        if now - window_start > 60:
            # reset
            c['window_start'] = now
            c['count'] = 1
            return True, "ok"
        else:
            c['count'] += 1
            if c['count'] > self.rate_limit:
                # on exceeding rate limit, block temporarily
                self.block_ip(ip, reason=f"rate_limit_exceeded:{c['count']}")
                return False, "rate_limit_exceeded"
            return True, "ok"

    def get_blocked_list(self):
        self._cleanup()
        return [{"ip": ip, "expires_at": exp, "reason": reason} for ip,(exp,reason) in self.blocked.items()]
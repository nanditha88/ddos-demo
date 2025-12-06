# detector.py
import time
import numpy as np
import pandas as pd
from collections import defaultdict, deque
from sklearn.ensemble import IsolationForest

class TrafficDetector:
    """
    Keeps a rolling window of events, extracts per-IP features,
    runs a lightweight IsolationForest plus simple threshold rules.
    """

    def __init__(self, window_seconds=60):
        self.window_seconds = window_seconds
        self.events = deque()  # (ts, ip, path)
        self.ip_events = defaultdict(deque)
        self.model = None
        self.min_samples_for_model = 50
        self.last_model_train = 0

    def record_event(self, ts, ip, path):
        cutoff = ts - self.window_seconds
        self.events.append((ts, ip, path))
        self.ip_events[ip].append(ts)

        # cleanup old events globally
        while self.events and self.events[0][0] < cutoff:
            old_ts, old_ip, old_path = self.events.popleft()
            # cleanup per-ip deque
            d = self.ip_events.get(old_ip)
            if d:
                while d and d[0] < cutoff:
                    d.popleft()
                if not d:
                    del self.ip_events[old_ip]

    def _extract_features(self):
        # For each IP produce: request_count, unique_paths_estimate, mean_interarrival
        rows = []
        now = time.time()
        cutoff = now - self.window_seconds
        for ip, ts_deque in list(self.ip_events.items()):
            times = list(ts_deque)
            if not times:
                continue
            req_count = len(times)
            inter = np.diff(times) if len(times) > 1 else np.array([self.window_seconds])
            mean_iat = float(np.mean(inter)) if len(inter) > 0 else float(self.window_seconds)
            # unique path estimate - approximate via counting in global window
            rows.append((ip, req_count, mean_iat))
        df = pd.DataFrame(rows, columns=['ip', 'req_count', 'mean_iat']) if rows else pd.DataFrame(columns=['ip','req_count','mean_iat'])
        return df

    def train_model_if_ready(self):
        df = self._extract_features()
        if len(df) >= self.min_samples_for_model:
            X = df[['req_count','mean_iat']].values
            try:
                self.model = IsolationForest(contamination=0.02, random_state=42)
                self.model.fit(X)
                self.last_model_train = time.time()
            except Exception as e:
                print("model train error:", e)

    def detect_events(self):
        """
        Return list of suspicious tuples (ip, score, reason)
        """
        suspicious = []
        df = self._extract_features()
        if df.empty:
            return suspicious

        # simple rule: high request count in window -> suspicious
        RULE_REQ_COUNT = max(200, int(2 * df['req_count'].mean() + 10))
        high_req_ips = df[df['req_count'] > RULE_REQ_COUNT]
        for _, row in high_req_ips.iterrows():
            suspicious.append((row['ip'], float(row['req_count']), f"high_req_count>{RULE_REQ_COUNT}"))

        # train model occasionally
        if self.model is None and len(df) >= self.min_samples_for_model:
            self.train_model_if_ready()

        # if model exists, score
        if self.model is not None:
            X = df[['req_count','mean_iat']].values
            try:
                preds = self.model.decision_function(X)  # higher means normal; lower means anomaly
                for i, score in enumerate(preds):
                    if score < -0.2:  # tuned threshold
                        ip = df.iloc[i]['ip']
                        suspicious.append((ip, float(score), 'iforest_anomaly'))
            except Exception as e:
                print("model score error:", e)

        return suspicious

    def top_talkers(self, n=10):
        df = self._extract_features()
        if df.empty:
            return []
        return df.sort_values('req_count', ascending=False).head(n).to_dict(orient='records')
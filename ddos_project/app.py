# app.py
# Top of app.py — add these two lines BEFORE other imports
import time
import threading
from collections import defaultdict, deque

from flask import Flask, render_template, request, jsonify, abort
from flask_socketio import SocketIO, emit
import pandas as pd

from detector import TrafficDetector
from mitigation import Mitigator


import os
app = Flask(__name__, instance_path=os.path.join(os.getcwd(), "instance"))
# ensure the instance folder exists
os.makedirs(app.instance_path, exist_ok=True)

app.config['SECRET_KEY'] = 'dev-secret'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# Global components
detector = TrafficDetector()
mitigator = Mitigator(block_duration_seconds=300, rate_limit_per_minute=120)

# Keep recent traffic for dashboard (timestamps and counts)
WINDOW_SECONDS = 120
traffic_window = deque()  # list of (timestamp, ip, path)
traffic_stats_lock = threading.Lock()

# aggregated counters for chart
per_second_counts = defaultdict(int)

@app.route('/')
def index():
    return render_template('index.html')

# endpoint to simulate incoming traffic (clients or generator hit this)
@app.route('/collect', methods=['POST'])
def collect():
    data = request.get_json() or {}
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    path = data.get('path', request.path)
    ts = time.time()

    # check mitigation (block or throttle)
    if mitigator.is_blocked(ip):
        # blocked - respond 403
        return jsonify({"status": "blocked"}), 403

    allowed, note = mitigator.allow_request(ip)
    if not allowed:
        return jsonify({"status": "rate_limited", "note": note}), 429

    # record traffic
    with traffic_stats_lock:
        traffic_window.append((ts, ip, path))
        per_second_counts[int(ts)] += 1
        # trim window
        cutoff = ts - WINDOW_SECONDS
        while traffic_window and traffic_window[0][0] < cutoff:
            old_ts, old_ip, old_path = traffic_window.popleft()

    # feed detector
    detector.record_event(ts, ip, path)

    # detection step (non-blocking): let detector return suspicious IPs
    suspicious = detector.detect_events()
    if suspicious:
        for s_ip, score, reason in suspicious:
            mitigator.block_ip(s_ip, reason=reason)
            socketio.emit('blocked_ip', {"ip": s_ip, "score": float(score), "reason": reason})

    # emit stats
    emit_dashboard_stats()
    return jsonify({"status": "ok"})

@app.route('/blocked', methods=['GET'])
def show_blocked():
    return jsonify(mitigator.get_blocked_list())

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "up", "time": time.time()})

def emit_dashboard_stats():
    # build metrics snapshot
    with traffic_stats_lock:
        now = int(time.time())
        last_60 = [per_second_counts.get(t, 0) for t in range(now-59, now+1)]
        total_in_window = sum(last_60)
    blocked = mitigator.get_blocked_list()
    top_ips = detector.top_talkers(10)
    payload = {
        "timestamp": time.time(),
        "rps_series": last_60,
        "total_last_min": total_in_window,
        "blocked": blocked,
        "top_ips": top_ips
    }
    socketio.emit('stats', payload)

# background emitter to periodically push stats
def stats_loop():
    while True:
        try:
            emit_dashboard_stats()
        except Exception as e:
            print("stats loop error:", e)
        time.sleep(1.0)

if __name__ == '__main__':
    t = threading.Thread(target=stats_loop, daemon=True)
    t.start()
    socketio.run(app, host='0.0.0.0', port=5001, debug=False)

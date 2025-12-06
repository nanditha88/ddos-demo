# generator.py
"""
Simple load generator that sends requests to /collect endpoint to simulate traffic.
Run it in a separate terminal. Adjust concurrency/clients to simulate attack.
"""
import requests
import random
import time
import threading
import uuid

TARGET = "http://127.0.0.1:5000/collect"

def worker(ip):
    headers = {"X-Forwarded-For": ip, "Content-Type":"application/json"}
    while True:
        path = random.choice(["/index","/login","/api/data","/assets/img","/search"])
        payload = {"path": path}
        try:
            r = requests.post(TARGET, json=payload, headers=headers, timeout=2)
            # print(r.status_code, r.text)
        except Exception as e:
            print("err", e)
        # variable delay - for attackers use lower delay
        time.sleep(random.uniform(0.05, 0.5))

def start_normal_traffic(num_clients=20):
    for i in range(num_clients):
        ip = f"10.0.0.{100+i}"
        t = threading.Thread(target=worker, args=(ip,), daemon=True)
        t.start()

def start_attack(ip, rps=200):
    # one IP making a lot of requests
    def attack_worker():
        headers = {"X-Forwarded-For": ip, "Content-Type":"application/json"}
        while True:
            try:
                requests.post(TARGET, json={"path":"/login"}, headers=headers, timeout=2)
            except:
                pass
            time.sleep(1.0 / rps)
    t = threading.Thread(target=attack_worker, daemon=True)
    t.start()

if __name__ == "__main__":
    start_normal_traffic(30)
    # wait a moment then start an attacker
    time.sleep(5)
    start_attack("203.0.113.77", rps=500)  # heavy attacker
    while True:
        time.sleep(1)
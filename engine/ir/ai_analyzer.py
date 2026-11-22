import requests, time
from ollama import Client
from datetime import datetime, timezone

LOKI = "http://localhost:3100"
llm = Client(host="http://192.168.1.1:11434")

QUERIES = [
    'sum(count_over_time({host="vm2-linux", source="authlog"} | json | ssh_event="failed"[1m]))',
    'sum(count_over_time({host="vm1-win", event_id="4625"} | json | LogonType="10"[1m]))',
]

def counts():
    labels = {}
    for q in QUERIES:
        try:
            r = requests.get(f"{LOKI}/loki/api/v1/query", params={"query": q}, timeout=10).json()
            for res in r["data"]["result"]:
                labels[res["metric"].get("host", "?")] = float(res["value"][1])
        except Exception:
            pass
    return labels

def analyze(text):
    resp = llm.chat(model="xploiter/pentester:latest", messages=[{"role": "user",
        "content": "You are a SIEM. Summarize the attack, say who is affected, and recommend one response. Max 3 sentences.\n\n" + text}])
    return resp["message"]["content"]

def push(line):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    payload = {"streams": [{"stream": {"source": "ai", "host": "vm3-server"},
        "values": [[str(int(time.time() * 1e9)), f"[{ts}] {line}"]]}]}
    requests.post(f"{LOKI}/loki/api/v1/push", json=payload)

while True:
    c = counts()
    if any(v > 5 for v in c.values()):
        push(analyze("Recent failed-login counts per host: " + str(c)))
    time.sleep(60)

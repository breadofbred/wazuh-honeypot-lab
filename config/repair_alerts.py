"""Repairs alerts stored before config/3-alert-storage was added: removes extra copies, so
every alert is stored once, and places honeypot alerts at the time of the attack.

    docker compose exec -T wazuh.manager /var/ossec/framework/python/bin/python3 /repair_alerts.py
"""
import base64, json, os, ssl, urllib.request

URL = "https://wazuh.indexer:9200/"
TLS = ssl.create_default_context(cafile="/etc/ssl/root-ca.pem")
LOGIN = base64.b64encode(f"{os.environ['INDEXER_USERNAME']}:{os.environ['INDEXER_PASSWORD']}".encode()).decode()


def call(path, body, kind="application/json"):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    r = urllib.request.Request(URL + path, data, {"Content-Type": kind, "Authorization": f"Basic {LOGIN}"})
    return json.load(urllib.request.urlopen(r, context=TLS, timeout=60))


def bulk(actions):
    for n in range(0, len(actions), 500):
        lines = [json.dumps(x) for a in actions[n:n + 500] for x in a]
        r = call("_bulk", ("\n".join(lines) + "\n").encode(), "application/x-ndjson")
        if r["errors"]:
            raise SystemExit("OpenSearch refused a change, so nothing more was touched. Run it again.")


call("wazuh-alerts-*/_refresh", b"")
alerts, total = {}, 0
page = call("wazuh-alerts-*/_search?scroll=2m", {"size": 1000})
while page["hits"]["hits"]:
    for h in page["hits"]["hits"]:
        total += 1
        if h["_source"].get("id"):
            alerts.setdefault((h["_index"], h["_source"]["id"]), []).append(h)
    page = call("_search/scroll", {"scroll": "2m", "scroll_id": page["_scroll_id"]})

save, drop = [], []
for (index, alert), copies in alerts.items():
    if len({json.dumps(c["_source"].get("full_log")) for c in copies}) > 1:
        continue   # same id but different content: leave both alone
    if not any(c["_id"] == alert for c in copies):
        save.append(({"index": {"_index": index, "_id": alert}}, copies[0]["_source"]))
    drop += [({"delete": {"_index": index, "_id": c["_id"]}},) for c in copies if c["_id"] != alert]
bulk(save)   # every alert is stored under its own id before any copy goes
bulk(drop)
call("wazuh-alerts-*/_refresh", b"")
moved = call("wazuh-alerts-*/_update_by_query?refresh=true&conflicts=proceed", {
    "query": {"bool": {"filter": [{"term": {"data.integration": "cowrie"}}, {"exists": {"field": "data.timestamp"}}],
                       "must_not": [{"exists": {"field": "data.read_at"}}]}},
    "script": {"source": "ctx._source.data.read_at = ctx._source.timestamp; "
                         "ctx._source.timestamp = ctx._source.data.timestamp; "
                         "ctx._source['@timestamp'] = ctx._source.data.timestamp"}})["updated"]
left = call("wazuh-alerts-*/_count", {"query": {"match_all": {}}})["count"]
print(f"{total} stored before, {left} now, {len(alerts)} different alerts, {moved} moved to their attack time")

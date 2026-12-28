# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Read FortiGate key/value telemetry and produce a publication-safe evidence projection.

The original CSV is never written into the repository. Payload text, credentials,
serials, MAC addresses, domain names, IPs, policy names and UUIDs are omitted or
replaced with case-local aliases. SHA-256 binds each projection to its source row.
"""
import csv
import hashlib
import re
from collections import defaultdict
from ipaddress import ip_address
from soc.models import utc

KV = re.compile(r'''([A-Za-z0-9_]+)=(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^\s]+))''')
SAFE = re.compile(r"[A-Za-z0-9_.-]{1,160}\Z")


def parse_raw(raw):
    if not isinstance(raw, str) or not raw:
        raise ValueError("Missing FortiGate raw event")
    fields = {k: a or b or c for k, a, b, c in KV.findall(raw)}
    required = ('devid', 'vd', 'sessionid', 'type', 'subtype', 'srcip', 'dstip', 'proto', 'srcport', 'dstport', 'action')
    if any(not fields.get(key) for key in required):
        raise ValueError("Missing required FortiGate correlation attributes")
    for key in ('srcip', 'dstip', 'tranip'):
        if fields.get(key):
            fields[key] = str(ip_address(fields[key]))
    return fields


def number(fields, key):
    val = fields.get(key)
    if val is None or val == "":
        return None
    if not re.fullmatch(r"\d{1,20}", str(val)):
        raise ValueError(f"Invalid numeric FortiGate field: {key}")
    return int(val)


def atom(fields, key):
    val = fields.get(key, '')
    return val if SAFE.fullmatch(val) else None


def read_csv(path):
    with open(path, encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        if not {'_time', '_raw'}.issubset(reader.fieldnames or []):
            raise ValueError("Export must contain _time and _raw")
        return list(reader)


def normalize_batches(batches, target):
    """Normalize all exports together; shared aliases preserve correlation, not identities."""
    target = str(ip_address(target))
    parsed = []
    errors = []
    addresses = defaultdict(set)
    vip = set()
    for source, rows in batches.items():
        for i, row in enumerate(rows, 1):
            raw = row.get('_raw', '')
            evidence_id = f'{source}:{i:04d}'
            try:
                d = parse_raw(raw)
                t = utc(row['_time']).isoformat()
                for key in ('srcport','dstport','proto','tranport','duration','sentbyte','rcvdbyte','sentpkt','rcvdpkt','sentdelta','rcvddelta','countips'):
                    number(d, key)
            except (ValueError, KeyError, TypeError) as exc:
                errors.append({'evidence_id': evidence_id, 'error': 'Missing or invalid required field / timestamp / numeric value'})
                continue
            for role, address in [(d.get('srcintfrole'), d['srcip']), (d.get('dstintfrole'), d['dstip'])]:
                addresses[address].add(role)
            if d.get('tranip') == target and d['dstip'] != target:
                vip.add(d['dstip'])
            if d.get('tranip'):
                addresses[d['tranip']].add('translated')
            parsed.append((source, evidence_id, t, d, raw))
    aliases = {target: 'DMZ-WEB-01'}
    counts = defaultdict(int)
    for ip, roles in sorted(addresses.items()):
        if ip in aliases:
            continue
        label = 'VIP' if ip in vip else 'EXTERNAL' if roles == {'wan'} else 'LAN' if 'lan' in roles else 'ASSET'
        counts[label] += 1
        aliases[ip] = f'{label}-{counts[label]:02d}'
    alias_tables = defaultdict(dict)
    def alias(group, value):
        if not value:
            return None
        table = alias_tables[group]
        if value not in table:
            table[value] = f'{group}-{len(table)+1:03d}'
        return table[value]
    result = []
    for source, eid, time, d, raw in parsed:
        payload = d.get('url', '')
        hints = {'request_present': bool(payload), 'remote_url_reference': bool(re.search(r'https?://', payload, re.I)),
                 'download_utility_reference': bool(re.search(r'\b(?:wget|curl)\b', payload, re.I)),
                 'shell_reference': bool(re.search(r'\b(?:shell_exec|sh|WScript\.Shell)\b', payload, re.I))}
        event = {'evidence_id': eid, 'source': source, 'time': time,
                 'raw_sha256': hashlib.sha256(raw.encode('utf-8')).hexdigest(),
                 'device': alias('FW', d['devid']), 'vdom': alias('VDOM', (d['devid'], d['vd'])),
                 'session': alias('SESSION', (d['devid'], d['vd'], d['sessionid'])),
                 'src': aliases[d['srcip']], 'dst': aliases[d['dstip']], 'translated_dst': aliases.get(d.get('tranip')),
                 'policy': alias('POLICY', (d['devid'], d['vd'], d.get('policyid'))) if d.get('policyid') else None,
                 'src_role': atom(d, 'srcintfrole'), 'dst_role': atom(d, 'dstintfrole'),
                 'signature': atom(d, 'attack'), 'dns_name': alias('DOMAIN', d.get('qname')),
                 'dns_category': atom(d,'catdesc'), 'payload_hints': hints}
        for key in ('type','subtype','action','severity','service','trandisp','utmaction','direction','attackid'):
            event[key] = atom(d, key)
        for key in ('srcport','dstport','proto','tranport','duration','sentbyte','rcvdbyte','sentpkt','rcvdpkt','sentdelta','rcvddelta','countips'):
            event[key] = number(d, key)
        result.append(event)
    return {'schema_version':'2.0','target':'DMZ-WEB-01','events':result,'rejected_rows':errors,
            'source_counts':{k:len(v) for k,v in batches.items()}, 'privacy':'case-local aliases; raw payload content omitted'}

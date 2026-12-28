# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Fixed FortiGate SPL field extraction, independent of automatic KV extraction.

Only internal allowlisted keys enter regex templates; aliases avoid collisions with
installed add-ons. The syntax requires acceptance testing on the target Splunk.
"""
FIELDS={'srcip','dstip','tranip','subtype','action','dstport','srcport','tranport','srcintfrole','utmaction','sentbyte','rcvdbyte','devid','vd','sessionid','proto','policyid','severity','attack','attackid','trandisp'}


def regex(field):
    if field not in FIELDS:raise ValueError('Unrecognized extraction field')
    return rf'\b{field}="?(?P<fg_{field}>[^\s"]+)'


def extract(field):
    # Python and PCRE named-group syntax differ; escape quotes for the SPL string.
    pattern=regex(field).replace('(?P<','(?<').replace('"',r'\"')
    return f'| rex field=_raw "{pattern}"'


def extraction(*fields):return '\n'.join(extract(f) for f in fields)

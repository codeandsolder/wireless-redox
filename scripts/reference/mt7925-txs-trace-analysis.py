# SPDX-License-Identifier: GPL-2.0-only
"""Analyze stock TXS prefixes and independent TX-free counters; no RF unit assumptions."""
import argparse
import collections as c
import hashlib
import json
import re
import statistics as stat
from pathlib import Path

ROW = re.compile(r'^\s*(.*?)\s+\[(\d+)\]\s+\S+\s+(\d+)\.(\d{6}): mt7925_lab_(txs_wire|txs|txfree|txdesc): (.*)$')
COUNTS = re.compile(r'^# entries-in-buffer/entries-written:\s+(\d+)/(\d+)\s+#P:(\d+)\s*$', re.M)
LOSS = re.compile(r'^(overrun|commit overrun|dropped events):[ \t]+(\d+)$', re.M)
EVENT = re.compile(r'^\s*.*?\s+\[\d+\]\s+\S+\s+\d+\.\d{6}: ')
WORD = re.compile(r'(\w+)=(\d+)')
MASK = (1 << 32)-1

def distribution(values):
    if not values:
        return None
    data = sorted(values)
    def quantile(p):
        return data[round((len(data)-1)*p)]
    return dict(n=len(data), minimum=data[0], p05=quantile(.05), median=stat.median(data),
                p95=quantile(.95), maximum=data[-1])

def hist(values):
    return dict(sorted(c.Counter(values).items()))

def delay_hypotheses(rows):
    """Test candidate code units against host descriptor-to-report gaps.

    This is not a calibrated RF latency. The host trace includes queueing,
    transport and interrupt service, and an individual code may be invalid.
    """
    result = {}
    for unit in (1, 4, 8, 16, 32, 64):
        residuals = [row['gap_us'] - unit * row['delay'] for row in rows]
        result[unit] = dict(
            host_residual_us=distribution(residuals),
            negative=sum(value < 0 for value in residuals),
            within_1ms=sum(0 <= value <= 1000 for value in residuals),
        )
    return result


def analyze(path):
    raw = path.read_bytes()
    source = raw.decode()
    before, separator, body = source.partition('\nTRACE_DATA\n')
    body, end, cleanup = body.partition('\nTRACE_END\n')
    _, stats, stats_body = before.partition('\nTRACE_STATS\n')
    totals = COUNTS.search(body)
    loss = LOSS.findall(stats_body)
    # Require the complete capture envelope, all per-CPU loss counters,
    # and the actual number of event rows. A truncated file is not evidence.
    if (
        not separator or not end or not stats or not totals
        or totals[1] != totals[2]
        or any(int(value) != 0 for _, value in loss)
        or c.Counter(name for name, _ in loss)
           != {name: int(totals[3]) for name in ('overrun', 'commit overrun', 'dropped events')}
        or not re.search(r'^TRACE_CLOCK .*\[mono\]', before, re.M)
        or not cleanup.startswith('TRACE_CLEANUP rc=0')
        or sum(bool(EVENT.match(line)) for line in body.splitlines()) != int(totals[1])
    ):
        raise ValueError(f'{path}: incomplete trace, loss or clock identity unqualified')
    # The wire trace is before the lookup; the matching trace is after
    # successful stock skb lookup. Join adjacent wire/match on the same
    # execution context, exact WCID/PID/word0. No guessed cross-CPU match.
    pending = {}
    descriptors = c.defaultdict(list)
    wire, accepted, txfree, descriptor_gaps = [], [], [], []
    mismatch, ambiguous_descriptor = 0, 0
    for number, line in enumerate(body.splitlines(), before.count("\n") + 3):
        m = ROW.match(line)
        if not m:
            continue
        actor, cpu, sec, usec, name, fields = m.groups()
        t = int(sec)*1000000+int(usec)
        v = {k:int(x) for k,x in WORD.findall(fields)}
        context = (actor,cpu)
        if name == 'txs_wire':
            w = tuple(v[f'word{i}'] for i in range(5))
            row = dict(t=t, line=number, w=w, band=w[2]>>28&3, wcid=w[2]>>16&4095,
                       pid=w[3]>>24, format=w[0]>>23&3, timestamp=w[4], delay=w[2]&65535)
            wire.append(row)
            pending[context] = row
        elif name == 'txdesc':
            if v['pid'] >= 3:
                descriptors[v['wcid'], v['pid']].append((t, number, v))
        elif name == 'txs':
            row = pending.pop(context,None)
            if row is None or (row['wcid'],row['pid'],row['w'][0]) != (v['wcid'],v['pid'],v['word0']):
                mismatch += 1
                continue
            accepted.append(row)
            candidates=descriptors.pop((v['wcid'],v['pid']),[])
            if len(candidates)==1 and candidates[0][0] <= row['t']:
                desc_t, desc_line, desc = candidates[0]
                descriptor_gaps.append(dict(line=row['line'], desc_line=desc_line,
                                            band=row['band'], gap_us=row['t']-desc_t, delay=row['delay'],
                                            desc_wcid=desc['wcid'], desc_link=desc['link']))
            else:
                ambiguous_descriptor += 1
        else:
            txfree.append(dict(t=t,line=number,**v))
    by_band = {}
    for band in sorted({r['band'] for r in accepted}):
        rows=[r for r in accepted if r['band']==band]
        pairs=[]
        for a,b in zip(rows,rows[1:]):
            dt=b['t']-a['t']
            if dt<=0 or dt >= 1<<31:
                continue
            ticks=(b['timestamp']-a['timestamp'])&MASK
            # Signed modular residual from nominal one-tick-per-us;
            # never extend a discontinuous clock into a global timestamp.
            residual=(ticks-dt+(1<<31))&MASK
            residual-=1<<31
            pairs.append(dict(from_line=a['line'],to_line=b['line'],host_us=dt,
                              device_delta=ticks,residual_us_at_1MHz=residual))
        near=[p for p in pairs if abs(p['residual_us_at_1MHz'])<=10000]
        jumps=[p for p in pairs if abs(p['residual_us_at_1MHz'])>100000]
        by_band[band]=dict(records=len(rows), format=hist(r['format'] for r in rows),
                          rate_code=hist(r['w'][0]&16383 for r in rows),
                          host_bit=hist(r['w'][0]>>15&1 for r in rows),
                          ack_error=hist(r['w'][0]>>16&7 for r in rows),
                          delay_code=distribution([r['delay'] for r in rows]),
                          pairs=len(pairs), near_1MHz_10ms=len(near),
                          residual_all_us=distribution([p['residual_us_at_1MHz'] for p in pairs]),
                          residual_near_us=distribution([p['residual_us_at_1MHz'] for p in near]),
                          near_long_pair_hz=distribution([p['device_delta']*1000000/p['host_us'] for p in near if p['host_us']>=100000]),
                          discontinuity_over_100ms=jumps)
    txfree_by_wcid={}
    for wcid in sorted({r['wcid'] for r in txfree}):
        rows=[r for r in txfree if r['wcid']==wcid]
        txfree_by_wcid[wcid]=dict(headers=len(rows), count=hist(r['count'] for r in rows),
                                  status=hist(r['status'] for r in rows),
                                  reference_retry_sum=sum(max(0,r['count']-1) for r in rows),
                                  reference_failure_sum=sum(r['status']!=0 for r in rows))
    return dict(path=str(path), sha256=hashlib.sha256(raw).hexdigest(),
                trace_entries=int(totals[1]), raw_reports=len(wire),
                stock_skb_matches=len(accepted), unmatched_lookup_events=mismatch,
                raw_without_stock_match=len(wire)-len(accepted),
                raw_format=hist(r['format'] for r in wire),
                raw_host_bit=hist(r['w'][0]>>15&1 for r in wire),
                raw_hardware_band=hist(r['band'] for r in wire),
                descriptor_candidates_unique=len(descriptor_gaps),
                descriptor_candidates_ambiguous=ambiguous_descriptor,
                descriptor_to_report_host_us=distribution([r['gap_us'] for r in descriptor_gaps]),
                descriptor_gaps=descriptor_gaps,
                delay_hypotheses_us_per_code=delay_hypotheses(descriptor_gaps),
                matched_by_band=by_band,txfree_by_wcid=txfree_by_wcid)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths',nargs='+',type=Path)
    args=parser.parse_args()
    reports = [analyze(path) for path in args.paths]
    result = {
        'runs': reports,
        'pooled_delay_hypotheses_us_per_code': delay_hypotheses(
            [row for report in reports for row in report['descriptor_gaps']]
        ),
    }
    print(json.dumps(result, indent=2))

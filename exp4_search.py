
"""Experiment 4: Search only, Python 3.6 / SS512 / 8 processes.
Fixed N, variable AND matches. EMS/BF scan public names over N files,
then perform pairings on candidates only. Baselines retain V2 implementations.
"""
import argparse
import csv
import hashlib
import math
import os
import random
import statistics
import time

from search_bloom_common import (CryptoContext, ConcurrentExecutor, ZR,
    make_keywords, ems_trapdoor_generation, serialize_ems_trapdoor,
    ems_msp_reconstruction_coefficients,
    print_result, split_ranges, _concurrent_worker)

N_WORKERS = 8
TOTAL_FILE_COUNT = 10000
MATCHED_FILE_COUNTS = [50, 100, 150, 200, 250]
QUERY_KEYWORDS = 10
CHALLENGE_SIZE = 20
BLOCKS_PER_FILE = 1000
EDI_BLOCKS_PER_KEYWORD = 4
REPEATS = 3
BLOOM_BITS_PER_FILE = 11
BLOOM_HASH_COUNT = 4
BATCHES_PER_WORKER = 4
OUTPUT_CSV = 'exp4_search_two_stage_v3.csv'


CANDIDATE_EXTRA_NUM = 100
CANDIDATE_EXTRA_DEN = 100


def positions(z, m, hash_count=BLOOM_HASH_COUNT):
    return [int.from_bytes(hashlib.sha256(b'EMS-PDP-BF-HASH|' +
            j.to_bytes(2, 'big') + z).digest(), 'big') % m
            for j in range(1, hash_count + 1)]


def build_bloom(td3, hash_count=BLOOM_HASH_COUNT):
    if not td3:
        raise ValueError('Cannot build a Bloom filter for an empty td3 list')
    m = BLOOM_BITS_PER_FILE * len(td3)
    if m <= 0 or hash_count < 1:
        raise ValueError('Invalid Bloom-filter dimensions')
    bf = bytearray((m + 7) // 8)
    for i, digest in enumerate(td3, 1):
        for p in positions(i.to_bytes(8, 'big') + digest, m, hash_count):
            bf[p // 8] |= 1 << (p % 8)
    bf = bytes(bf)
    for i, digest in enumerate(td3, 1):
        if not all(bf[p // 8] & (1 << (p % 8))
                   for p in positions(i.to_bytes(8, 'big') + digest, m,
                                      hash_count)):
            raise RuntimeError('Bloom insertion check failed')
    return bf, m


def prepare_map(pool, tasks, label):
    start = time.perf_counter()
    print('[Setup] {}: {} tasks'.format(label, len(tasks)), flush=True)
    out = []
    pids = set()
    for pid, result in pool.pool.imap_unordered(_concurrent_worker, tasks, chunksize=1):
        out.extend(result)
        pids.add(pid)
        print('  {}/{} workers seen={} elapsed={:.1f}s'.format(
            len(out), sum(t.get('end', 0)-t.get('start', 0) for t in tasks)
            or sum(len(t.get('records', ())) for t in tasks),
            len(pids), time.perf_counter()-start), flush=True)
    return sorted(out, key=lambda row: row[0])


def candidate_count(n, m):
    return min(n, m + (m*CANDIDATE_EXTRA_NUM + CANDIDATE_EXTRA_DEN - 1)
               // CANDIDATE_EXTRA_DEN)


def alternate_names(keywords):
    return tuple(b'other-name|' + name for name, _ in keywords)


def prepare_ems(ctx, pool, n, max_matches, keywords, ranges):
    
    
    names_far = alternate_names(keywords)
    hm = [ctx.serialize(ctx.hash_g1(a+b'|'+b)) for a,b in keywords]
    hn = [ctx.serialize(ctx.hash_g1(a+b'|'+b+b'|NONMATCH')) for a,b in keywords]
    hf = [ctx.serialize(ctx.hash_g1(a+b'|'+b+b'|NONMATCH'))
          for a, (_,b) in zip(names_far, keywords)]
    records = prepare_map(pool, [dict(op='exp4_prepare_two_stage_index_batch',
        start=a, end=b, max_matches=max_matches,
        max_candidates=candidate_count(n,max_matches),
        hs_match=hm, hs_near=hn, hs_far=hf) for a,b in ranges],
        'EMS two-stage index variants (untimed)')
    
    
    indices = sorted(random.SystemRandom().sample(
        range(1, BLOCKS_PER_FILE + 1), CHALLENGE_SIZE
    ))
    td = ems_trapdoor_generation(
        ctx, [], keywords,
        challenge_size=CHALLENGE_SIZE,
        challenge_indices=indices
    )
    alpha = ctx.serialize(td['alpha'])
    td3_rows = prepare_map(pool, [dict(op='exp4_prepare_td3_batch', alpha=alpha,
        records=[(r[0],r[5]) for r in records[a:b]]) for a,b in ranges],
        'td3 for all files (untimed)')
    assert [r[0] for r in td3_rows] == list(range(n))
    td3 = [r[1] for r in td3_rows]
    if len(td3) != n:
        raise RuntimeError('td3 count does not equal the total file count N')
    bf, bits = build_bloom(td3, BLOOM_HASH_COUNT)
    print('[Setup] BF: {} bits, {} bytes, {} inserted'.format(bits,len(bf),n),flush=True)

    
    
    td['td3'] = td3
    exact = serialize_ems_trapdoor(ctx, td, include_td3=True,
                                   include_gamma=False)
    bloom = serialize_ems_trapdoor(ctx, td, bloom_filter=bf,
        bloom_bits=bits, bloom_hash_count=BLOOM_HASH_COUNT,
        include_td3=False, include_gamma=False)
    if 'td3' in bloom or 'BF' in exact or len(exact['td3']) != n:
        raise RuntimeError('Invalid challenge separation')
    return records, exact, bloom, bf, bits


def prepare_edi(ctx, keywords, n, max_matches):
    
    
    tokens = [ctx.prf(ctx.edi_key, a+b'|'+b) for a,b in keywords]
    other_tokens = [ctx.prf(ctx.edi_key, a+b'|'+b+b'|NONMATCH') for a,b in keywords]
    
    postings = [[(i, tuple(1+((i+k*EDI_BLOCKS_PER_KEYWORD+j)%BLOCKS_PER_FILE)
                for j in range(EDI_BLOCKS_PER_KEYWORD))) for i in range(n)]
                for k in range(len(keywords))]
    return tokens, other_tokens, postings


def edi_tasks(edi, m):
    tokens, other, postings = edi
    
    
    full = {t: posts[:m] for t, posts in zip(tokens,postings)}
    full.update({t: posts[m:] for t,posts in zip(other,postings)})
    return [dict(op='exp4_edi_postings', trap=t, table={t:full[t]}) for t in tokens]


def prepare_oneproof(pool, keywords, max_matches):
    print('[Setup] OneProof query-reachable chains, once (untimed)',flush=True)
    results = pool.map([dict(op='build_oneproof_keyword_index', keyword=kw,
                         file_count=max_matches) for kw in keywords])
    chains = []
    for _keyword, token, latest, rows in results:
        if len(rows) != max_matches:
            raise RuntimeError(
                'OneProof index row count mismatch: expected {}, got {}'.format(
                    max_matches, len(rows)
                )
            )
        if not rows or latest is None:
            raise RuntimeError('OneProof index returned an empty state chain')

        
        
        
        states = [rows[i+1][2] for i in range(len(rows)-1)] + [latest]
        if len(states) != max_matches or any(value is None for value in states):
            raise RuntimeError('OneProof prefix-state reconstruction failed')
        if states[-1] != latest:
            raise RuntimeError('OneProof latest-state mismatch')

        
        
        token_keys = [row[0] for row in rows]
        if len(set(token_keys)) != len(token_keys):
            raise RuntimeError('Duplicate OneProof state-token key in setup')
        chains.append((token, rows, states))
    return chains


def one_tasks(chains, m):
    return [dict(op='exp4_oneproof_chain', T=token, state=states[m-1],
                 database={key:(fid,previous,tag) for key,fid,previous,tag in rows[:m]})
            for token,rows,states in chains]


def ems_inputs(records, keywords, m):
    """Untimed synthetic dataset materialization; no filtering is done here.

    All N files have K distinct public names with corresponding ct1 values.
    First M have true query name/value pairs. The next C-M have the same
    names but all wrong hidden values; the rest have other names and values.
    This keeps each baseline queried keyword's posting list at M.
    """
    names = tuple(name for name, _ in keywords)
    far_names = alternate_names(keywords)
    c = candidate_count(len(records), m)
    result = []
    for i, match, near, far, ct2, _ct3 in records:
        if i < m:
            public_names, ct1 = names, match
        elif i < c:
            public_names, ct1 = names, near
        else:
            public_names, ct1 = far_names, far
        if ct1 is None or len(ct1) != len(public_names):
            raise RuntimeError('Missing or misaligned ct1 data')
        result.append((i, dict(zip(public_names, ct1)), ct2))
    return result


def search_ems(ctx, pool, payload, records, workers):
    """CS sees public challenge and full server index, not expected M/C.

    For the fixed K-of-K AND policy, all K rows must be present; every
    candidate has the same satisfying row set A, so the reconstruction
    coefficients and numerator can be computed once per search.
    """
    start = time.perf_counter()
    names = tuple(payload['keyword_names'])  
    required = frozenset(names)
    if len(required) != len(names) or len(names) != len(payload['M']):
        raise ValueError('Invalid public keyword/MSP row mapping')
    bf = payload.get('BF')
    td3 = payload.get('td3')
    if (bf is None) == (td3 is None):
        raise ValueError('Expected exactly one of td3 and BF')
    if td3 is not None and len(td3) != len(records):
        raise ValueError('td3 length mismatch')
    
    candidates = [(i, by_name, ct2) for i,by_name,ct2 in records
                  if required.issubset(by_name)]
    scan_ms = (time.perf_counter()-start)*1000
    
    
    start = time.perf_counter()
    tasks = []
    output = []
    if candidates:
        gamma_values = ems_msp_reconstruction_coefficients(
            ctx, payload['M'], payload['pi'])
        if len(payload['td2']) != len(gamma_values):
            raise ValueError('td2 count does not match MSP rows')
        gamma_bytes = [ctx.serialize(g) for g in gamma_values]
        numerator = ctx.identity_g1()
        for td2_value, gamma_value in zip(payload['td2'], gamma_values):
            numerator *= ctx.group.deserialize(td2_value) ** gamma_value
        num = ctx.serialize(numerator)
        candidate_rows = [(i, [by_name[name] for name in names], ct2,
                           None if bf is not None else td3[i])
                          for i,by_name,ct2 in candidates]
        for a,b in split_ranges(len(candidate_rows), workers*BATCHES_PER_WORKER):
            tasks.append(dict(op='exp4_search_batch', numerator=num,
                td1=payload['td1'], gamma=gamma_bytes,
                records=candidate_rows[a:b], BF=bf,
                m_bits=payload.get('BF_m_bits',0),
                BF_hash_count=payload.get('BF_hash_count',BLOOM_HASH_COUNT)))
        output = pool.map(tasks)
    hits = {i:aux for _,rows in output for i,aux in rows}
    crypto_ms = (time.perf_counter()-start)*1000
    processed = sum(len(t['records']) for t in tasks)
    if processed != len(candidates):
        raise RuntimeError('Candidate dispatch count mismatch')
    metrics = dict(hits=hits, first_round_scanned_files=len(records),
        second_round_candidate_files=processed, pairing_operations=2*processed,
        first_round_ms=scan_ms, second_round_ms=crypto_ms,
        concurrent_tasks=len(tasks))
    return set(hits),metrics,len({pid for pid,_ in output}),processed


def search_postings(pool,tasks,edi=False):
    output=pool.map(tasks)
    groups=[{i for i,_ in rows} if edi else set(rows) for _,rows in output]
    matched=set.intersection(*groups) if groups else set()
    
    return matched,output,len({pid for pid,_ in output}),sum(map(len,groups))


def timed(fn):
    t=time.perf_counter(); result=fn(); return (time.perf_counter()-t)*1000,result


def write_csv(path,rows):
    if rows:
        with open(path,'w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--smoke',action='store_true')
    p.add_argument('--workers',type=int,default=N_WORKERS)
    p.add_argument('--repeats',type=int,default=REPEATS)
    args=p.parse_args()
    if args.workers<1 or args.repeats<1: raise ValueError('workers/repeats must be positive')
    n=100 if args.smoke else TOTAL_FILE_COUNT
    counts=[5,10] if args.smoke else MATCHED_FILE_COUNTS
    k=2 if args.smoke else QUERY_KEYWORDS
    repeats=1 if args.smoke else args.repeats
    if min(counts)<1 or max(counts)>n: raise ValueError('Invalid matched counts')
    workers=args.workers
    ranges=split_ranges(n,workers*BATCHES_PER_WORKER)
    ctx=CryptoContext(); keywords=make_keywords(k)
    summary=[]; raw=[]
    out=OUTPUT_CSV.replace('.csv','_smoke.csv') if args.smoke else OUTPUT_CSV
    print('N={} M={} K={} workers={} batches={} repeats={}'.format(n,counts,k,workers,len(ranges),repeats),flush=True)
    print('Only Search timed; setup and BF construction excluded.',flush=True)
    print('EMS: public-name scan over N, then candidate-only AUX; workload extra candidates = ceil(0.30*M).',flush=True)
    print('EDI-K / OneProof: query-index partition adaptation, unique AND matches.',flush=True)
    with ConcurrentExecutor(ctx,workers) as pool:
        records,exact_payload,bf_payload,bf,bits=prepare_ems(ctx,pool,n,max(counts),keywords,ranges)
        edi=prepare_edi(ctx,keywords,n,max(counts))
        chains=prepare_oneproof(pool,keywords,max(counts))
        for m in counts:
            print('\nMatched files M={} / N={}'.format(m,n),flush=True)
            expected=set(range(m))
            
            
            inputs=ems_inputs(records,keywords,m)
            expected_c=candidate_count(n,m)
            et=edi_tasks(edi,m); ot=one_tasks(chains,m)
            funcs=[('EMS-PDP',lambda:search_ems(ctx,pool,exact_payload,inputs,workers),0),
                   ('EMS-PDP-BF',lambda:search_ems(ctx,pool,bf_payload,inputs,workers),0),
                   ('EDI-K',lambda:search_postings(pool,et,True),len(et)),
                   ('OneProof',lambda:search_postings(pool,ot),len(ot))]
            
            
            for name,fn,_ in funcs:
                _,result=timed(fn)
                if expected-result[0] or (name!='EMS-PDP-BF' and result[0]!=expected):
                    raise RuntimeError(name+' warmup correctness failure')
                if name.startswith('EMS-PDP') and result[3] != expected_c:
                    raise RuntimeError(name+' warmup candidate count mismatch')
            stats={name:[] for name,_,_ in funcs}; results={}
            stage_stats={name:[] for name,_,_ in funcs}
            for r in range(repeats):
                for name,fn,ntasks in funcs[r%4:]+funcs[:r%4]:
                    elapsed,result=timed(fn)
                    found,details,pids,processed=result
                    fp=len(found-expected); fn_count=len(expected-found)
                    if fn_count or (name!='EMS-PDP-BF' and fp):
                        raise RuntimeError(name+' search correctness failure')
                    is_ems=name.startswith('EMS-PDP')
                    if is_ems:
                        if (details['first_round_scanned_files'] != n or
                                processed != expected_c or
                                details['pairing_operations'] != 2*processed):
                            raise RuntimeError(name+' unexpected search workload')
                        ntasks=details['concurrent_tasks']
                        stage_stats[name].append({key:details[key] for key in ('first_round_ms','second_round_ms')})
                    stats[name].append(elapsed)
                    results[name]=(found,pids,processed,fp,fn_count,ntasks)
                    raw.append(dict(total_files_N=n,matched_files_M=m,scheme=name,
                        repeat=r+1,elapsed_ms=elapsed,workers_seen=pids,
                        result_count=len(found),false_positives=fp,false_negatives=fn_count,
                        first_round_scanned_files=n if is_ems else '',
                        second_round_candidate_files=processed if is_ems else '',
                        pairing_operations=details['pairing_operations'] if is_ems else '',
                        first_round_ms=details['first_round_ms'] if is_ems else '',
                        second_round_ms=details['second_round_ms'] if is_ems else '',
                        concurrent_tasks=ntasks))
                    extra=(' | scanned={} candidates={} pairings={}'.format(
                        n,processed,details['pairing_operations']) if is_ems else '')
                    print('  {} repeat {}/{}: {:.3f} ms | workers={}/{} | found={} FP={}{}'.format(
                        name,r+1,repeats,elapsed,pids,workers,len(found),fp,extra),flush=True)
            for name,_,_ in funcs:
                a=stats[name]; found,pids,processed,fp,fn_count,ntasks=results[name]
                st=(statistics.mean(a),statistics.median(a),statistics.stdev(a) if len(a)>1 else 0.0)
                print_result(name,st)
                is_bf=name=='EMS-PDP-BF'
                is_ems=name.startswith('EMS-PDP')
                summary.append(dict(total_files_N=n,matched_files_M=m,query_keywords=k,
                    scheme=name,workers=workers,concurrent_tasks=ntasks,workers_seen_last=pids,
                    processed_files_or_postings=processed,mean_ms=st[0],median_ms=st[1],std_ms=st[2],
                    search_result_count=len(found),false_positives=fp,false_negatives=fn_count,
                    first_round_scanned_files=n if is_ems else '',
                    second_round_candidate_files=processed if is_ems else '',
                    pairing_operations=2*processed if is_ems else '',
                    first_round_mean_ms=statistics.mean(d['first_round_ms'] for d in stage_stats[name]) if is_ems else '',
                    second_round_mean_ms=statistics.mean(d['second_round_ms'] for d in stage_stats[name]) if is_ems else '',
                    observed_fpr=fp/float(processed-m) if is_bf and processed>m else '',
                    global_false_positive_fraction=fp/float(n-m) if is_bf and n>m else '',
                    bloom_bits=bits if is_bf else 0,bloom_bytes=len(bf) if is_bf else 0,
                    theoretical_fpr=(1-math.exp(-BLOOM_HASH_COUNT*float(n)/bits))**BLOOM_HASH_COUNT if is_bf else '',
                    output_type='candidate_files' if is_bf else 'unique_AND_files'))
            write_csv(out,summary);write_csv(out.replace('.csv','_raw.csv'),raw)
    print('Saved:',out,out.replace('.csv','_raw.csv'),flush=True)


if __name__=='__main__':
    main()

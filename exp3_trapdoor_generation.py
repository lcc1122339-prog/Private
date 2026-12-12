
"""
Experiment 3: Trapdoor generation with Bloom-filter-enhanced EMS-PDP.

Design:
- Keep the paper's trapdoor experiment setting N = 1.
- Vary query keyword count from 2 to 20.
- Generate Q={(j, nu_j)}, alpha, y, td1, td2,x and td3,i.
- New EMS-PDP-BF additionally inserts z_i = encode(i) || td3,i into
  a Bloom filter with m = 11*N bits and k = 4 domain-separated SHA-256 hashes.
- td1, each td2,x, and each td3,i are independent worker tasks.
- Index generation is setup and excluded from trapdoor timing.
- The Bloom-filter initialization and insertion ARE included in EMS-PDP-BF
  trapdoor-generation timing.

This script is standalone and does not require bench_common.py.
"""

import argparse
import csv
import hashlib
import hmac
import math
import multiprocessing as mp
import os
import statistics
import time

from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, GT, pair






N_WORKERS = 8
FILE_COUNT = 1                         
KEYWORD_COUNTS = list(range(2, 21, 2))
REPEATS = 5
CHALLENGE_SIZE = 20
BLOCKS_PER_FILE = 1000

BLOOM_BITS_PER_FILE = 11               
BLOOM_HASH_COUNT = 4                   

OUTPUT_CSV = "exp3_trapdoor_generation_bloom.csv"
OUTPUT_RAW_CSV = "exp3_trapdoor_generation_bloom_raw.csv"






class CryptoContext:
    def __init__(self):
        self.group = PairingGroup("SS512")

        self.g = self.group.random(G1)
        self.u = self.group.random(G1)
        self.l = self.group.random(G1)

        self.s = self.random_nonzero_zr()
        self.b = self.random_nonzero_zr()
        self.sk = self.random_nonzero_zr()
        self.pk = self.g ** self.sk
        self.rs = self.g ** self.s
        self.gt_generator = pair(self.g, self.g)

        self.mk = os.urandom(32)
        self.edi_key = os.urandom(32)

    def random_zr(self):
        return self.group.random(ZR)

    def random_nonzero_zr(self):
        value = self.group.random(ZR)
        while value == 0:
            value = self.group.random(ZR)
        return value

    def serialize(self, value):
        return bytes(self.group.serialize(value))

    def hash_zr(self, data):
        value = self.group.hash(data, ZR)
        if value == 0:
            return self.group.init(ZR, 1)
        return value

    def hash_g1(self, data):
        return self.group.hash(data, G1)

    def hash_gt(self, value):
        
        return hashlib.sha256(self.serialize(value)).digest()






def make_keywords(count):
    return [
        (
            ("keyword-name-{}".format(i)).encode("utf-8"),
            ("keyword-value-{}".format(i)).encode("utf-8")
        )
        for i in range(count)
    ]


def ems_index_generation(ctx, file_count, keywords):
    """
    Minimal faithful setup for the trapdoor experiment.
    The trapdoor's td3,i requires ct3,i; other index fields are also
    generated to keep the setup consistent with the existing benchmark.
    This function is deliberately outside the timed region.
    """
    records = []

    for file_index in range(file_count):
        fid = ("file-{}".format(file_index)).encode("ascii")
        eta = ctx.hash_zr(
            b"file-abstract|" + fid + ctx.serialize(ctx.s)
        )
        s_eta = ctx.s * eta

        ct1 = []
        for name, value in keywords:
            h_keyword = ctx.hash_g1(name + b"|" + value)
            ct1.append(h_keyword ** s_eta)

        ct2 = ctx.g ** (ctx.b * s_eta)
        ct3 = ctx.gt_generator ** s_eta

        records.append({
            "fid": fid,
            "eta": eta,
            "ct1": ct1,
            "ct2": ct2,
            "ct3": ct3,
        })

    return records






def build_msp(ctx, keyword_count):
    """
    K-of-K AND policy:
      M_x = (1, x, x^2, ..., x^(K-1)), x=1,...,K.
    pi is the 1-based row-to-keyword mapping.
    Lagrange reconstruction coefficients are included in the timed setup,
    matching the previous Experiment 3 implementation.
    """
    group = ctx.group
    xs = list(range(1, keyword_count + 1))

    matrix = []
    for x in xs:
        x_zr = group.init(ZR, x)
        power = group.init(ZR, 1)
        row = []
        for _ in range(keyword_count):
            row.append(power)
            power *= x_zr
        matrix.append(row)

    gamma = []
    for i, xi in enumerate(xs):
        coefficient = group.init(ZR, 1)
        for j, xj in enumerate(xs):
            if i == j:
                continue
            numerator = group.init(ZR, -xj)
            denominator = group.init(ZR, xi - xj)
            coefficient *= numerator / denominator
        gamma.append(coefficient)

    pi = list(range(1, keyword_count + 1))
    return matrix, pi, gamma






_W_GROUP = None
_W_G = None


def _worker_init(serialized_g, ready_queue):
    global _W_GROUP, _W_G
    _W_GROUP = PairingGroup("SS512")
    _W_G = _W_GROUP.deserialize(serialized_g)
    ready_queue.put(os.getpid())


def _w_ser(value):
    return bytes(_W_GROUP.serialize(value))


def _w_deser(value):
    return _W_GROUP.deserialize(value)


def _w_random_nonzero_zr():
    value = _W_GROUP.random(ZR)
    while value == 0:
        value = _W_GROUP.random(ZR)
    return value


def _worker_task(task):
    """
    Each task returns its worker PID so the benchmark can report how many
    distinct workers actually performed work. Charm elements cross process
    boundaries only as serialized bytes.
    """
    op = task["op"]
    pid = os.getpid()

    if op == "ems_td1":
        V = _w_deser(task["V"])
        return {
            "kind": "td1",
            "value": _w_ser(_W_G ** V),
            "pid": pid,
        }

    if op == "ems_td2":
        row = [_w_deser(x) for x in task["M_row"]]
        y = [_w_deser(x) for x in task["y"]]
        V = _w_deser(task["V"])
        b_inv = _w_deser(task["b_inv"])

        
        lam = _W_GROUP.init(ZR, 0)
        for matrix_value, y_value in zip(row, y):
            lam += matrix_value * y_value

        
        
        h_keyword = _W_GROUP.hash(
            task["name"] + b"|" + task["value"],
            G1
        )
        td2_x = (
            (_W_G ** lam) * (h_keyword ** V)
        ) ** b_inv

        return {
            "kind": "td2",
            "index": task["index"],
            "value": _w_ser(td2_x),
            "pid": pid,
        }

    if op == "ems_td3":
        ct3 = _w_deser(task["ct3"])
        alpha = _w_deser(task["alpha"])
        gt_value = ct3 ** alpha

        
        td3 = hashlib.sha256(_w_ser(gt_value)).digest()

        return {
            "kind": "td3",
            "index": task["index"],
            "value": td3,
            "pid": pid,
        }

    if op == "edi_trapdoor_keyword":
        token = hmac.new(
            task["edi_key"],
            task["name"] + b"|" + task["value"],
            hashlib.sha256
        ).digest()
        return {"kind": "edi", "index": task["index"],
                "value": token, "pid": pid}

    if op == "oneproof_trapdoor_keyword":
        keyword = task["name"] + b"|" + task["value"]
        token = hmac.new(
            task["mk"], keyword, hashlib.sha256
        ).digest()

        state = _w_random_nonzero_zr()
        state_bytes = _w_ser(state)
        state_token = _W_GROUP.hash(token + state_bytes, G1)

        return {
            "kind": "oneproof",
            "index": task["index"],
            "token": token,
            "state": state_bytes,
            "state_token": _w_ser(state_token),
            "pid": pid,
        }

    raise ValueError("Unknown worker operation: {}".format(op))






def bloom_hash_positions(z_value, m_bits, hash_count=BLOOM_HASH_COUNT):
    """
    Instantiate h_1,...,h_k as independent domain-separated SHA-256 hashes:
      h_j(z) = SHA256("EMS-PDP-BF" || j || z) mod m.
    The user-specified logical Bloom-filter length is m = 11*N bits.
    """
    if m_bits <= 0:
        raise ValueError("Bloom filter length must be positive")

    positions = []
    for j in range(1, hash_count + 1):
        domain = b"EMS-PDP-BF-HASH|" + j.to_bytes(2, "big")
        digest = hashlib.sha256(domain + z_value).digest()
        positions.append(int.from_bytes(digest, "big") % m_bits)
    return positions


def bloom_set(bit_array, bit_index):
    bit_array[bit_index // 8] |= (1 << (bit_index % 8))


def bloom_test(bit_array, bit_index):
    return bool(bit_array[bit_index // 8] & (1 << (bit_index % 8)))


def build_bloom_filter(td3_items, file_count):
    """
    Insert z_i = encode_u64(i) || td3_i for i=1,...,N.
    Logical size: m=11*N bits; physical storage is bit-packed.
    """
    m_bits = BLOOM_BITS_PER_FILE * file_count
    bit_array = bytearray((m_bits + 7) // 8)
    inserted = []
    all_positions = []

    for file_index, td3_value in td3_items:
        
        z_value = int(file_index).to_bytes(8, "big") + td3_value
        positions = bloom_hash_positions(z_value, m_bits)

        for position in positions:
            bloom_set(bit_array, position)

        inserted.append(z_value)
        all_positions.append(positions)

    return bytes(bit_array), m_bits, inserted, all_positions


def bloom_contains(bit_array, m_bits, z_value):
    return all(
        bloom_test(bit_array, position)
        for position in bloom_hash_positions(z_value, m_bits)
    )


def theoretical_bloom_fpr(file_count, m_bits, hash_count):
    if file_count <= 0 or m_bits <= 0:
        return 0.0
    return (1.0 - math.exp(
        -float(hash_count * file_count) / float(m_bits)
    )) ** hash_count






def run_ems_trapdoor_session(ctx, pool, records, keywords,
                             challenge_size, blocks_per_file):
    """
    Generate one fresh EMS-PDP session.

    core_ms:
      MSP/policy data, alpha, y, random Q, V, td1, td2,x and td3,i.
    bf_build_ms:
      initialize the m-bit Bloom filter and insert all z_i.
    total_ms:
      complete new EMS-PDP-BF trapdoor generation.

    The original EMS-PDP time is core_ms. The new EMS-PDP-BF time is
    total_ms, so the Bloom-filter overhead is measured explicitly.
    """
    start = time.perf_counter()
    keyword_count = len(keywords)
    file_count = len(records)

    
    matrix, pi, gamma = build_msp(ctx, keyword_count)

    
    alpha = ctx.random_nonzero_zr()
    y = [alpha] + [
        ctx.random_zr() for _ in range(max(0, keyword_count - 1))
    ]

    
    if challenge_size > blocks_per_file:
        raise ValueError("CHALLENGE_SIZE cannot exceed BLOCKS_PER_FILE")
    selected_positions = sorted(
        __import__("random").SystemRandom().sample(
            range(1, blocks_per_file + 1), challenge_size
        )
    )

    challenge = []
    V = ctx.group.init(ZR, 0)
    for block_index in selected_positions:
        nu_j = ctx.random_nonzero_zr()
        challenge.append((block_index, nu_j))
        V += nu_j

    b_inv = ctx.group.init(ZR, 1) / ctx.b

    
    tasks = [{
        "op": "ems_td1",
        "V": ctx.serialize(V),
    }]

    for x, (name, value) in enumerate(keywords, start=1):
        tasks.append({
            "op": "ems_td2",
            "index": x,
            "name": name,
            "value": value,
            "M_row": [ctx.serialize(v) for v in matrix[x - 1]],
            "y": [ctx.serialize(v) for v in y],
            "V": ctx.serialize(V),
            "b_inv": ctx.serialize(b_inv),
        })

    for file_index, record in enumerate(records, start=1):
        tasks.append({
            "op": "ems_td3",
            "index": file_index,
            "ct3": ctx.serialize(record["ct3"]),
            "alpha": ctx.serialize(alpha),
        })

    worker_results = pool.map(_worker_task, tasks, chunksize=1)

    td1 = None
    td2 = {}
    td3_items = []
    worker_pids = set()

    for result in worker_results:
        worker_pids.add(result["pid"])
        if result["kind"] == "td1":
            td1 = result["value"]
        elif result["kind"] == "td2":
            td2[result["index"]] = result["value"]
        elif result["kind"] == "td3":
            td3_items.append((result["index"], result["value"]))

    td3_items.sort(key=lambda item: item[0])

    if td1 is None or len(td2) != keyword_count or len(td3_items) != file_count:
        raise RuntimeError("Incomplete EMS-PDP trapdoor task results")

    
    core_end = time.perf_counter()
    core_ms = (core_end - start) * 1000.0

    
    bf_start = time.perf_counter()
    bloom_bytes, m_bits, inserted_values, positions = build_bloom_filter(
        td3_items, file_count
    )

    
    for z_value in inserted_values:
        if not bloom_contains(bloom_bytes, m_bits, z_value):
            raise RuntimeError("Bloom filter false negative detected")

    
    serialized_matrix = [
        [ctx.serialize(value) for value in row]
        for row in matrix
    ]
    n_pi = [keywords[index - 1][0] for index in pi]

    td_bf = {
        "M": serialized_matrix,
        "pi": pi,
        "n_pi": n_pi,
        "td1": td1,
        "td2": [td2[x] for x in range(1, keyword_count + 1)],
        "BF": bloom_bytes,
        "BF_m_bits": m_bits,
        "BF_hash_count": BLOOM_HASH_COUNT,
    }
    Q_serialized = [
        (index, ctx.serialize(nu))
        for index, nu in challenge
    ]
    chal_bf = {
        "td_BF": td_bf,
        "Q": Q_serialized,
    }

    bf_end = time.perf_counter()
    bf_build_ms = (bf_end - bf_start) * 1000.0
    total_ms = (bf_end - start) * 1000.0

    
    td_original = {
        "M": serialized_matrix,
        "pi": pi,
        "n_pi": n_pi,
        "td1": td1,
        "td2": [td2[x] for x in range(1, keyword_count + 1)],
        "td3": [value for _, value in td3_items],
    }
    chal_original = {
        "td": td_original,
        "Q": Q_serialized,
    }

    
    gamma_serialized = [ctx.serialize(value) for value in gamma]

    return {
        "core_ms": core_ms,
        "bf_build_ms": bf_build_ms,
        "total_ms": total_ms,
        "worker_pids": worker_pids,
        "task_count": len(tasks),
        "td_original": td_original,
        "chal_original": chal_original,
        "td_BF": td_bf,
        "chal_BF": chal_bf,
        "td3_items": td3_items,
        "gamma": gamma_serialized,
        "bf_set_bits": sum(bin(value).count("1") for value in bloom_bytes),
        "bf_m_bits": m_bits,
        "bf_positions": positions,
    }






def run_edi_trapdoor_once(pool, ctx, keywords):
    start = time.perf_counter()
    tasks = [
        {
            "op": "edi_trapdoor_keyword",
            "index": index,
            "name": name,
            "value": value,
            "edi_key": ctx.edi_key,
        }
        for index, (name, value) in enumerate(keywords, start=1)
    ]
    results = pool.map(_worker_task, tasks, chunksize=1)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "elapsed_ms": elapsed_ms,
        "worker_pids": {result["pid"] for result in results},
        "task_count": len(tasks),
        "trapdoors": [result["value"] for result in results],
    }


def run_oneproof_trapdoor_once(pool, ctx, keywords):
    start = time.perf_counter()
    tasks = [
        {
            "op": "oneproof_trapdoor_keyword",
            "index": index,
            "name": name,
            "value": value,
            "mk": ctx.mk,
        }
        for index, (name, value) in enumerate(keywords, start=1)
    ]
    results = pool.map(_worker_task, tasks, chunksize=1)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "elapsed_ms": elapsed_ms,
        "worker_pids": {result["pid"] for result in results},
        "task_count": len(tasks),
        "trapdoors": results,
    }






def summarize(samples):
    return (
        statistics.mean(samples),
        statistics.median(samples),
        statistics.stdev(samples) if len(samples) > 1 else 0.0,
    )


def save_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def run_benchmark():
    parser = argparse.ArgumentParser(
        description="Experiment 3: EMS-PDP Bloom-filter trapdoor benchmark"
    )
    parser.add_argument("--workers", type=int, default=N_WORKERS)
    parser.add_argument("--repeats", type=int, default=REPEATS)
    parser.add_argument("--challenge-size", type=int, default=CHALLENGE_SIZE)
    parser.add_argument("--blocks-per-file", type=int, default=BLOCKS_PER_FILE)
    parser.add_argument("--smoke", action="store_true",
                        help="quick correctness run: K=2,4; one repeat; smaller Q")
    args = parser.parse_args()

    if args.workers < 1:
        raise ValueError("--workers must be >= 1")
    if args.repeats < 1:
        raise ValueError("--repeats must be >= 1")
    if args.challenge_size < 1:
        raise ValueError("--challenge-size must be >= 1")
    if args.blocks_per_file < args.challenge_size:
        raise ValueError("--blocks-per-file must be >= --challenge-size")

    keyword_counts = [2, 4] if args.smoke else KEYWORD_COUNTS
    repeats = 1 if args.smoke else args.repeats
    challenge_size = min(args.challenge_size, 5) if args.smoke else args.challenge_size
    blocks_per_file = max(args.blocks_per_file, challenge_size)
    file_count = FILE_COUNT

    ctx = CryptoContext()
    summary_rows = []
    raw_rows = []

    m_bits = BLOOM_BITS_PER_FILE * file_count
    fpr = theoretical_bloom_fpr(
        file_count, m_bits, BLOOM_HASH_COUNT
    )

    print("=" * 78)
    print("Experiment 3: Trapdoor Generation with Bloom Filter (SS512)")
    print("Workers              :", args.workers)
    print("Files N              :", file_count, "(fixed; preserve original N=1 setting)")
    print("Keyword counts       :", keyword_counts)
    print("Repeats              :", repeats)
    print("Challenge size       :", challenge_size)
    print("Blocks per file      :", blocks_per_file)
    print("Bloom filter length  : m = 11*N =", m_bits, "logical bits")
    print("Bloom hash functions :", BLOOM_HASH_COUNT)
    print("Bloom packed bytes   :", (m_bits + 7) // 8)
    print("Approx. theoretical FPR: {:.6f}%".format(fpr * 100.0))
    print("Timing               : full trapdoor; BF init + insertion included")
    print("Excluded             : index generation and worker startup")
    print("=" * 78)

    mp_context = mp.get_context("spawn")
    ready_queue = mp_context.Queue()
    pool = mp_context.Pool(
        processes=args.workers,
        initializer=_worker_init,
        initargs=(ctx.serialize(ctx.g), ready_queue)
    )

    try:
        ready_pids = [
            ready_queue.get(timeout=120)
            for _ in range(args.workers)
        ]
        print("[Concurrent] {} workers ready: {}".format(
            len(set(ready_pids)), sorted(set(ready_pids))
        ))

        for keyword_count in keyword_counts:
            keywords = make_keywords(keyword_count)

            
            
            records = ems_index_generation(ctx, file_count, keywords)

            print("\n" + "-" * 78)
            print("Query keywords =", keyword_count)

            ems_core_samples = []
            ems_bf_samples = []
            bf_insert_samples = []
            ems_workers_seen = []
            ems_task_count = 0
            bf_set_bits_samples = []

            for repeat_index in range(repeats):
                result = run_ems_trapdoor_session(
                    ctx, pool, records, keywords,
                    challenge_size, blocks_per_file
                )
                ems_core_samples.append(result["core_ms"])
                ems_bf_samples.append(result["total_ms"])
                bf_insert_samples.append(result["bf_build_ms"])
                ems_workers_seen.append(len(result["worker_pids"]))
                ems_task_count = result["task_count"]
                bf_set_bits_samples.append(result["bf_set_bits"])

                print(
                    "  EMS session repeat {}/{}: core={:.3f} ms, "
                    "BF insertion={:.3f} ms, total={:.3f} ms, "
                    "workers seen={}/{}".format(
                        repeat_index + 1, repeats,
                        result["core_ms"], result["bf_build_ms"],
                        result["total_ms"],
                        len(result["worker_pids"]), args.workers
                    ),
                    flush=True
                )

            ems_core_stats = summarize(ems_core_samples)
            ems_bf_stats = summarize(ems_bf_samples)
            bf_insert_stats = summarize(bf_insert_samples)

            print_result = lambda name, stats: print(
                "{:<24} mean={:.6f} ms, median={:.6f} ms, std={:.6f} ms".format(
                    name, stats[0], stats[1], stats[2]
                ),
                flush=True
            )

            print_result("EMS-PDP", ems_core_stats)
            print_result("EMS-PDP-BF", ems_bf_stats)
            print_result("BF init + insertion", bf_insert_stats)

            for scheme, stats, extra in [
                ("EMS-PDP", ems_core_stats, {
                    "bf_build_mean_ms": 0.0,
                    "bf_m_bits": 0,
                    "bf_hash_count": 0,
                    "bf_set_bits_mean": 0.0,
                    "theoretical_fpr": 0.0,
                }),
                ("EMS-PDP-BF", ems_bf_stats, {
                    "bf_build_mean_ms": bf_insert_stats[0],
                    "bf_m_bits": m_bits,
                    "bf_hash_count": BLOOM_HASH_COUNT,
                    "bf_set_bits_mean": statistics.mean(bf_set_bits_samples),
                    "theoretical_fpr": fpr,
                }),
            ]:
                summary_rows.append({
                    "files_N": file_count,
                    "query_keywords": keyword_count,
                    "challenge_size": challenge_size,
                    "blocks_per_file": blocks_per_file,
                    "scheme": scheme,
                    "workers": args.workers,
                    "concurrent_tasks": ems_task_count,
                    "workers_seen_mean": statistics.mean(ems_workers_seen),
                    "mean_ms": stats[0],
                    "median_ms": stats[1],
                    "std_ms": stats[2],
                    **extra
                })

            for repeat_index, (core_ms, total_ms, bf_ms, workers_seen,
                               set_bits) in enumerate(zip(
                                   ems_core_samples, ems_bf_samples,
                                   bf_insert_samples, ems_workers_seen,
                                   bf_set_bits_samples
                               ), start=1):
                raw_rows.append({
                    "files_N": file_count,
                    "query_keywords": keyword_count,
                    "scheme": "EMS-PDP",
                    "repeat": repeat_index,
                    "elapsed_ms": "{:.6f}".format(core_ms),
                    "bf_build_ms": 0.0,
                    "workers": args.workers,
                    "workers_seen": workers_seen,
                    "concurrent_tasks": ems_task_count,
                    "bf_m_bits": 0,
                    "bf_set_bits": 0,
                })
                raw_rows.append({
                    "files_N": file_count,
                    "query_keywords": keyword_count,
                    "scheme": "EMS-PDP-BF",
                    "repeat": repeat_index,
                    "elapsed_ms": "{:.6f}".format(total_ms),
                    "bf_build_ms": "{:.6f}".format(bf_ms),
                    "workers": args.workers,
                    "workers_seen": workers_seen,
                    "concurrent_tasks": ems_task_count,
                    "bf_m_bits": m_bits,
                    "bf_set_bits": set_bits,
                })

            
            edi_samples = []
            edi_workers_seen = []
            edi_task_count = keyword_count

            for repeat_index in range(repeats):
                result = run_edi_trapdoor_once(pool, ctx, keywords)
                edi_samples.append(result["elapsed_ms"])
                edi_workers_seen.append(len(result["worker_pids"]))
                print(
                    "  EDI-K repeat {}/{}: {:.3f} ms | workers seen={}/{}".format(
                        repeat_index + 1, repeats, result["elapsed_ms"],
                        len(result["worker_pids"]), args.workers
                    ),
                    flush=True
                )

            edi_stats = summarize(edi_samples)
            print_result("EDI-K", edi_stats)
            summary_rows.append({
                "files_N": file_count,
                "query_keywords": keyword_count,
                "challenge_size": challenge_size,
                "blocks_per_file": blocks_per_file,
                "scheme": "EDI-K",
                "workers": args.workers,
                "concurrent_tasks": edi_task_count,
                "workers_seen_mean": statistics.mean(edi_workers_seen),
                "mean_ms": edi_stats[0],
                "median_ms": edi_stats[1],
                "std_ms": edi_stats[2],
                "bf_build_mean_ms": 0.0,
                "bf_m_bits": 0,
                "bf_hash_count": 0,
                "bf_set_bits_mean": 0.0,
                "theoretical_fpr": 0.0,
            })

            for repeat_index, (elapsed, workers_seen) in enumerate(
                zip(edi_samples, edi_workers_seen), start=1
            ):
                raw_rows.append({
                    "files_N": file_count,
                    "query_keywords": keyword_count,
                    "scheme": "EDI-K",
                    "repeat": repeat_index,
                    "elapsed_ms": "{:.6f}".format(elapsed),
                    "bf_build_ms": 0.0,
                    "workers": args.workers,
                    "workers_seen": workers_seen,
                    "concurrent_tasks": edi_task_count,
                    "bf_m_bits": 0,
                    "bf_set_bits": 0,
                })

            
            one_samples = []
            one_workers_seen = []
            one_task_count = keyword_count

            for repeat_index in range(repeats):
                result = run_oneproof_trapdoor_once(pool, ctx, keywords)
                one_samples.append(result["elapsed_ms"])
                one_workers_seen.append(len(result["worker_pids"]))
                print(
                    "  OneProof repeat {}/{}: {:.3f} ms | workers seen={}/{}".format(
                        repeat_index + 1, repeats, result["elapsed_ms"],
                        len(result["worker_pids"]), args.workers
                    ),
                    flush=True
                )

            one_stats = summarize(one_samples)
            print_result("OneProof", one_stats)
            summary_rows.append({
                "files_N": file_count,
                "query_keywords": keyword_count,
                "challenge_size": challenge_size,
                "blocks_per_file": blocks_per_file,
                "scheme": "OneProof",
                "workers": args.workers,
                "concurrent_tasks": one_task_count,
                "workers_seen_mean": statistics.mean(one_workers_seen),
                "mean_ms": one_stats[0],
                "median_ms": one_stats[1],
                "std_ms": one_stats[2],
                "bf_build_mean_ms": 0.0,
                "bf_m_bits": 0,
                "bf_hash_count": 0,
                "bf_set_bits_mean": 0.0,
                "theoretical_fpr": 0.0,
            })

            for repeat_index, (elapsed, workers_seen) in enumerate(
                zip(one_samples, one_workers_seen), start=1
            ):
                raw_rows.append({
                    "files_N": file_count,
                    "query_keywords": keyword_count,
                    "scheme": "OneProof",
                    "repeat": repeat_index,
                    "elapsed_ms": "{:.6f}".format(elapsed),
                    "bf_build_ms": 0.0,
                    "workers": args.workers,
                    "workers_seen": workers_seen,
                    "concurrent_tasks": one_task_count,
                    "bf_m_bits": 0,
                    "bf_set_bits": 0,
                })

    finally:
        pool.close()
        pool.join()
        ready_queue.close()

    save_csv(OUTPUT_CSV, summary_rows)
    save_csv(OUTPUT_RAW_CSV, raw_rows)

    print("\nSaved:", OUTPUT_CSV)
    print("Saved:", OUTPUT_RAW_CSV)


def main():
    mp.freeze_support()
    run_benchmark()


if __name__ == "__main__":
    main()

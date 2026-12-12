
"""Experiment 5: isolated ProofGen / Verify benchmark (SS512, 8 processes).
No IndexGen, TrapdoorGen or Search execution. Prepare mathematically valid
synthetic inputs once per scheme and reuse nested file prefixes.
This is a computation benchmark, not an end-to-end protocol implementation.
OneProof is a sampled adaptation; EDI-K uses benchmark token/encoding choices.
"""
import os
import csv
import hmac
import hashlib
import random
import statistics
import time
import multiprocessing as mp
import argparse
from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, GT, pair

N_WORKERS = 8
MATCHED_FILE_COUNTS = [50, 100, 150, 200, 250]
QUERY_KEYWORDS = 10
BLOCKS_PER_FILE = 1000
CHALLENGE_SIZE = 460
EDI_BLOCKS_PER_KEYWORD = 4

EDI_MODE = "keyword_index"
REPEATS = 3
OUTPUT_CSV = "exp5_proof_verify_only_8core.csv"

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
        x = self.group.random(ZR)
        while x == 0:
            x = self.group.random(ZR)
        return x

    def serialize(self, x):
        return bytes(self.group.serialize(x))

    def deserialize(self, b):
        return self.group.deserialize(b)

    def hash_zr(self, data):
        x = self.group.hash(data, ZR)
        if x == 0:
            return self.group.init(ZR, 1)
        return x

    def hash_g1(self, data):
        return self.group.hash(data, G1)

    def hash_gt(self, x):
        return hashlib.sha256(self.serialize(x)).digest()

    @staticmethod
    def prf(key, data):
        return hmac.new(key, data, hashlib.sha256).digest()

    def identity_g1(self):
        return self.group.init(G1, 1)

    def identity_gt(self):
        return self.group.init(GT, 1)

_W_GROUP = None
_W_PARAMS = None
_W_CTX = None
_W_EMS_HASH_CACHE = {}

def _worker_init(serialized_params, mk, ready_queue):
    """Independent SS512 context; keys shared only within this benchmark."""
    global _W_GROUP, _W_PARAMS, _W_CTX, _W_EMS_HASH_CACHE
    _W_GROUP = PairingGroup("SS512")
    _W_PARAMS = {
        key: _W_GROUP.deserialize(value)
        for key, value in serialized_params.items()
    }
    _W_CTX = CryptoContext.__new__(CryptoContext)
    _W_CTX.group = _W_GROUP
    for key, value in _W_PARAMS.items():
        setattr(_W_CTX, key, value)
    _W_CTX.mk = mk
    _W_EMS_HASH_CACHE = {}
    
    a = _W_GROUP.random(G1)
    x = _W_GROUP.random(ZR)
    _ = a ** x
    _ = pair(a, a)
    _ = _W_GROUP.hash(b"warmup", G1)
    _ = _W_GROUP.hash(b"warmup", ZR)
    ready_queue.put(os.getpid())

def _w_ser(x):
    return bytes(_W_GROUP.serialize(x))

def _w_deser(x):
    return _W_GROUP.deserialize(x)

def _w_hash_zr(data):
    x = _W_GROUP.hash(data, ZR)
    if x == 0:
        return _W_GROUP.init(ZR, 1)
    return x

def _w_hash_g1(data):
    return _W_GROUP.hash(data, G1)

def _w_identity_g1():
    return _W_GROUP.init(G1, 1)

def _op_prf_input(seed, fid, block_index):
    return hmac.new(
        seed,
        fid + b"|" + str(block_index).encode("ascii"),
        hashlib.sha256
    ).digest()

def _worker_task(task):
    """
    Worker operations. All group elements crossing process boundaries
    are serialized bytes; Charm objects are never pickled.
    """
    op = task["op"]

    if op == "prep_ems_file":
        fid = task["fid"]
        
        eta = _w_hash_zr(b"EMS-FILE-ABSTRACT|" + fid + _w_ser(_W_CTX.s))
        g_eta = _W_CTX.g ** eta
        alpha = _w_deser(task["alpha"])
        
        
        aux = _W_CTX.gt_generator ** (_W_CTX.s * eta * alpha)
        data = {}
        for index in task["indices"]:
            h_j = _W_EMS_HASH_CACHE.get(index)
            if h_j is None:
                h_j = _w_hash_g1(b"EMS-BLOCK|" + str(index).encode("ascii"))
                _W_EMS_HASH_CACHE[index] = h_j
            mbar = _W_GROUP.hash(make_block_bytes(fid, index), ZR)
            tag = (g_eta * h_j * (_W_CTX.u ** mbar)) ** _W_CTX.s
            data[index] = (_w_ser(mbar), _w_ser(tag))
        return _w_ser(aux), data

    if op == "prep_oneproof_file":
        fid = task["fid"]
        items = []
        for index in task["indices"]:
            c_i = _W_GROUP.hash(make_block_bytes(fid, index), ZR)
            p_i = _w_hash_zr(_op_prf_input(task["seed"], fid, index))
            h_i = _w_hash_g1(b"ONEPROOF-BLOCK|" + fid + b"|" + str(index).encode("ascii"))
            r_i = (h_i * (_W_CTX.l ** c_i)) ** _W_CTX.sk
            items.append((index, _w_ser(c_i), _w_ser(p_i), _w_ser(r_i)))
        return fid, items

    if op == "prep_oneproof_keyword":
        
        keyword = task["keyword"]
        token = task["token"]
        counts = set(task["counts"])
        previous_h = None
        aggregate = _w_identity_g1()
        snapshots = {}
        for i in range(max(counts)):
            fid = file_id(i)
            state = _W_CTX.random_nonzero_zr()
            h_id = _w_hash_g1(b"ONEPROOF-IDF|" + fid)
            h_current = _w_hash_g1(b"ONEPROOF-STATE|" + _w_ser(state) + token)
            base = h_id * h_current
            if previous_h is not None:
                base = base / previous_h
            aggregate *= base ** _W_CTX.sk
            if i + 1 in counts:
                snapshots[i + 1] = (_w_ser(state), _w_ser(aggregate))
            previous_h = h_current
        return keyword, token, snapshots

    if op == "prep_edi_file":
        fid = task["fid"]
        server_blocks, av_blocks = [], []
        positions_by_keyword = []
        for k in range(len(task["traps"])):
            if task["mode"] == "common_sample":
                positions = task["indices"]
            else:
                seed = int.from_bytes(hashlib.sha256(
                    b"EDI-KEYWORD-POSTINGS|" + fid + b"|" + str(k).encode("ascii")
                ).digest(), "big")
                positions = sorted(random.Random(seed).sample(
                    range(1, task["blocks"] + 1), task["occurrences"]))
            positions_by_keyword.append(positions)
        
        
        if task["mode"] == "common_sample":
            s = [(j, make_block_bytes(fid, j)) for j in task["indices"]]
            a = [(j, make_block_bytes(fid, j)) for j in task["indices"]]
            server_blocks = [s] * len(task["traps"])
            av_blocks = [a] * len(task["traps"])
        else:
            for positions in positions_by_keyword:
                server_blocks.append([(j, make_block_bytes(fid, j)) for j in positions])
                av_blocks.append([(j, make_block_bytes(fid, j)) for j in positions])
        common = {"fid": fid, "traps": task["traps"], "v_values": task["v_values"]}
        server = dict(common, keyword_blocks=server_blocks)
        av = dict(common, keyword_blocks=av_blocks)
        refs = sum(map(len, positions_by_keyword))
        distinct = len(set(j for positions in positions_by_keyword for j in positions))
        return server, av, refs, distinct

    if op == "ems_proof_file":
        mu_i = _W_GROUP.init(ZR, 0)
        sigma_i = _w_identity_g1()

        for nu_b, mbar_b, tag_b in task["items"]:
            nu = _w_deser(nu_b)
            mbar = _w_deser(mbar_b)
            tag = _w_deser(tag_b)
            mu_i += nu * mbar
            sigma_i *= tag ** nu

        return _w_ser(mu_i), _w_ser(sigma_i)

    if op == "ems_verify_h_term":
        index = task["index"]
        nu = _w_deser(task["nu"])
        h_j = _w_hash_g1(
            b"EMS-BLOCK|" + str(index).encode("ascii")
        )
        return _w_ser(h_j ** nu)

    if op == "pairing":
        a = _w_deser(task["a"])
        b = _w_deser(task["b"])
        return _w_ser(pair(a, b))

    if op == "edi_proof_file":
        fid = task["fid"]
        traps = task["traps"]
        v_values = [_w_deser(x) for x in task["v_values"]]
        sk = _w_deser(task["sk"])

        if len(traps) != len(v_values):
            raise ValueError("EDI-K trap/challenge count mismatch")

        if len(task["keyword_blocks"]) != len(traps):
            raise ValueError("EDI-K keyword block-list count mismatch")
        response_product = _w_identity_g1()
        for trap, v, blocks in zip(traps, v_values, task["keyword_blocks"]):
            
            d_ij = b"".join(block_data for _, block_data in blocks)
            x1 = _w_hash_zr(b"EDI-H1-FID|" + fid + trap)
            x2 = _w_hash_zr(b"EDI-H1-DATA|" + d_ij + _w_ser(v))
            base = _w_hash_g1(b"EDI-H2|" + _w_ser(x1 + x2))
            
            response_product *= base ** sk

        return _w_ser(response_product)

    if op == "edi_verify_file":
        fid = task["fid"]
        traps = task["traps"]
        v_values = [_w_deser(x) for x in task["v_values"]]

        if len(traps) != len(v_values):
            raise ValueError("EDI-K trap/challenge count mismatch")

        if len(task["keyword_blocks"]) != len(traps):
            raise ValueError("EDI-K keyword block-list count mismatch")
        base_product = _w_identity_g1()
        for trap, v, blocks in zip(traps, v_values, task["keyword_blocks"]):
            
            d_ij = b"".join(block_data for _, block_data in blocks)
            x1 = _w_hash_zr(b"EDI-H1-FID|" + fid + trap)
            x2 = _w_hash_zr(b"EDI-H1-DATA|" + d_ij + _w_ser(v))
            base = _w_hash_g1(b"EDI-H2|" + _w_ser(x1 + x2))
            base_product *= base

        return _w_ser(base_product)

    if op == "oneproof_proof_file":
        w_a = _W_GROUP.init(ZR, 0)
        u_a = _w_identity_g1()

        for c_b, p_b, r_b in task["items"]:
            c_i = _w_deser(c_b)
            p_i = _w_deser(p_b)
            r_i = _w_deser(r_b)
            w_a += p_i * c_i
            u_a *= r_i ** p_i

        return _w_ser(w_a), _w_ser(u_a)

    if op == "oneproof_verify_file":
        fid = task["fid"]
        seed = task["challenge_seed"]

        
        
        f1_a = _w_identity_g1()
        for index in task["sample_indices"]:
            prf_input = _op_prf_input(seed, fid, index)
            p_i = _w_hash_zr(prf_input)
            h_i = _w_hash_g1(
                b"ONEPROOF-BLOCK|" + fid + b"|" +
                str(index).encode("ascii")
            )
            f1_a *= h_i ** p_i

        f2_a = _w_hash_g1(b"ONEPROOF-IDF|" + fid)
        return _w_ser(f1_a), _w_ser(f2_a)

    raise ValueError("Unknown worker operation: " + str(op))

def _prep_task_with_id(index_task):
    index, task = index_task
    return index, os.getpid(), _worker_task(task)

def prep_map(pool, label, tasks):
    """Ordered results from unordered workers; preparation only, untimed."""
    total = len(tasks)
    if total == 0:
        return []
    print("  [Prepare] {}: {} tasks".format(label, total), flush=True)
    start = time.perf_counter()
    results = [None] * total
    pids = set()
    step = max(1, (total + 7) // 8)
    for done, (idx, pid, result) in enumerate(
            pool.imap_unordered(_prep_task_with_id, enumerate(tasks), chunksize=1), 1):
        results[idx] = result
        pids.add(pid)
        if done % step == 0 or done == total:
            print("  [Progress] {}: {}/{} | workers seen={}/{} | {:.1f} s".format(
                label, done, total, len(pids), N_WORKERS,
                time.perf_counter() - start), flush=True)
    return results

def measure_repeated(operation, repeats):
    """Measure the complete wall-clock operation, including aggregation."""
    samples_ms = []
    last_result = None

    for repeat_index in range(repeats):
        start = time.perf_counter()
        last_result = operation()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        samples_ms.append(elapsed_ms)
        print(
            "    repeat {}/{}: {:.3f} ms".format(
                repeat_index + 1, repeats, elapsed_ms
            ),
            flush=True
        )

    mean_ms = statistics.mean(samples_ms)
    median_ms = statistics.median(samples_ms)
    std_ms = (
        statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0
    )
    return (mean_ms, median_ms, std_ms, samples_ms), last_result

def print_result(label, result):
    mean_ms, median_ms, std_ms = result[:3]
    print(
        "{:<24} mean={:.6f} ms, median={:.6f} ms, std={:.6f} ms".format(
            label, mean_ms, median_ms, std_ms
        ),
        flush=True
    )

def save_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

def make_keywords(count):
    return [
        (
            ("keyword-name-{}".format(i)).encode("utf-8"),
            ("keyword-value-{}".format(i)).encode("utf-8")
        )
        for i in range(count)
    ]

def make_common_sample(blocks_per_file, challenge_size):
    if challenge_size > blocks_per_file:
        raise ValueError(
            "CHALLENGE_SIZE ({}) cannot exceed BLOCKS_PER_FILE ({})".format(
                challenge_size, blocks_per_file
            )
        )
    
    return sorted(random.SystemRandom().sample(
        range(1, blocks_per_file + 1), challenge_size
    ))

def make_block_bytes(fid, block_index):
    """Deterministic synthetic ciphertext-block bytes shared with EDI-K AV."""
    return hashlib.sha256(
        b"SYNTHETIC-CIPHERTEXT-BLOCK|" + fid + b"|" +
        str(block_index).encode("ascii")
    ).digest()

def run_ems_proof_generation(ctx, pool, selected_aux, trapdoor,
                             audit_data, repeats):
    challenge = [(j, ctx.serialize(nu)) for j, nu in trapdoor["Q"]]
    tasks = []
    for file_data in audit_data:
        items = []
        for index, nu_b in challenge:
            mbar, tag = file_data[index]
            items.append((
                nu_b,
                mbar,
                tag
            ))
        tasks.append({"op": "ems_proof_file", "items": items})

    def operation():
        outputs = pool.map(_worker_task, tasks, chunksize=1)

        mu = ctx.group.init(ZR, 0)
        sigma_product = ctx.identity_g1()

        for mu_b, sigma_b in outputs:
            mu += ctx.deserialize(mu_b)
            sigma_product *= ctx.deserialize(sigma_b)

        R = ctx.random_nonzero_zr()
        aux_product = ctx.identity_gt()
        for aux_i in selected_aux:
            aux_product *= aux_i

        proof = {
            "AUX_prime": aux_product ** R,
            "mu": mu,
            "sigma": sigma_product ** R,
            "h": ctx.rs ** R,
            "hs": ctx.rs ** (R * len(audit_data)),
        }
        return proof

    return measure_repeated(operation, repeats)

def run_ems_verification(ctx, pool, trapdoor, proof, repeats):
    h_tasks = [
        {
            "op": "ems_verify_h_term",
            "index": index,
            "nu": ctx.serialize(nu)
        }
        for index, nu in trapdoor["Q"]
    ]

    def operation():
        if proof["h"] == ctx.identity_g1() or proof["hs"] == ctx.identity_g1():
            return False
        h_bytes = pool.map(_worker_task, h_tasks, chunksize=8)
        h_product = ctx.identity_g1()
        for item in h_bytes:
            h_product *= ctx.deserialize(item)

        alpha_inv = ctx.group.init(ZR, 1) / trapdoor["alpha"]
        aux = proof["AUX_prime"] ** alpha_inv

        pairing_tasks = [
            {
                "op": "pairing",
                "a": ctx.serialize(proof["sigma"]),
                "b": ctx.serialize(ctx.g)
            },
            {
                "op": "pairing",
                "a": ctx.serialize(h_product),
                "b": ctx.serialize(proof["hs"])
            },
            {
                "op": "pairing",
                "a": ctx.serialize(ctx.u ** proof["mu"]),
                "b": ctx.serialize(proof["h"])
            },
        ]
        pairing_bytes = pool.map(
            _worker_task, pairing_tasks, chunksize=1
        )

        left = ctx.deserialize(pairing_bytes[0])
        right = (aux ** trapdoor["V"])
        right *= ctx.deserialize(pairing_bytes[1])
        right *= ctx.deserialize(pairing_bytes[2])

        return left == right

    return measure_repeated(operation, repeats)

def edi_make_challenge(ctx, file_count, keywords):
    """
    EDI-K's original challenge uses a random v per file-keyword pair.
    Use that v once with the concatenated keyword-associated blocks.
    """
    traps = [
        ctx.prf(ctx.edi_key, name + b"|" + value)
        for name, value in keywords
    ]

    v_by_file = {}
    for file_index in range(file_count):
        fid = ("file-{}".format(file_index)).encode("ascii")
        v_by_file[fid] = [
            ctx.serialize(ctx.random_nonzero_zr())
            for _ in keywords
        ]

    return traps, v_by_file

def run_edi_proof_generation(ctx, pool, edi_file_tasks, repeats):
    tasks = [
        {
            "op": "edi_proof_file",
            "fid": item["fid"],
            "traps": item["traps"],
            "v_values": item["v_values"],
            "keyword_blocks": item["keyword_blocks"],
            "sk": ctx.serialize(ctx.sk),
        }
        for item in edi_file_tasks
    ]

    def operation():
        response_bytes = pool.map(
            _worker_task, tasks, chunksize=1
        )
        response_product = ctx.identity_g1()
        for encoded in response_bytes:
            response_product *= ctx.deserialize(encoded)
        return response_product

    return measure_repeated(operation, repeats)

def run_edi_verification(ctx, pool, edi_file_tasks, response_proof, repeats):
    tasks = [
        {
            "op": "edi_verify_file",
            "fid": item["fid"],
            "traps": item["traps"],
            "v_values": item["v_values"],
            "keyword_blocks": item["keyword_blocks"],
        }
        for item in edi_file_tasks
    ]

    def operation():
        base_bytes = pool.map(
            _worker_task, tasks, chunksize=1
        )
        base_product = ctx.identity_g1()
        for encoded in base_bytes:
            base_product *= ctx.deserialize(encoded)

        
        
        
        return pair(response_proof, ctx.g) == pair(
            base_product, ctx.pk
        )

    return measure_repeated(operation, repeats)

def run_oneproof_proof_generation(ctx, pool, auth_data, repeats):
    tasks = [
        {
            "op": "oneproof_proof_file",
            "fid": fid,
            "items": [
                (c_b, p_b, r_b)
                for _index, c_b, p_b, r_b in items
            ],
        }
        for fid, items in auth_data.items()
    ]

    def operation():
        outputs = pool.map(
            _worker_task, tasks, chunksize=1
        )
        proof_by_file = {}
        for (fid, _items), (wa_b, ua_b) in zip(
            auth_data.items(), outputs
        ):
            proof_by_file[fid] = (wa_b, ua_b)
        return proof_by_file

    return measure_repeated(operation, repeats)

def run_oneproof_verification(ctx, pool, sample_indices, challenge_seed,
                              one_proof_by_file, latest_states,
                              search_tokens, keyword_proofs, keywords,
                              repeats):
    tasks = []

    for fid, (wa_b, ua_b) in one_proof_by_file.items():
        tasks.append({
            "op": "oneproof_verify_file",
            "fid": fid,
            "sample_indices": sample_indices,
            "challenge_seed": challenge_seed,
            "wa": wa_b,
            "ua": ua_b,
        })

    def operation():
        contributions = pool.map(
            _worker_task, tasks, chunksize=1
        )

        f1 = ctx.identity_g1()
        f2 = ctx.identity_g1()
        aggregate_ua = ctx.identity_g1()
        q = ctx.group.init(ZR, 0)

        for (f1_b, f2_b), (fid, (wa_b, ua_b)) in zip(
            contributions, one_proof_by_file.items()
        ):
            f1 *= ctx.deserialize(f1_b)
            f2 *= ctx.deserialize(f2_b)
            aggregate_ua *= ctx.deserialize(ua_b)
            q += ctx.deserialize(wa_b)

        pairing_tasks = []
        for name, value in keywords:
            keyword = name + b"|" + value
            token = search_tokens[keyword]
            state = latest_states[keyword]

            h_state_token = ctx.hash_g1(
                b"ONEPROOF-STATE|" +
                ctx.serialize(state) + token
            )

            f3 = aggregate_ua * keyword_proofs[keyword]
            right_base = (
                f1 * f2 * h_state_token * (ctx.l ** q)
            )

            pairing_tasks.append({
                "op": "pairing",
                "a": ctx.serialize(f3),
                "b": ctx.serialize(ctx.g),
            })
            pairing_tasks.append({
                "op": "pairing",
                "a": ctx.serialize(right_base),
                "b": ctx.serialize(ctx.pk),
            })

        pair_bytes = pool.map(
            _worker_task, pairing_tasks, chunksize=1
        )

        valid = True
        for index in range(0, len(pair_bytes), 2):
            left = ctx.deserialize(pair_bytes[index])
            right = ctx.deserialize(pair_bytes[index + 1])
            if left != right:
                valid = False
                break

        return valid

    return measure_repeated(operation, repeats)

def file_id(i):
    return ('file-{}'.format(i)).encode('ascii')


def make_ems_inputs(ctx, pool, max_files, indices):
    alpha = ctx.random_nonzero_zr()
    challenge = [(j, ctx.random_nonzero_zr()) for j in indices]
    V = ctx.group.init(ZR, 0)
    for _, nu in challenge:
        V += nu
    while V == 0:
        challenge = [(j, ctx.random_nonzero_zr()) for j in indices]
        V = ctx.group.init(ZR, 0)
        for _, nu in challenge:
            V += nu
    
    td = {'alpha': alpha, 'V': V, 'Q': challenge}
    tasks = [{'op': 'prep_ems_file', 'fid': file_id(i),
              'alpha': ctx.serialize(alpha), 'indices': indices}
             for i in range(max_files)]
    outputs = prep_map(pool, 'EMS-PDP authentication tags + valid AUX', tasks)
    return td, [ctx.deserialize(a) for a, _ in outputs], [d for _, d in outputs]


def make_oneproof_inputs(ctx, pool, max_files, indices, keywords, counts):
    seed = os.urandom(32)
    tasks = [{'op': 'prep_oneproof_file', 'fid': file_id(i),
              'indices': indices, 'seed': seed} for i in range(max_files)]
    auth_data = dict(prep_map(pool, 'OneProof authentication tags', tasks))
    tasks = []
    for name, value in keywords:
        keyword = name + b'|' + value
        tasks.append({'op': 'prep_oneproof_keyword', 'keyword': keyword,
                      'token': ctx.prf(ctx.mk, keyword), 'counts': counts})
    snapshots = {n: ({}, {}) for n in counts}
    tokens = {}
    for keyword, token, items in prep_map(pool, 'OneProof keyword proof inputs', tasks):
        tokens[keyword] = token
        for n, (state, aggregate) in items.items():
            snapshots[n][0][keyword] = ctx.deserialize(state)
            snapshots[n][1][keyword] = ctx.deserialize(aggregate)
    return seed, auth_data, snapshots, tokens


def make_edi_inputs(ctx, pool, max_files, indices, keywords):
    traps, v_by_file = edi_make_challenge(ctx, max_files, keywords)
    tasks = [{'op': 'prep_edi_file', 'fid': file_id(i), 'traps': traps,
              'v_values': v_by_file[file_id(i)], 'indices': indices,
              'mode': EDI_MODE, 'blocks': BLOCKS_PER_FILE,
              'occurrences': EDI_BLOCKS_PER_KEYWORD} for i in range(max_files)]
    outputs = prep_map(pool, 'EDI-K independent data/challenge inputs', tasks)
    return ([x[0] for x in outputs], [x[1] for x in outputs],
            [x[2] for x in outputs], [x[3] for x in outputs])


def record_case(rows, raw_rows, scheme, count, pg, verify, valid,
                sample_id, block_refs, distinct):
    is_edi = scheme == 'EDI-K'
    common = not is_edi or EDI_MODE == 'common_sample'
    for phase, result in [('ProofGen', pg), ('Verify', verify)]:
        meta = {'matched_files': count, 'query_keywords': QUERY_KEYWORDS,
                'blocks_per_file': BLOCKS_PER_FILE, 'scheme': scheme,
                'phase': phase, 'workers': N_WORKERS, 'repeats': REPEATS,
                'audit_mode': EDI_MODE if is_edi else 'pdp_sample',
                'sampled_blocks_per_file': CHALLENGE_SIZE if common else '',
                'sample_id': sample_id if common else '',
                'edi_blocks_per_keyword': (CHALLENGE_SIZE if common else EDI_BLOCKS_PER_KEYWORD) if is_edi else '',
                'audited_block_references': block_refs,
                'distinct_file_block_pairs': distinct,
                'verification_passed': valid}
        rows.append(dict(meta, mean_ms=result[0], median_ms=result[1], std_ms=result[2]))
        for i, elapsed in enumerate(result[3], 1):
            raw_rows.append(dict(meta, repeat=i, elapsed_ms=elapsed))
    print_result(scheme + ' ProofGen', pg)
    print_result(scheme + ' Verify', verify)
    print(scheme + ' verification passed:', valid, flush=True)
    
    save_csv(OUTPUT_CSV, rows)
    raw_path = os.path.splitext(OUTPUT_CSV)[0] + '_raw.csv'
    save_csv(raw_path, raw_rows)
    if not valid:
        raise RuntimeError(scheme + ' verification failed; results are not valid')


def main():
    if not 1 <= CHALLENGE_SIZE <= BLOCKS_PER_FILE:
        raise ValueError('Challenge must be in [1, BLOCKS_PER_FILE]')
    if not 1 <= EDI_BLOCKS_PER_KEYWORD <= BLOCKS_PER_FILE:
        raise ValueError('Invalid EDI_BLOCKS_PER_KEYWORD')
    if not MATCHED_FILE_COUNTS or min(MATCHED_FILE_COUNTS) < 1 or min(N_WORKERS, QUERY_KEYWORDS, REPEATS) < 1:
        raise ValueError('Counts, workers, keywords and repeats must be positive')
    counts = sorted(set(MATCHED_FILE_COUNTS))
    max_files = max(counts)
    ctx = CryptoContext()
    keywords = make_keywords(QUERY_KEYWORDS)
    indices = make_common_sample(BLOCKS_PER_FILE, CHALLENGE_SIZE)
    sample_id = hashlib.sha256(','.join(map(str, indices)).encode('ascii')).hexdigest()[:16]
    worker_params = {k: ctx.serialize(getattr(ctx, k)) for k in
                     ('g', 'u', 'l', 's', 'b', 'sk', 'pk', 'rs', 'gt_generator')}
    rows, raw_rows = [], []
    print('=' * 72)
    print('Experiment 5: ProofGen and Verify ONLY (SS512)')
    print('Workers =', N_WORKERS, '| Matched files =', counts, '| Repeats =', REPEATS)
    print('Query keywords =', QUERY_KEYWORDS, '| Blocks/file =', BLOCKS_PER_FILE)
    print('PDP sample =', CHALLENGE_SIZE, '| EDI mode =', EDI_MODE,
          '| EDI blocks/keyword =', CHALLENGE_SIZE if EDI_MODE == 'common_sample' else EDI_BLOCKS_PER_KEYWORD)
    print('Common sample ID =', sample_id)
    print('No full IndexGen, TrapdoorGen or Search; preparation is untimed.')
    print('=' * 72, flush=True)
    spawn_ctx = mp.get_context('spawn')
    ready = spawn_ctx.Queue()
    try:
        with spawn_ctx.Pool(N_WORKERS, initializer=_worker_init,
                            initargs=(worker_params, ctx.mk, ready)) as pool:
            pids = {ready.get(timeout=120) for _ in range(N_WORKERS)}
            if len(pids) != N_WORKERS:
                raise RuntimeError('Worker initialization mismatch')
            print('[Concurrent] {} workers ready: {}'.format(len(pids), sorted(pids)), flush=True)

            
            
            print('\n[EMS-PDP] Untimed input preparation, once for {} files'.format(max_files), flush=True)
            td, aux, data = make_ems_inputs(ctx, pool, max_files, indices)
            for n in counts:
                print('\n[EMS-PDP] Matched files = {}'.format(n), flush=True)
                print('[ProofGen]', flush=True)
                pg, proof = run_ems_proof_generation(ctx, pool, aux[:n], td, data[:n], REPEATS)
                print('[Verify]', flush=True)
                vf, valid = run_ems_verification(ctx, pool, td, proof, REPEATS)
                record_case(rows, raw_rows, 'EMS-PDP', n, pg, vf, valid,
                            sample_id, n * CHALLENGE_SIZE, n * CHALLENGE_SIZE)
            del td, aux, data, proof

            print('\n[EDI-K] Untimed input preparation, once for {} files'.format(max_files), flush=True)
            server, av, refs, distinct = make_edi_inputs(ctx, pool, max_files, indices, keywords)
            for n in counts:
                print('\n[EDI-K] Matched files = {} | evidence terms = {}'.format(n, n * QUERY_KEYWORDS), flush=True)
                print('[ProofGen]', flush=True)
                pg, proof = run_edi_proof_generation(ctx, pool, server[:n], REPEATS)
                print('[Verify]', flush=True)
                vf, valid = run_edi_verification(ctx, pool, av[:n], proof, REPEATS)
                record_case(rows, raw_rows, 'EDI-K', n, pg, vf, valid,
                            sample_id, sum(refs[:n]), sum(distinct[:n]))
            del server, av, refs, distinct, proof

            print('\n[OneProof] Untimed input preparation, once for {} files'.format(max_files), flush=True)
            seed, data, snapshots, tokens = make_oneproof_inputs(ctx, pool, max_files, indices, keywords, counts)
            for n in counts:
                print('\n[OneProof] Matched files = {}'.format(n), flush=True)
                subset = {file_id(i): data[file_id(i)] for i in range(n)}
                latest, keyword_proofs = snapshots[n]
                print('[ProofGen]', flush=True)
                pg, proof = run_oneproof_proof_generation(ctx, pool, subset, REPEATS)
                print('[Verify]', flush=True)
                vf, valid = run_oneproof_verification(ctx, pool, indices, seed, proof,
                                                       latest, tokens, keyword_proofs, keywords, REPEATS)
                record_case(rows, raw_rows, 'OneProof', n, pg, vf, valid,
                            sample_id, n * CHALLENGE_SIZE, n * CHALLENGE_SIZE)
            del subset, data, snapshots, proof
    finally:
        ready.close()
        ready.join_thread()
    print('\nSaved:', OUTPUT_CSV, 'and raw CSV', flush=True)


if __name__ == '__main__':
    mp.freeze_support()
    parser = argparse.ArgumentParser(description='Isolated proof generation and verification benchmark')
    parser.add_argument('--quick', action='store_true', help='10/20 files, 2 keywords, 460 sample, one repeat')
    parser.add_argument('--smoke', action='store_true', help='8/16 files, 2 keywords, 50 blocks, 5 sampled blocks, one repeat')
    parser.add_argument('--edi-mode', choices=['keyword_index', 'common_sample'], default=EDI_MODE)
    parser.add_argument('--output', default=None, help='summary CSV path')
    args = parser.parse_args()
    EDI_MODE = args.edi_mode
    if args.quick:
        MATCHED_FILE_COUNTS, QUERY_KEYWORDS, REPEATS = [10, 20], 2, 1
        OUTPUT_CSV = 'exp5_proof_verify_only_8core_quick.csv'
    if args.smoke:
        MATCHED_FILE_COUNTS, QUERY_KEYWORDS, REPEATS = [8, 16], 2, 1
        BLOCKS_PER_FILE, CHALLENGE_SIZE = 50, 5
        OUTPUT_CSV = 'exp5_proof_verify_only_8core_smoke.csv'
    if EDI_MODE == 'common_sample':
        OUTPUT_CSV = os.path.splitext(OUTPUT_CSV)[0] + '_common460' + '.csv' if not args.smoke else 'exp5_proof_verify_only_8core_smoke_common.csv'
    if args.output:
        OUTPUT_CSV = args.output
    main()


"""
Shared benchmark helpers for the EMS-PDP evaluation.

Important:
- EMS-PDP operations below follow the equations in Section 5.2 of the supplied paper.
- EDI-K and OneProof are workload-compatible SS512 adaptations for comparison.
  See README.txt for the exact scope and limitations.
"""

import os
import hmac
import hashlib
import csv
import time
import statistics

from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, GT, pair


def as_bytes(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return str(value).encode("utf-8")


class CryptoContext:
    def __init__(self):
        self.group = PairingGroup("SS512")

        self.g = self.group.random(G1)
        self.u = self.group.random(G1)
        self.l = self.group.random(G1)

        self.s = self.random_nonzero_zr()
        self.b = self.random_nonzero_zr()
        self.alpha = self.random_nonzero_zr()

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
        value = self.group.hash(as_bytes(data), ZR)
        if value == 0:
            return self.group.init(ZR, 1)
        return value

    def hash_g1(self, data):
        return self.group.hash(as_bytes(data), G1)

    def hash_gt(self, value):
        return hashlib.sha256(self.serialize(value)).digest()

    @staticmethod
    def prf(key, data):
        return hmac.new(key, as_bytes(data), hashlib.sha256).digest()

    def identity_g1(self):
        return self.group.init(G1, 1)

    def identity_gt(self):
        return self.group.init(GT, 1)

    def product_g1(self, values):
        result = self.identity_g1()
        for value in values:
            result *= value
        return result

    def product_gt(self, values):
        result = self.identity_gt()
        for value in values:
            result *= value
        return result


def benchmark(operation, repeats=3):
    """Return mean, median, std in milliseconds."""
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        operation()
        samples.append((time.perf_counter() - start) * 1000.0)

    mean_ms = statistics.mean(samples)
    median_ms = statistics.median(samples)
    std_ms = statistics.stdev(samples) if len(samples) > 1 else 0.0
    return mean_ms, median_ms, std_ms


def print_result(label, result):
    mean_ms, median_ms, std_ms = result
    print(
        f"{label:<24} mean={mean_ms:.6f} ms, "
        f"median={median_ms:.6f} ms, std={std_ms:.6f} ms"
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
        (f"keyword-name-{i}".encode(), f"keyword-value-{i}".encode())
        for i in range(count)
    ]






def ems_index_generation(ctx, file_count, keywords):
    """
    Implements the EMS-PDP index equations:
      eta_i = H2(F_i || s)
      ct1_i,k = H1(name || value)^(s * eta_i)
      ct2_i = g1^(b * s * eta_i)
      ct3_i = e(g1,g1)^(s * eta_i)
    """
    records = []
    for i in range(file_count):
        fid = f"file-{i}".encode()
        eta = ctx.hash_zr(b"file-abstract|" + fid + ctx.serialize(ctx.s))
        s_eta = ctx.s * eta

        ct1 = []
        for name, value in keywords:
            h = ctx.hash_g1(name + b"|" + value)
            ct1.append(h ** s_eta)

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


def _and_msp_coefficients(ctx, keyword_count):
    """
    A K-of-K AND policy represented by a Vandermonde MSP.
    Rows are [1, x, x^2, ..., x^(K-1)], x=1..K.
    Lagrange coefficients at zero reconstruct (1,0,...,0).
    """
    xs = list(range(1, keyword_count + 1))
    gamma = []

    for i, xi in enumerate(xs):
        coefficient = ctx.group.init(ZR, 1)
        for j, xj in enumerate(xs):
            if i == j:
                continue
            numerator = ctx.group.init(ZR, -xj)
            denominator = ctx.group.init(ZR, xi - xj)
            coefficient *= numerator / denominator
        gamma.append(coefficient)

    return xs, gamma


def _and_msp_policy(ctx, keyword_count):
    """Build the explicit Vandermonde MSP for a K-of-K AND policy.

    Row x is [1, x, x^2, ..., x^(K-1)].  pi is a 1-based mapping from
    each MSP row to the corresponding keyword in the request.
    """
    if keyword_count < 1:
        raise ValueError("At least one keyword is required for EMS-PDP")

    xs, gamma = _and_msp_coefficients(ctx, keyword_count)
    matrix = []
    for x in xs:
        x_zr = ctx.group.init(ZR, x)
        row = []
        x_power = ctx.group.init(ZR, 1)
        for _ in range(keyword_count):
            row.append(x_power)
            x_power *= x_zr
        matrix.append(row)

    
    pi = list(range(1, keyword_count + 1))
    return matrix, pi, xs, gamma


def ems_msp_reconstruction_coefficients(ctx, serialized_matrix, pi):
    """Recover the AND-MSP reconstruction coefficients from public M, pi.

    This helper is specific to the Vandermonde K-of-K AND policy generated
    above.  The coefficients are derived by CS from M; they are not an
    additional field in the serialized challenge.
    """
    matrix = [
        [ctx.group.deserialize(value) for value in row]
        for row in serialized_matrix
    ]
    k = len(matrix)
    if k < 1 or len(pi) != k:
        raise ValueError("Invalid MSP matrix or pi mapping")
    if sorted(int(value) for value in pi) != list(range(1, k + 1)):
        raise ValueError("pi must be a permutation of 1..K for this AND policy")
    if any(len(row) != k for row in matrix):
        raise ValueError("Invalid Vandermonde MSP matrix dimensions")

    if k == 1:
        xs = [ctx.group.init(ZR, 1)]
    else:
        xs = [row[1] for row in matrix]

    gamma = []
    for i, xi in enumerate(xs):
        coefficient = ctx.group.init(ZR, 1)
        for j, xj in enumerate(xs):
            if i == j:
                continue
            coefficient *= (
                (ctx.group.init(ZR, 0) - xj) /
                (xi - xj)
            )
        gamma.append(coefficient)

    
    for column in range(k):
        reconstructed = ctx.group.init(ZR, 0)
        for row_index in range(k):
            reconstructed += gamma[row_index] * matrix[row_index][column]
        expected = ctx.group.init(ZR, 1 if column == 0 else 0)
        if reconstructed != expected:
            raise ValueError("MSP reconstruction check failed")

    return gamma


def ems_trapdoor_generation(ctx, records, keywords, challenge_size=20,
                            challenge_indices=None):
    """Generate EMS-PDP challenge values and the explicit AND-MSP policy.

    The returned td3 list is retained for the exact (non-Bloom) benchmark.
    In the Bloom-filter experiment, td3 for all N files is computed in
    computed concurrently by exp4_search.py and is not included in the transmitted BF
    challenge.
    """
    k = len(keywords)
    matrix, pi, xs, gamma = _and_msp_policy(ctx, k)

    alpha = ctx.random_nonzero_zr()
    y = [alpha] + [ctx.random_zr() for _ in range(max(0, k - 1))]

    if challenge_indices is None:
        challenge_indices = list(range(1, int(challenge_size) + 1))
    else:
        challenge_indices = [int(index) for index in challenge_indices]
        if challenge_size is not None and len(challenge_indices) != int(challenge_size):
            raise ValueError("challenge_indices length must equal challenge_size")
    if not challenge_indices:
        raise ValueError("The audit challenge set J cannot be empty")
    if any(index < 1 for index in challenge_indices):
        raise ValueError("Audit block indices must be positive and 1-based")
    if len(set(challenge_indices)) != len(challenge_indices):
        raise ValueError("Audit block indices must be unique")

    challenge = []
    V = ctx.group.init(ZR, 0)
    for index in challenge_indices:
        coefficient = ctx.random_nonzero_zr()
        challenge.append((index, coefficient))
        V += coefficient

    td1 = ctx.g ** V
    b_inv = ctx.group.init(ZR, 1) / ctx.b

    td2 = []
    keyword_names = []
    for row_index, row in enumerate(matrix):
        lam = ctx.group.init(ZR, 0)
        for matrix_value, y_value in zip(row, y):
            lam += matrix_value * y_value

        keyword_index = pi[row_index] - 1
        name, value = keywords[keyword_index]
        keyword_names.append(name)
        h = ctx.hash_g1(name + b"|" + value)
        td2.append((ctx.g ** lam * (h ** V)) ** b_inv)

    td3 = [ctx.hash_gt(record["ct3"] ** alpha) for record in records]

    return {
        "M": matrix,
        "pi": pi,
        "keyword_names": keyword_names,
        "alpha": alpha,
        "y": y,
        "V": V,
        "Q": challenge,
        "td1": td1,
        "td2": td2,
        "td3": td3,
        "gamma": gamma,
    }


def ems_search(ctx, records, trapdoor):
    """Compute the EMS-PDP auxiliary matching value for every candidate file."""
    matched = []
    aux_values = []

    for i, record in enumerate(records):
        numerator = ctx.identity_g1()
        denominator = ctx.identity_g1()

        for k, gamma in enumerate(trapdoor["gamma"]):
            numerator *= trapdoor["td2"][k] ** gamma
            denominator *= record["ct1"][k] ** gamma

        aux = pair(numerator, record["ct2"]) / pair(
            denominator, trapdoor["td1"]
        )
        aux_values.append(aux)

        if ctx.hash_gt(aux) == trapdoor["td3"][i]:
            matched.append(i)

    return matched, aux_values






def edi_index_generation(ctx, file_count, keywords, blocks_per_file=50):
    table = {}
    for keyword_index, (name, value) in enumerate(keywords):
        keyword = name + b"|" + value
        trap = ctx.prf(ctx.edi_key, keyword)

        entries = []
        for file_index in range(file_count):
            fid = f"file-{file_index}".encode()
            block_index = (file_index + keyword_index) % max(1, blocks_per_file)
            entries.append((fid, block_index))
        table[trap] = entries
    return table


def edi_trapdoor_generation(ctx, keywords):
    return [
        ctx.prf(ctx.edi_key, name + b"|" + value)
        for name, value in keywords
    ]


def edi_search(table, trapdoors):
    results = []
    for trap in trapdoors:
        results.append(table.get(trap, []))
    return results


def edi_proof_generation(ctx, keyword_file_pairs):
    """
    EDI-K response-evidence workload from its H2(H1(...)+H1(...))^sk form.
    The multi-keyword workload is evaluated keyword-by-keyword.
    """
    proofs = []
    for fid, trap, data in keyword_file_pairs:
        nonce = os.urandom(16)
        x1 = ctx.hash_zr(fid + trap)
        x2 = ctx.hash_zr(data + nonce)
        base = ctx.hash_g1(ctx.serialize(x1 + x2))
        response = base ** ctx.sk
        proofs.append((base, response))
    return proofs


def edi_proof_verification(ctx, proofs):
    for base, response in proofs:
        if pair(response, ctx.g) != pair(base, ctx.pk):
            return False
    return True






def oneproof_index_generation(ctx, file_count, keywords):
    """
    Implements the main OneProof index ingredients under SS512:
      state-associated token H2(T || st)
      keyword-associated tag [H2(IDF) * H2(st || T) / H2(st_prev || T)]^sk
    State-pointer encryption/decryption is represented by the linked-state
    table, so the benchmark includes token hashing, tag generation and lookup.
    """
    database = {}
    latest_states = {}
    tags_by_keyword = {}
    search_tokens = {}

    for name, value in keywords:
        keyword = name + b"|" + value
        T = ctx.prf(ctx.mk, keyword)
        search_tokens[keyword] = T

        previous_state = None
        tags_by_keyword[keyword] = {}

        for file_index in range(file_count):
            fid = f"file-{file_index}".encode()
            state = ctx.random_nonzero_zr()

            state_token = ctx.hash_g1(T + ctx.serialize(state))
            token_key = ctx.serialize(state_token)

            h_id = ctx.hash_g1(b"IDF|" + fid)
            h_current = ctx.hash_g1(ctx.serialize(state) + T)

            if previous_state is None:
                tag_base = h_id * h_current
            else:
                h_previous = ctx.hash_g1(ctx.serialize(previous_state) + T)
                tag_base = h_id * h_current / h_previous

            keyword_tag = tag_base ** ctx.sk

            database[token_key] = (fid, previous_state, keyword_tag)
            tags_by_keyword[keyword][fid] = keyword_tag
            previous_state = state

        latest_states[keyword] = previous_state

    return database, latest_states, tags_by_keyword, search_tokens


def oneproof_trapdoor_generation(ctx, keywords):
    trapdoors = []
    for name, value in keywords:
        keyword = name + b"|" + value
        T = ctx.prf(ctx.mk, keyword)
        state = ctx.random_nonzero_zr()
        state_token = ctx.hash_g1(T + ctx.serialize(state))
        trapdoors.append((T, state, state_token))
    return trapdoors


def oneproof_search(ctx, database, latest_states, search_tokens, keywords):
    results_by_keyword = {}
    keyword_proofs = {}

    for name, value in keywords:
        keyword = name + b"|" + value
        T = search_tokens[keyword]
        state = latest_states[keyword]

        results = []
        aggregate_tag = ctx.identity_g1()

        while state is not None:
            state_token = ctx.hash_g1(T + ctx.serialize(state))
            row = database.get(ctx.serialize(state_token))
            if row is None:
                break

            fid, previous_state, keyword_tag = row
            results.append(fid)
            aggregate_tag *= keyword_tag
            state = previous_state

        results_by_keyword[keyword] = results
        keyword_proofs[keyword] = aggregate_tag

    return results_by_keyword, keyword_proofs






def ems_tag_generation(ctx, file_count, blocks_per_file):
    h_blocks = [
        ctx.hash_g1(b"block-index|" + str(j).encode())
        for j in range(1, blocks_per_file + 1)
    ]

    for i in range(file_count):
        fid = f"file-{i}".encode()
        eta = ctx.hash_zr(b"file-abstract|" + fid + ctx.serialize(ctx.s))
        g_eta = ctx.g ** eta

        for j in range(blocks_per_file):
            encrypted_block = ctx.random_zr()
            _tag = (
                g_eta * h_blocks[j] * (ctx.u ** encrypted_block)
            ) ** ctx.s


def edi_tag_generation_proxy(ctx, file_count, blocks_per_file):
    """
    EDI-K does not define a separate pre-upload TagGen algorithm in the same
    form as EMS-PDP. This proxy measures its BLS-style G1 response-evidence
    generation per block; see README before using this curve in a paper.
    """
    trap = ctx.prf(ctx.edi_key, b"benchmark-keyword")
    for i in range(file_count):
        fid = f"file-{i}".encode()
        for j in range(blocks_per_file):
            data = b"block-data|" + fid + str(j).encode()
            x1 = ctx.hash_zr(fid + trap)
            x2 = ctx.hash_zr(data)
            _tag = ctx.hash_g1(ctx.serialize(x1 + x2)) ** ctx.sk


def oneproof_tag_generation(ctx, file_count, blocks_per_file):
    """OneProof authentication tag Eq. (2), with one sector per block."""
    for i in range(file_count):
        fid = f"file-{i}".encode()
        for j in range(1, blocks_per_file + 1):
            ciphertext_sector = ctx.random_zr()
            base = (
                ctx.hash_g1(b"IDF|" + fid + b"|" + str(j).encode())
                * (ctx.l ** ciphertext_sector)
            )
            _tag = base ** ctx.sk






def ems_prepare_audit_data(ctx, records, trapdoor):
    """Precompute the sampled block values and tags before ProofGen timing."""
    audit_data = []
    for record in records:
        per_file = {}
        g_eta = ctx.g ** record["eta"]
        for j, _nu in trapdoor["Q"]:
            m_bar = ctx.random_zr()
            h_j = ctx.hash_g1(b"block-index|" + str(j).encode())
            tag = (g_eta * h_j * (ctx.u ** m_bar)) ** ctx.s
            per_file[j] = (m_bar, tag)
        audit_data.append(per_file)
    return audit_data


def ems_proof_generation(ctx, records, trapdoor, aux_values, audit_data):
    matched_count = len(records)
    mu = ctx.group.init(ZR, 0)
    sigma_product = ctx.identity_g1()

    for file_index in range(matched_count):
        mu_i = ctx.group.init(ZR, 0)
        sigma_i = ctx.identity_g1()

        for j, nu in trapdoor["Q"]:
            m_bar, tag = audit_data[file_index][j]
            mu_i += nu * m_bar
            sigma_i *= tag ** nu

        mu += mu_i
        sigma_product *= sigma_i

    R = ctx.random_nonzero_zr()
    aux_product = ctx.product_gt(aux_values)

    return {
        "AUX_prime": aux_product ** R,
        "mu": mu,
        "sigma": sigma_product ** R,
        "h": ctx.rs ** R,
        "hs": ctx.rs ** (R * matched_count),
    }


def ems_proof_verification(ctx, trapdoor, proof):
    alpha_inv = ctx.group.init(ZR, 1) / trapdoor["alpha"]
    aux = proof["AUX_prime"] ** alpha_inv

    h_product = ctx.identity_g1()
    for j, nu in trapdoor["Q"]:
        h_j = ctx.hash_g1(b"block-index|" + str(j).encode())
        h_product *= h_j ** nu

    left = pair(proof["sigma"], ctx.g)
    right = (
        (aux ** trapdoor["V"])
        * pair(h_product, proof["hs"])
        * pair(ctx.u ** proof["mu"], proof["h"])
    )
    return left == right






def oneproof_prepare_auth_data(ctx, file_count, blocks_per_file):
    """
    Precompute OneProof ciphertext sectors and authentication tags Eq. (2).
    This is setup data and is intentionally excluded from ProofGen timing.
    """
    all_data = {}
    for file_index in range(file_count):
        fid = f"file-{file_index}".encode()
        c_values = []
        p_values = []
        r_values = []

        for i in range(1, blocks_per_file + 1):
            c_i = ctx.random_zr()
            p_i = ctx.hash_zr(b"OneProof-PRF|" + fid + b"|" + str(i).encode())
            h_i = ctx.hash_g1(b"IDF|" + fid + b"|" + str(i).encode())
            r_i = (h_i * (ctx.l ** c_i)) ** ctx.sk

            c_values.append(c_i)
            p_values.append(p_i)
            r_values.append(r_i)

        all_data[fid] = (c_values, p_values, r_values)

    return all_data


def oneproof_proof_generation(ctx, auth_data, keyword_proofs):
    wa_by_file = {}
    ua_by_file = {}

    for fid, (c_values, p_values, r_values) in auth_data.items():
        w_a = ctx.group.init(ZR, 0)
        u_a = ctx.identity_g1()

        for c_i, p_i, r_i in zip(c_values, p_values, r_values):
            w_a += p_i * c_i
            u_a *= r_i ** p_i

        wa_by_file[fid] = w_a
        ua_by_file[fid] = u_a

    return {
        "wa": wa_by_file,
        "ua": ua_by_file,
        "keyword_proofs": keyword_proofs,
    }


def oneproof_proof_verification(ctx, auth_data, latest_states,
                                search_tokens, keywords, proof):
    
    f1 = ctx.identity_g1()
    f2 = ctx.identity_g1()
    aggregate_ua = ctx.identity_g1()
    q = ctx.group.init(ZR, 0)

    for fid, (_c_values, p_values, _r_values) in auth_data.items():
        f2 *= ctx.hash_g1(b"IDF|" + fid)
        aggregate_ua *= proof["ua"][fid]
        q += proof["wa"][fid]

        for i, p_i in enumerate(p_values, start=1):
            h_i = ctx.hash_g1(b"IDF|" + fid + b"|" + str(i).encode())
            f1 *= h_i ** p_i

    for name, value in keywords:
        keyword = name + b"|" + value
        T = search_tokens[keyword]
        std = latest_states[keyword]
        h_state_token = ctx.hash_g1(ctx.serialize(std) + T)

        f3 = aggregate_ua * proof["keyword_proofs"][keyword]
        right_base = f1 * f2 * h_state_token * (ctx.l ** q)

        if pair(f3, ctx.g) != pair(right_base, ctx.pk):
            return False

    return True







import multiprocessing as _mp

_WORKER_CTX = None
_WORKER_BF_BYTES = None


def _export_context(ctx):
    names = ("g", "u", "l", "s", "b", "alpha", "sk", "pk", "rs")
    return {
        "elements": {name: ctx.serialize(getattr(ctx, name)) for name in names},
        "mk": ctx.mk,
        "edi_key": ctx.edi_key,
    }


def _init_concurrent_worker(payload, worker_data=None):
    """Initialize one worker; optional Bloom bytes are received once here."""
    global _WORKER_CTX, _WORKER_BF_BYTES
    _WORKER_BF_BYTES = None
    if worker_data is not None:
        _WORKER_BF_BYTES = worker_data.get("bloom_filter")
    obj = CryptoContext.__new__(CryptoContext)
    obj.group = PairingGroup("SS512")
    for name, encoded in payload["elements"].items():
        setattr(obj, name, obj.group.deserialize(encoded))
    obj.gt_generator = pair(obj.g, obj.g)
    obj.mk = payload["mk"]
    obj.edi_key = payload["edi_key"]
    _WORKER_CTX = obj


def _deserialize(ctx, value):
    return ctx.group.deserialize(value)


def _concurrent_worker(task):
    """Top-level picklable worker dispatcher."""
    ctx = _WORKER_CTX
    op = task["op"]

    if op == "exp4_prepare_two_stage_index_batch":
        hs_match = [_deserialize(ctx, x) for x in task["hs_match"]]
        hs_near = [_deserialize(ctx, x) for x in task["hs_near"]]
        hs_far = [_deserialize(ctx, x) for x in task["hs_far"]]
        out = []
        for i in range(task["start"], task["end"]):
            fid = ("file-{}".format(i)).encode("ascii")
            eta = ctx.hash_zr(b"file-abstract|" + fid + ctx.serialize(ctx.s))
            a = ctx.s * eta
            far = [ctx.serialize(h ** a) for h in hs_far]
            near = ([ctx.serialize(h ** a) for h in hs_near]
                    if i < task["max_candidates"] else None)
            match = ([ctx.serialize(h ** a) for h in hs_match]
                     if i < task["max_matches"] else None)
            out.append((i, match, near, far,
                        ctx.serialize(ctx.g ** (ctx.b * a)),
                        ctx.serialize(ctx.gt_generator ** a)))
        return os.getpid(), out

    if op == "exp4_prepare_index_batch":
        hs_match = [_deserialize(ctx, x) for x in task["hs_match"]]
        hs_other = [_deserialize(ctx, x) for x in task["hs_other"]]
        out = []
        for i in range(task["start"], task["end"]):
            fid = ("file-{}".format(i)).encode("ascii")
            eta = ctx.hash_zr(b"file-abstract|" + fid + ctx.serialize(ctx.s))
            a = ctx.s * eta
            other = [ctx.serialize(h ** a) for h in hs_other]
            match = ([ctx.serialize(h ** a) for h in hs_match]
                     if i < task["max_matches"] else None)
            out.append((i, match, other, ctx.serialize(ctx.g ** (ctx.b * a)),
                        ctx.serialize(ctx.gt_generator ** a)))
        return os.getpid(), out

    if op == "exp4_prepare_td3_batch":
        alpha = _deserialize(ctx, task["alpha"])
        return os.getpid(), [(i, ctx.hash_gt(_deserialize(ctx, ct3) ** alpha))
                             for i, ct3 in task["records"]]

    if op == "exp4_search_batch":
        
        numerator = _deserialize(ctx, task["numerator"])
        td1 = _deserialize(ctx, task["td1"])
        gamma = [_deserialize(ctx, x) for x in task["gamma"]]
        bf = task.get("BF")
        hits = []
        for i, ct1, ct2, expected in task["records"]:
            denominator = ctx.identity_g1()
            if len(ct1) != len(gamma):
                raise ValueError("MSP row count mismatch")
            for h, coeff in zip(ct1, gamma):
                denominator *= _deserialize(ctx, h) ** coeff
            aux = pair(numerator, _deserialize(ctx, ct2)) / pair(denominator, td1)
            digest = ctx.hash_gt(aux)
            if bf is None:
                valid = digest == expected
            else:
                
                z = (i + 1).to_bytes(8, "big") + digest
                bloom_hash_count = int(task.get("BF_hash_count", 4))
                if task["m_bits"] <= 0 or bloom_hash_count < 1:
                    raise ValueError("Invalid Bloom-filter dimensions")
                if len(bf) < (task["m_bits"] + 7) // 8:
                    raise ValueError("Bloom-filter byte array is too short")
                positions = [int.from_bytes(hashlib.sha256(
                    b"EMS-PDP-BF-HASH|" + j.to_bytes(2, "big") + z
                    ).digest(), "big") % task["m_bits"]
                    for j in range(1, bloom_hash_count + 1)]
                valid = all(bf[p // 8] & (1 << (p % 8)) for p in positions)
            if valid:
                hits.append((i, ctx.serialize(aux)))
        return os.getpid(), hits

    if op == "exp4_edi_postings":
        
        return os.getpid(), [(i, tuple(j for j in blocks))
                             for i, blocks in task["table"].get(task["trap"], ())]

    if op == "exp4_oneproof_chain":
        
        
        T = task["T"]
        state = _deserialize(ctx, task["state"]) if task["state"] else None
        database = task["database"]
        found = []
        visited = set()
        steps = 0
        max_steps = len(database)

        while state is not None:
            token = ctx.serialize(ctx.hash_g1(T + ctx.serialize(state)))
            if token in visited:
                raise RuntimeError(
                    "OneProof chain cycle at step {} after {} records; "
                    "last_state_token={} (check index-state pointers)".format(
                        steps, len(found), token.hex()
                    )
                )
            visited.add(token)

            row = database.get(token)
            if row is None:
                raise RuntimeError(
                    "OneProof chain entry missing at step {}; "
                    "traversed {} records".format(steps, len(found))
                )

            fid, previous, _tag = row
            found.append(int(fid.split(b"-")[-1]))
            steps += 1
            if steps > max_steps:
                raise RuntimeError(
                    "OneProof chain exceeded database length {}; "
                    "possible pointer cycle".format(max_steps)
                )
            state = _deserialize(ctx, previous) if previous is not None else None

        if steps != len(database):
            raise RuntimeError(
                "OneProof chain terminated after {} records, but database "
                "contains {} records".format(steps, len(database))
            )
        return os.getpid(), found

    if op == "tag_chunk":
        scheme = task["scheme"]
        start, end = task["start"], task["end"]
        blocks = task["blocks"]
        h_blocks = [ctx.hash_g1(b"block-index|" + str(j).encode())
                    for j in range(1, blocks + 1)] if scheme == "EMS-PDP" else None
        edi_trap = ctx.prf(ctx.edi_key, b"benchmark-keyword") if scheme == "EDI-K-proxy" else None
        count = 0
        for i in range(start, end):
            fid = f"file-{i}".encode()
            if scheme == "EMS-PDP":
                eta = ctx.hash_zr(b"file-abstract|" + fid + ctx.serialize(ctx.s))
                g_eta = ctx.g ** eta
                for j in range(blocks):
                    encrypted_block = ctx.random_zr()
                    _tag = (g_eta * h_blocks[j] * (ctx.u ** encrypted_block)) ** ctx.s
                    count += 1
            elif scheme == "EDI-K-proxy":
                for j in range(blocks):
                    data = b"block-data|" + fid + str(j).encode()
                    x1 = ctx.hash_zr(fid + edi_trap)
                    x2 = ctx.hash_zr(data)
                    _tag = ctx.hash_g1(ctx.serialize(x1 + x2)) ** ctx.sk
                    count += 1
            elif scheme == "OneProof":
                for j in range(1, blocks + 1):
                    ciphertext_sector = ctx.random_zr()
                    base = (ctx.hash_g1(b"IDF|" + fid + b"|" + str(j).encode())
                            * (ctx.l ** ciphertext_sector))
                    _tag = base ** ctx.sk
                    count += 1
        return count

    if op == "index_ems_chunk":
        start, end = task["start"], task["end"]
        keywords = task["keywords"]
        count = 0
        for i in range(start, end):
            fid = f"file-{i}".encode()
            eta = ctx.hash_zr(b"file-abstract|" + fid + ctx.serialize(ctx.s))
            s_eta = ctx.s * eta
            for name, value in keywords:
                h = ctx.hash_g1(name + b"|" + value)
                _ct1 = h ** s_eta
                count += 1
            _ct2 = ctx.g ** (ctx.b * s_eta)
            _ct3 = ctx.gt_generator ** s_eta
        return count

    if op == "index_edi_chunk":
        start, end = task["start"], task["end"]
        keywords = task["keywords"]
        entries = 0
        local_index = {}
        for name, value in keywords:
            trap = ctx.prf(ctx.edi_key, name + b"|" + value)
            rows = []
            for file_index in range(start, end):
                fid = f"file-{file_index}".encode()
                block_index = file_index % 50
                rows.append((fid, block_index))
            local_index[trap] = rows
            entries += len(rows)
        return entries

    if op == "build_oneproof_keyword_index":
        name, value = task["keyword"]
        file_count = int(task["file_count"])
        file_start = int(task.get("file_start", 0))
        keyword = name + b"|" + value
        T = ctx.prf(ctx.mk, keyword)
        previous_state = None
        rows = []

        
        
        
        seen_state_bytes = set()
        seen_token_keys = set()

        for offset in range(file_count):
            file_index = file_start + offset
            fid = f"file-{file_index}".encode()

            
            
            attempts = 0
            while True:
                attempts += 1
                if attempts > 1000:
                    raise RuntimeError(
                        "Unable to generate a unique OneProof state after "
                        "1000 attempts for {}".format(fid.decode("ascii"))
                    )
                state = ctx.random_nonzero_zr()
                state_bytes = ctx.serialize(state)
                if state_bytes in seen_state_bytes:
                    continue
                state_token = ctx.hash_g1(T + state_bytes)
                token_key = ctx.serialize(state_token)
                if token_key in seen_token_keys:
                    continue
                break

            seen_state_bytes.add(state_bytes)
            seen_token_keys.add(token_key)

            h_id = ctx.hash_g1(b"IDF|" + fid)
            h_current = ctx.hash_g1(state_bytes + T)
            if previous_state is None:
                tag_base = h_id * h_current
            else:
                h_previous = ctx.hash_g1(ctx.serialize(previous_state) + T)
                tag_base = h_id * h_current / h_previous
            keyword_tag = tag_base ** ctx.sk

            rows.append((
                token_key,
                fid,
                ctx.serialize(previous_state) if previous_state is not None else None,
                ctx.serialize(keyword_tag)
            ))
            previous_state = state

        
        
        check_state = previous_state
        for expected_row in reversed(rows):
            if check_state is None:
                raise RuntimeError("OneProof chain ended before all rows")
            check_token = ctx.serialize(
                ctx.hash_g1(T + ctx.serialize(check_state))
            )
            if check_token != expected_row[0]:
                raise RuntimeError(
                    "OneProof chain setup validation failed at {}".format(
                        expected_row[1].decode("ascii", "ignore")
                    )
                )
            check_state = (
                _deserialize(ctx, expected_row[2])
                if expected_row[2] is not None else None
            )
        if check_state is not None:
            raise RuntimeError("OneProof chain has an unexpected root pointer")

        return (keyword, T, ctx.serialize(previous_state), rows)

    if op == "prepare_oneproof_auth_file":
        file_index = task["file_index"]
        blocks = task["blocks"]
        fid = f"file-{file_index}".encode()
        c_values, p_values, r_values = [], [], []
        for i in range(1, blocks + 1):
            c_i = ctx.random_zr()
            p_i = ctx.hash_zr(b"OneProof-PRF|" + fid + b"|" + str(i).encode())
            h_i = ctx.hash_g1(b"IDF|" + fid + b"|" + str(i).encode())
            r_i = (h_i * (ctx.l ** c_i)) ** ctx.sk
            c_values.append(ctx.serialize(c_i))
            p_values.append(ctx.serialize(p_i))
            r_values.append(ctx.serialize(r_i))
        return (fid, c_values, p_values, r_values)

    if op == "index_oneproof_chunk":
        name, value = task["keyword"]
        start, end = task["start"], task["end"]
        previous_state = (_deserialize(ctx, task["previous_state"])
                          if task["previous_state"] is not None else None)
        end_state = (_deserialize(ctx, task["end_state"])
                     if task["end_state"] is not None else None)
        T = ctx.prf(ctx.mk, name + b"|" + value)
        count = 0
        for file_index in range(start, end):
            
            
            
            if file_index == end - 1 and end_state is not None:
                state = end_state
            else:
                state = ctx.random_nonzero_zr()
            fid = f"file-{file_index}".encode()
            _state_token = ctx.hash_g1(T + ctx.serialize(state))
            h_id = ctx.hash_g1(b"IDF|" + fid)
            h_current = ctx.hash_g1(ctx.serialize(state) + T)
            if previous_state is None:
                tag_base = h_id * h_current
            else:
                h_previous = ctx.hash_g1(ctx.serialize(previous_state) + T)
                tag_base = h_id * h_current / h_previous
            _keyword_tag = tag_base ** ctx.sk
            previous_state = state
            count += 1
        return count

    if op == "index_oneproof_keyword":
        name, value = task["keyword"]
        file_count = task["file_count"]
        T = ctx.prf(ctx.mk, name + b"|" + value)
        previous_state = None
        count = 0
        for file_index in range(file_count):
            fid = f"file-{file_index}".encode()
            state = ctx.random_nonzero_zr()
            _state_token = ctx.hash_g1(T + ctx.serialize(state))
            h_id = ctx.hash_g1(b"IDF|" + fid)
            h_current = ctx.hash_g1(ctx.serialize(state) + T)
            if previous_state is None:
                tag_base = h_id * h_current
            else:
                h_previous = ctx.hash_g1(ctx.serialize(previous_state) + T)
                tag_base = h_id * h_current / h_previous
            _keyword_tag = tag_base ** ctx.sk
            previous_state = state
            count += 1
        return count

    if op == "trapdoor_ems_td3":
        ct3 = _deserialize(ctx, task["ct3"])
        alpha = _deserialize(ctx, task["alpha"])
        return ctx.hash_gt(ct3 ** alpha)

    if op == "ems_verify_h_term":
        nu = _deserialize(ctx, task["nu"])
        h_j = ctx.hash_g1(b"block-index|" + str(task["index"]).encode())
        return ctx.serialize(h_j ** nu)

    if op == "trapdoor_ems_keyword":
        x = task["x"]
        y = [_deserialize(ctx, v) for v in task["y"]]
        V = _deserialize(ctx, task["V"])
        b_inv = _deserialize(ctx, task["b_inv"])
        name, value = task["keyword"]
        x_zr = ctx.group.init(ZR, x)
        x_power = ctx.group.init(ZR, 1)
        lam = ctx.group.init(ZR, 0)
        for y_value in y:
            lam += y_value * x_power
            x_power *= x_zr
        h = ctx.hash_g1(name + b"|" + value)
        td2 = (ctx.g ** lam * (h ** V)) ** b_inv
        return ctx.serialize(td2)

    if op == "trapdoor_edi_keyword":
        name, value = task["keyword"]
        return ctx.prf(ctx.edi_key, name + b"|" + value)

    if op == "trapdoor_oneproof_keyword":
        name, value = task["keyword"]
        T = ctx.prf(ctx.mk, name + b"|" + value)
        state = ctx.random_nonzero_zr()
        token = ctx.hash_g1(T + ctx.serialize(state))
        return (T, ctx.serialize(state), ctx.serialize(token))

    if op == "search_ems_file":
        rec = task["record"]
        ct1 = [_deserialize(ctx, x) for x in rec["ct1"]]
        ct2 = _deserialize(ctx, rec["ct2"])
        td1 = _deserialize(ctx, task["td1"])
        td2 = [_deserialize(ctx, x) for x in task["td2"]]
        gamma = [_deserialize(ctx, x) for x in task["gamma"]]
        numerator = ctx.identity_g1()
        denominator = ctx.identity_g1()
        for k, coeff in enumerate(gamma):
            numerator *= td2[k] ** coeff
            denominator *= ct1[k] ** coeff
        aux = pair(numerator, ct2) / pair(denominator, td1)
        return ctx.hash_gt(aux) == task["td3"]

    if op == "search_ems_file_bf":
        
        
        
        rec = task["record"]
        ct1 = [_deserialize(ctx, x) for x in rec["ct1"]]
        ct2 = _deserialize(ctx, rec["ct2"])
        td1 = _deserialize(ctx, task["td1"])
        td2 = [_deserialize(ctx, x) for x in task["td2"]]
        gamma = [_deserialize(ctx, x) for x in task["gamma"]]

        numerator = ctx.identity_g1()
        denominator = ctx.identity_g1()
        for k, coeff in enumerate(gamma):
            numerator *= td2[k] ** coeff
            denominator *= ct1[k] ** coeff

        aux = pair(numerator, ct2) / pair(denominator, td1)
        candidate_td3 = ctx.hash_gt(aux)

        file_index = int(task["file_index"])  
        z_value = file_index.to_bytes(8, "big") + candidate_td3

        bloom_bits = int(task["BF_m_bits"])
        bloom_hash_count = int(task["BF_hash_count"])
        bloom_bytes = _WORKER_BF_BYTES
        bloom_nbytes = int(task["BF_nbytes"])

        if bloom_bytes is None:
            raise RuntimeError("Bloom filter was not supplied to worker initializer")
        if bloom_bits <= 0 or bloom_nbytes > len(bloom_bytes):
            raise ValueError("Invalid Bloom-filter dimensions")

        for hash_index in range(1, bloom_hash_count + 1):
            domain = (
                b"EMS-PDP-BF-HASH|" +
                hash_index.to_bytes(2, "big")
            )
            digest = hashlib.sha256(domain + z_value).digest()
            bit_index = int.from_bytes(digest, "big") % bloom_bits
            mask = 1 << (bit_index % 8)

            if not (bloom_bytes[bit_index // 8] & mask):
                return False

        return True

    if op == "search_edi_keyword":
        return len(task["table"].get(task["trap"], []))

    if op == "search_oneproof_keyword":
        T = task["T"]
        state = _deserialize(ctx, task["state"])
        database = {}
        for key, fid, previous, tag in task["database"]:
            database[key] = (fid, previous, tag)
        found = 0
        while state is not None:
            token = ctx.hash_g1(T + ctx.serialize(state))
            row = database.get(ctx.serialize(token))
            if row is None:
                break
            _fid, previous_state, _keyword_tag = row
            found += 1
            state = _deserialize(ctx, previous_state) if previous_state is not None else None
        return found

    if op == "proof_ems_file":
        mu_i = ctx.group.init(ZR, 0)
        sigma_i = ctx.identity_g1()
        for nu_bytes, mbar_bytes, tag_bytes in task["items"]:
            nu = _deserialize(ctx, nu_bytes)
            mbar = _deserialize(ctx, mbar_bytes)
            tag = _deserialize(ctx, tag_bytes)
            mu_i += nu * mbar
            sigma_i *= tag ** nu
        return (ctx.serialize(mu_i), ctx.serialize(sigma_i))

    if op == "proof_edi_item":
        fid, trap, data = task["item"]
        nonce = os.urandom(16)
        x1 = ctx.hash_zr(fid + trap)
        x2 = ctx.hash_zr(data + nonce)
        base = ctx.hash_g1(ctx.serialize(x1 + x2))
        response = base ** ctx.sk
        return (ctx.serialize(base), ctx.serialize(response))

    if op == "proof_oneproof_file":
        c_values = [_deserialize(ctx, x) for x in task["c_values"]]
        p_values = [_deserialize(ctx, x) for x in task["p_values"]]
        r_values = [_deserialize(ctx, x) for x in task["r_values"]]
        w_a = ctx.group.init(ZR, 0)
        u_a = ctx.identity_g1()
        for c_i, p_i, r_i in zip(c_values, p_values, r_values):
            w_a += p_i * c_i
            u_a *= r_i ** p_i
        return (ctx.serialize(w_a), ctx.serialize(u_a))

    if op == "verify_edi_item":
        base = _deserialize(ctx, task["base"])
        response = _deserialize(ctx, task["response"])
        return pair(response, ctx.g) == pair(base, ctx.pk)

    if op == "verify_oneproof_file":
        fid = task["fid"]
        p_values = [_deserialize(ctx, x) for x in task["p_values"]]
        ua = _deserialize(ctx, task["ua"])
        wa = _deserialize(ctx, task["wa"])
        f1 = ctx.identity_g1()
        for i, p_i in enumerate(p_values, start=1):
            h_i = ctx.hash_g1(b"IDF|" + fid + b"|" + str(i).encode())
            f1 *= h_i ** p_i
        f2 = ctx.hash_g1(b"IDF|" + fid)
        return (ctx.serialize(f1), ctx.serialize(f2), ctx.serialize(ua), ctx.serialize(wa))

    if op == "verify_oneproof_keyword":
        f1 = _deserialize(ctx, task["f1"])
        f2 = _deserialize(ctx, task["f2"])
        aggregate_ua = _deserialize(ctx, task["aggregate_ua"])
        q = _deserialize(ctx, task["q"])
        keyword_proof = _deserialize(ctx, task["keyword_proof"])
        state = _deserialize(ctx, task["state"])
        T = task["T"]
        h_state_token = ctx.hash_g1(ctx.serialize(state) + T)
        f3 = aggregate_ua * keyword_proof
        right_base = f1 * f2 * h_state_token * (ctx.l ** q)
        return pair(f3, ctx.g) == pair(right_base, ctx.pk)

    if op == "verify_ems_pairing":
        a = _deserialize(ctx, task["a"])
        b = _deserialize(ctx, task["b"])
        return ctx.serialize(pair(a, b))

    raise ValueError("Unknown task operation: " + str(op))


class ConcurrentExecutor:
    """Persistent process pool with optional per-worker immutable data."""
    def __init__(self, ctx, workers=8, worker_data=None):
        self.workers = max(1, int(workers))
        mp_context = _mp.get_context("spawn")
        self.pool = mp_context.Pool(
            processes=self.workers,
            initializer=_init_concurrent_worker,
            initargs=(_export_context(ctx), worker_data),
        )
        worker_pids = [process.pid for process in self.pool._pool]
        print(
            f"[Concurrent] Started {len(worker_pids)} worker processes "
            f"(requested={self.workers}, OS logical CPUs={os.cpu_count()})."
        )

    def map(self, tasks):
        if not tasks:
            return []
        return self.pool.map(_concurrent_worker, tasks, chunksize=1)

    def close(self):
        if self.pool is not None:
            self.pool.close()
            self.pool.join()
            self.pool = None

    def terminate(self):
        if self.pool is not None:
            self.pool.terminate()
            self.pool.join()
            self.pool = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.close()
        else:
            self.terminate()


def split_ranges(total, workers=8):
    """Split [0,total) into up to workers balanced non-empty ranges."""
    total = int(total)
    workers = max(1, int(workers))
    if total <= 0:
        return []
    parts = min(total, workers)
    q, r = divmod(total, parts)
    ranges = []
    start = 0
    for i in range(parts):
        size = q + (1 if i < r else 0)
        ranges.append((start, start + size))
        start += size
    return ranges


def concurrent_benchmark(executor, tasks, repeats=3):
    """Measure wall-clock time of an 8-process map; return stats and last output."""
    samples = []
    last_result = None
    for _ in range(repeats):
        start = time.perf_counter()
        last_result = executor.map(tasks)
        samples.append((time.perf_counter() - start) * 1000.0)
    mean_ms = statistics.mean(samples)
    median_ms = statistics.median(samples)
    std_ms = statistics.stdev(samples) if len(samples) > 1 else 0.0
    return (mean_ms, median_ms, std_ms), last_result


def concurrent_benchmark_factory(executor, task_factory, repeats=3):
    """Like concurrent_benchmark, but build tasks inside the timed interval."""
    samples = []
    last_result = None
    for _ in range(repeats):
        start = time.perf_counter()
        tasks = task_factory()
        last_result = executor.map(tasks)
        samples.append((time.perf_counter() - start) * 1000.0)
    mean_ms = statistics.mean(samples)
    median_ms = statistics.median(samples)
    std_ms = statistics.stdev(samples) if len(samples) > 1 else 0.0
    return (mean_ms, median_ms, std_ms), last_result


def serialize_ems_record(ctx, record):
    return {
        "ct1": [ctx.serialize(x) for x in record["ct1"]],
        "ct2": ctx.serialize(record["ct2"]),
    }


def serialize_ems_trapdoor(ctx, trapdoor, bloom_filter=None,
                           bloom_bits=None, bloom_hash_count=4,
                           include_td3=True, include_gamma=True):
    """Serialize chal=(td,Q), optionally replacing td3 with a Bloom filter.

    Protocol fields in the BF variant are M, pi, keyword_names, td1, td2,
    BF metadata, and Q.  alpha, y, V, keyword values, and the full td3 list
    are deliberately not transmitted.  gamma is optional for compatibility
    with earlier benchmark scripts; the new Exp. 4 script derives it from M.
    """
    matrix = trapdoor.get("M")
    if not matrix:
        raise ValueError("Trapdoor is missing the explicit MSP matrix M")
    if (len(trapdoor.get("pi", [])) != len(matrix) or
            len(trapdoor.get("keyword_names", [])) != len(matrix) or
            len(trapdoor.get("td2", [])) != len(matrix)):
        raise ValueError("MSP rows, pi, keyword names and td2 must align")
    if not trapdoor.get("Q"):
        raise ValueError("The serialized challenge must include a non-empty Q")
    if not include_td3 and bloom_filter is None:
        raise ValueError("td3 can only be omitted when a Bloom filter is supplied")

    payload = {
        "M": [
            [ctx.serialize(value) for value in row]
            for row in matrix
        ],
        "pi": [int(value) for value in trapdoor["pi"]],
        "keyword_names": [as_bytes(value) for value in trapdoor["keyword_names"]],
        "td1": ctx.serialize(trapdoor["td1"]),
        "td2": [ctx.serialize(value) for value in trapdoor["td2"]],
        "Q": [
            (int(index), ctx.serialize(coefficient))
            for index, coefficient in trapdoor["Q"]
        ],
    }

    if include_gamma:
        payload["gamma"] = [ctx.serialize(value) for value in trapdoor["gamma"]]
    if include_td3:
        payload["td3"] = list(trapdoor.get("td3", []))

    if bloom_filter is not None:
        if bloom_bits is None or int(bloom_bits) <= 0:
            raise ValueError("A positive bloom_bits value is required")
        bloom_filter = bytes(bloom_filter)
        expected_bytes = (int(bloom_bits) + 7) // 8
        if len(bloom_filter) != expected_bytes:
            raise ValueError("Bloom-filter length does not match bloom_bits")
        if int(bloom_hash_count) < 1:
            raise ValueError("bloom_hash_count must be positive")
        payload["BF"] = bloom_filter
        payload["BF_m_bits"] = int(bloom_bits)
        payload["BF_hash_count"] = int(bloom_hash_count)

    return payload


def serialize_oneproof_database(ctx, database):
    return [
        (key, fid,
         ctx.serialize(previous) if previous is not None else None,
         ctx.serialize(tag))
        for key, (fid, previous, tag) in database.items()
    ]


def oneproof_index_generation_concurrent(ctx, executor, file_count, keywords):
    """Build OneProof's independent per-keyword state chains concurrently."""
    tasks = [
        {"op": "build_oneproof_keyword_index", "keyword": kw,
         "file_count": file_count}
        for kw in keywords
    ]
    outputs = executor.map(tasks)
    database = {}
    latest_states = {}
    tags_by_keyword = {}
    search_tokens = {}
    for keyword, token, latest_state_bytes, rows in outputs:
        search_tokens[keyword] = token
        latest_states[keyword] = ctx.group.deserialize(latest_state_bytes)
        tags_by_keyword[keyword] = {}
        for key, fid, previous_bytes, tag_bytes in rows:
            previous = ctx.group.deserialize(previous_bytes) if previous_bytes is not None else None
            tag = ctx.group.deserialize(tag_bytes)
            database[key] = (fid, previous, tag)
            tags_by_keyword[keyword][fid] = tag
    return database, latest_states, tags_by_keyword, search_tokens


def oneproof_prepare_auth_data_concurrent(executor, file_count, blocks_per_file):
    """Generate OneProof's per-file authentication data concurrently."""
    tasks = [
        {"op": "prepare_oneproof_auth_file", "file_index": i,
         "blocks": blocks_per_file}
        for i in range(file_count)
    ]
    outputs = executor.map(tasks)
    return {
        fid: (c_values, p_values, r_values)
        for fid, c_values, p_values, r_values in outputs
    }

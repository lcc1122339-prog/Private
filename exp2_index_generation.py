
"""
8-process Index Generation benchmark with concurrent precomputation and progress for:
  1) EMS-PDP
  2) EDI-K
  3) OneProof

Workload:
  N = 10,000 files
  keywords/file = 2, 4, ..., 20
  workers = 8
  repeats = 5
  pairing = Charm-Crypto SS512

Important implementation notes are in README_INDEX.txt.
This is a benchmark implementation/adaptation, not a claim that all three
papers specify identical data structures or identical cryptographic groups.
"""

import argparse
import csv
import hashlib
import multiprocessing as mp
import os
import random
import statistics
import struct
import time
from pathlib import Path

try:
    from Crypto.Cipher import AES
except ImportError as exc:
    raise SystemExit(
        "PyCryptodome is required for AES-256. Install with: "
        "python3 -m pip install pycryptodome"
    ) from exc

try:
    from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, pair
except ImportError as exc:
    raise SystemExit(
        "Charm-Crypto is required. Please install a Charm-Crypto build "
        "with SS512 support in this Python environment."
    ) from exc






DEFAULT_FILES = 10_000
DEFAULT_WORKERS = 8
DEFAULT_REPEATS = 3
DEFAULT_K_VALUES = "2,4,6,8,10,12,14,16,18,20"
DEFAULT_VOCAB_SIZE = 1024
DEFAULT_BLOCKS_PER_FILE = 50



DEFAULT_OCCURRENCES_PER_KEYWORD = 4
DEFAULT_SEED = 20261209

_SENTINEL = 0xFFFFFFFF
_WORKER = None






def pack_u16(value):
    return struct.pack(">H", int(value))


def pack_u32(value):
    return struct.pack(">I", int(value))


def serialize(group, element):
    return bytes(group.serialize(element))


def nonzero_zr(group, value):
    if value == 0:
        return group.init(ZR, 1)
    return value


def aes_ecb_encrypt(key, plaintext):
    """AES-256-ECB with PKCS#7 padding; used for fixed-length index pointers."""
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    return AES.new(key, AES.MODE_ECB).encrypt(padded)


def aes_prp_block(key, block16):
    """One AES-256 permutation on exactly one 16-byte block."""
    if len(block16) != 16:
        raise ValueError("AES PRP input must be exactly 16 bytes")
    return AES.new(key, AES.MODE_ECB).encrypt(block16)


def split_chunks(items, chunk_count):
    """Create at most chunk_count balanced, non-empty chunks."""
    if not items:
        return []
    chunk_count = max(1, min(chunk_count, len(items)))
    base, extra = divmod(len(items), chunk_count)
    chunks = []
    start = 0
    for i in range(chunk_count):
        size = base + (1 if i < extra else 0)
        chunks.append(items[start:start + size])
        start += size
    return chunks


def concurrent_map(pool, function, tasks, label):
    """Collect every task result and show progress at roughly 25% intervals."""
    total = len(tasks)
    print("  [Stage] {}: {} tasks".format(label, total), flush=True)
    results = []
    interval = max(1, (total + 3) // 4)
    for count, result in enumerate(pool.imap_unordered(function, tasks, chunksize=1), 1):
        results.append(result)
        if count % interval == 0 or count == total:
            print("  [Progress] {}: {}/{} tasks".format(label, count, total), flush=True)
    return results


def csv_write(path, rows, fieldnames):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def summarize(samples):
    return {
        "mean_ms": statistics.mean(samples),
        "median_ms": statistics.median(samples),
        "std_ms": statistics.stdev(samples) if len(samples) > 1 else 0.0,
        "min_ms": min(samples),
        "max_ms": max(samples),
    }








class CryptoContext:
    def __init__(self, seed):
        self.seed = str(seed).encode("utf-8")
        self.group = PairingGroup("SS512")

        self.g = self.group.hash(b"IndexBench|SS512|g|" + self.seed, G1)
        self.u = self.group.hash(b"IndexBench|SS512|u|" + self.seed, G1)

        self.b = nonzero_zr(
            self.group,
            self.group.hash(b"IndexBench|SS512|b|" + self.seed, ZR)
        )
        self.s = nonzero_zr(
            self.group,
            self.group.hash(b"IndexBench|SS512|s|" + self.seed, ZR)
        )
        self.sk = nonzero_zr(
            self.group,
            self.group.hash(b"IndexBench|SS512|OneProof-sk|" + self.seed, ZR)
        )

        self.gt_generator = pair(self.g, self.g)

        
        self.edi_av_key = hashlib.sha256(
            b"EDI-K|AV-secret|" + self.seed
        ).digest()
        self.oneproof_mk = hashlib.sha256(
            b"OneProof|keyword-key|" + self.seed
        ).digest()
        self.file_encryption_key = hashlib.sha256(
            b"IndexBench|AES-256|file-key|" + self.seed
        ).digest()

    def warm_up(self):
        """Warm up Charm/PBC and AES before any timed repetition."""
        a = self.group.random(G1)
        x = self.group.random(ZR)
        _ = a ** x
        _ = self.group.hash(b"index-benchmark-warmup", G1)
        _ = self.group.hash(b"index-benchmark-warmup-zr", ZR)
        _ = pair(a, a)
        _ = AES.new(self.edi_av_key, AES.MODE_ECB).encrypt(b"\x00" * 16)
        _ = AES.new(self.oneproof_mk, AES.MODE_ECB).encrypt(b"\x00" * 16)


def _worker_initializer(seed, ready_queue):
    global _WORKER
    _WORKER = CryptoContext(seed)
    _WORKER.warm_up()
    
    ready_queue.put(os.getpid())


def _worker_ping(_):
    return os.getpid()










def build_dataset(file_count, max_keywords, vocab_size, blocks_per_file, seed):
    if max_keywords > vocab_size:
        raise ValueError("max_keywords cannot exceed vocab_size")
    if max_keywords > blocks_per_file:
        raise ValueError("max_keywords cannot exceed blocks_per_file")

    
    
    
    file_ciphertexts = []
    file_abstracts = []

    file_key = hashlib.sha256(
        b"IndexBench|file-encryption|" + str(seed).encode()
    ).digest()

    for fid in range(file_count):
        aes = AES.new(file_key, AES.MODE_ECB)
        ciphertext = bytearray()
        fid_bytes = pack_u32(fid)

        for block_id in range(blocks_per_file):
            plain = hashlib.sha256(
                b"plaintext-block|" + fid_bytes + pack_u32(block_id)
                + str(seed).encode()
            ).digest()[:16]
            ciphertext.extend(aes.encrypt(plain))

        ciphertext = bytes(ciphertext)
        file_ciphertexts.append(ciphertext)
        file_abstracts.append(
            hashlib.sha256(b"file-abstract|" + ciphertext).digest()
        )

    
    
    orders = []
    for fid in range(file_count):
        rng = random.Random(seed + 100_003 * fid)
        orders.append(rng.sample(range(vocab_size), max_keywords))

    return {
        "ciphertexts": file_ciphertexts,
        "file_abstracts": file_abstracts,
        "orders": orders,
    }


def workload_for_k(dataset, keyword_count, file_count, blocks_per_file,
                   occurrences_per_keyword, seed):
    file_terms = [
        sorted(order[:keyword_count])
        for order in dataset["orders"]
    ]

    
    
    postings = [[] for _ in range(max(max(t) for t in file_terms) + 1)]

    file_records = []
    edi_file_records = []

    for fid, terms in enumerate(file_terms):
        file_records.append(
            (fid, terms, dataset["file_abstracts"][fid])
        )

        edi_entries = []
        for position, term_id in enumerate(terms):
            
            
            
            
            rng = random.Random(seed + 1_000_003 * fid + 9_176 * term_id)
            block_numbers = sorted(
                rng.sample(
                    range(1, blocks_per_file + 1),
                    occurrences_per_keyword
                )
            )
            edi_entries.append((term_id, block_numbers))
            postings[term_id].append((fid, position + 1))

        edi_file_records.append((fid, edi_entries))

    return file_terms, postings, file_records, edi_file_records














def _edi_worker(task):
    chunk_id, file_chunk = task
    ctx = _WORKER
    group = ctx.group
    out = bytearray()
    association_count = 0
    block_occurrence_count = 0
    row_count = 0
    edi_prp = AES.new(ctx.edi_av_key, AES.MODE_ECB)

    for fid, term_entries in file_chunk:
        
        
        head_by_trap = {}
        nodes = []

        for term_id, block_numbers in term_entries:
            keyword = f"keyword-{term_id:06d}".encode("utf-8")

            
            
            r = group.random(ZR)
            r_bytes = serialize(group, r)

            
            
            h1 = nonzero_zr(
                group,
                group.hash(keyword + r_bytes, ZR)
            )
            prp_input = hashlib.sha256(serialize(group, h1)).digest()[:16]
            trap = edi_prp.encrypt(prp_input)

            
            
            for block_number in block_numbers:
                old_head = head_by_trap.get(trap, _SENTINEL)
                node_index = len(nodes)
                nodes.append((block_number, old_head))
                head_by_trap[trap] = node_index
                block_occurrence_count += 1

            association_count += 1

        
        
        
        
        out.extend(pack_u32(fid))
        out.extend(pack_u32(len(head_by_trap)))
        out.extend(pack_u32(len(nodes)))

        for trap, head in sorted(head_by_trap.items(), key=lambda x: x[0]):
            out.extend(trap)
            out.extend(pack_u32(head))

        for block_number, next_pointer in nodes:
            out.extend(pack_u32(block_number))
            out.extend(pack_u32(next_pointer))

        row_count += len(head_by_trap)

    return (
        chunk_id, bytes(out), row_count,
        association_count, block_occurrence_count
    )















def _ems_worker(task):
    chunk_id, file_chunk, term_hashes_serialized = task
    ctx = _WORKER
    group = ctx.group

    term_hashes = {
        term_id: group.deserialize(h_bytes)
        for term_id, h_bytes in term_hashes_serialized.items()
    }

    ctcs_blob = bytearray()
    ctpa_blob = bytearray()
    associations = 0

    for fid, term_ids, file_abstract in file_chunk:
        eta = nonzero_zr(
            group,
            group.hash(file_abstract + serialize(group, ctx.s), ZR)
        )
        s_eta = ctx.s * eta

        
        
        ctcs_blob.extend(pack_u32(fid))
        ctcs_blob.extend(pack_u16(len(term_ids)))

        for term_id in term_ids:
            name = f"keyword-{term_id:06d}".encode("utf-8")
            h_name_value = term_hashes[term_id]
            ct1 = h_name_value ** s_eta

            ctcs_blob.extend(pack_u32(term_id))
            ctcs_blob.extend(bytes([len(name)]))
            ctcs_blob.extend(name)
            ctcs_blob.extend(serialize(group, ct1))
            associations += 1

        ct2 = ctx.g ** (ctx.b * s_eta)
        ctcs_blob.extend(serialize(group, ct2))

        ct3 = ctx.gt_generator ** s_eta
        ctpa_blob.extend(pack_u32(fid))
        ctpa_blob.extend(serialize(group, ct3))

    return (
        chunk_id,
        bytes(ctcs_blob),
        bytes(ctpa_blob),
        len(file_chunk),
        associations
    )


def _ems_keyword_hash_worker(used_terms):
    """H1(name||value), computed once for each distinct keyword pair."""
    result = {}
    group = _WORKER.group

    for term_id in used_terms:
        name = f"keyword-{term_id:06d}".encode("utf-8")
        value = f"value-{term_id:06d}".encode("utf-8")
        h = group.hash(name + b"|" + value, G1)
        result[term_id] = serialize(group, h)

    return result


def precompute_ems_keyword_hashes(pool, used_terms, workers):
    chunks = split_chunks(used_terms, workers * 4)
    result = {}
    for part in concurrent_map(pool, _ems_keyword_hash_worker, chunks,
                             "EMS-PDP keyword hashes"):
        result.update(part)
    if len(result) != len(used_terms):
        raise RuntimeError("Incomplete EMS-PDP keyword hashes")
    return result




















def _oneproof_metadata_worker(file_chunk):
    """Compute IDF=H1(C) and H2(IDF) once per file in a worker."""
    group = _WORKER.group
    result = {}

    for fid, ciphertext in file_chunk:
        idf = nonzero_zr(
            group,
            group.hash(ciphertext, ZR)
        )
        idf_ser = serialize(group, idf)
        h_id = group.hash(idf_ser, G1)
        result[fid] = (idf_ser, serialize(group, h_id))

    return result


def precompute_oneproof_file_metadata(pool, ciphertexts, workers):
    chunks = split_chunks(list(enumerate(ciphertexts)), workers * 4)
    result = {}
    for part in concurrent_map(pool, _oneproof_metadata_worker, chunks,
                             "OneProof file metadata"):
        result.update(part)
    if len(result) != len(ciphertexts):
        raise RuntimeError("Incomplete OneProof file metadata")
    return result


def precompute_oneproof_keyword_tokens(main_ctx, used_terms):
    """Deterministic AES-256 keyword tokens T_i=SE.Enc(mk,w_i)."""
    aes = AES.new(main_ctx.oneproof_mk, AES.MODE_ECB)
    result = {}

    for term_id in used_terms:
        keyword = f"keyword-{term_id:06d}".encode("utf-8")
        token_input = hashlib.sha256(b"OneProof|keyword|" + keyword).digest()[:16]
        result[term_id] = aes.encrypt(token_input)

    return result


def _oneproof_worker(task):
    chunk_id, term_records, file_metadata = task
    ctx = _WORKER
    group = ctx.group

    db_blob = bytearray()
    state_collection_blob = bytearray()
    association_count = 0
    h_id_cache = {}  

    for term_id, token, postings in term_records:
        previous_state_bytes = None
        previous_h_current = None
        latest_state_bytes = None

        for fid in postings:
            idf_ser, h_id_ser = file_metadata[fid]
            h_id = h_id_cache.get(fid)
            if h_id is None:
                h_id = group.deserialize(h_id_ser)
                h_id_cache[fid] = h_id

            state = group.random(ZR)
            state_bytes = serialize(group, state)

            
            state_token = group.hash(token + state_bytes, G1)

            
            h_current = group.hash(state_bytes + token, G1)

            if previous_h_current is None:
                tag_base = h_id * h_current
                pointer_plaintext = state_bytes
            else:
                tag_base = h_id * h_current / previous_h_current
                pointer_plaintext = previous_state_bytes

            keyword_tag = tag_base ** ctx.sk

            
            
            pointer_key = hashlib.sha256(state_bytes).digest()
            pointer = aes_ecb_encrypt(pointer_key, pointer_plaintext)

            
            
            
            db_blob.extend(serialize(group, state_token))
            db_blob.extend(token)
            db_blob.extend(pointer)
            db_blob.extend(b"\x01")  
            db_blob.extend(serialize(group, keyword_tag))
            db_blob.extend(idf_ser)

            previous_state_bytes = state_bytes
            previous_h_current = h_current
            latest_state_bytes = state_bytes
            association_count += 1

        
        state_collection_blob.extend(pack_u32(term_id))
        state_collection_blob.extend(token)
        if latest_state_bytes is None:
            state_collection_blob.extend(b"\x00" * 30)
        else:
            state_collection_blob.extend(latest_state_bytes)

    return (
        chunk_id,
        bytes(db_blob),
        bytes(state_collection_blob),
        association_count,
        len(term_records)
    )






def make_file_tasks(file_records, workers, chunks_per_worker=4):
    chunks = split_chunks(file_records, workers * chunks_per_worker)
    return [(i, chunk) for i, chunk in enumerate(chunks)]


def make_oneproof_tasks(postings, tokens, file_metadata, workers,
                        terms_per_task=32):
    used_terms = sorted(tokens.keys())
    term_chunks = split_chunks(used_terms, max(1, (len(used_terms) + terms_per_task - 1)
                                               // terms_per_task))
    tasks = []

    for chunk_id, term_chunk in enumerate(term_chunks):
        term_records = []
        needed_files = set()

        for term_id in term_chunk:
            term_postings = [fid for fid, _block in postings[term_id]]
            term_records.append((term_id, tokens[term_id], term_postings))
            needed_files.update(term_postings)

        metadata_subset = {
            fid: file_metadata[fid]
            for fid in needed_files
        }
        tasks.append((chunk_id, term_records, metadata_subset))

    return tasks

















def run_ems_once(pool, main_ctx, file_records, used_terms, workers):
    start = time.perf_counter()

    term_hashes = precompute_ems_keyword_hashes(pool, used_terms, workers)
    tasks = make_file_tasks(file_records, workers)
    tasks = [
        (chunk_id, chunk, term_hashes)
        for chunk_id, chunk in tasks
    ]

    results = concurrent_map(pool, _ems_worker, tasks, "EMS-PDP index construction")
    results.sort(key=lambda x: x[0])

    ctcs = b"".join(x[1] for x in results)
    ctpa = b"".join(x[2] for x in results)
    associations = sum(x[4] for x in results)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "elapsed_ms": elapsed_ms,
        "primary": ctcs,
        "auxiliary": ctpa,
        "records": sum(x[3] for x in results),
        "associations": associations,
    }


def run_edi_once(pool, edi_file_records, workers):
    start = time.perf_counter()

    tasks = make_file_tasks(edi_file_records, workers)
    results = concurrent_map(pool, _edi_worker, tasks, "EDI-K index construction")
    results.sort(key=lambda x: x[0])

    index_blob = b"".join(x[1] for x in results)
    row_count = sum(x[2] for x in results)
    associations = sum(x[3] for x in results)
    block_occurrences = sum(x[4] for x in results)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "elapsed_ms": elapsed_ms,
        "primary": index_blob,
        "auxiliary": b"",
        "records": row_count,
        "associations": associations,
        "block_occurrences": block_occurrences,
    }


def run_oneproof_once(pool, main_ctx, ciphertexts, postings, used_terms,
                      workers):
    start = time.perf_counter()

    
    file_metadata = precompute_oneproof_file_metadata(pool, ciphertexts, workers)
    tokens = precompute_oneproof_keyword_tokens(main_ctx, used_terms)

    tasks = make_oneproof_tasks(
        postings, tokens, file_metadata, workers
    )
    results = concurrent_map(pool, _oneproof_worker, tasks, "OneProof index construction")
    results.sort(key=lambda x: x[0])

    db_blob = b"".join(x[1] for x in results)
    ss_blob = b"".join(x[2] for x in results)
    associations = sum(x[3] for x in results)
    keyword_count = sum(x[4] for x in results)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "elapsed_ms": elapsed_ms,
        "primary": db_blob,
        "auxiliary": ss_blob,
        "records": associations,
        "associations": associations,
        "keyword_count": keyword_count,
    }






def main():
    parser = argparse.ArgumentParser(
        description="Fair 8-process EMS-PDP / EDI-K / OneProof IndexGen benchmark"
    )
    parser.add_argument("--files", type=int, default=DEFAULT_FILES)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--k-values", type=str, default=DEFAULT_K_VALUES)
    parser.add_argument("--vocab-size", type=int, default=DEFAULT_VOCAB_SIZE)
    parser.add_argument("--blocks-per-file", type=int,
                        default=DEFAULT_BLOCKS_PER_FILE)
    parser.add_argument("--occurrences-per-keyword", type=int,
                        default=DEFAULT_OCCURRENCES_PER_KEYWORD)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--output-dir", type=str, default="index_exp_results_progress")
    args = parser.parse_args()

    k_values = [int(x.strip()) for x in args.k_values.split(",") if x.strip()]
    if not k_values or min(k_values) < 1:
        raise SystemExit("Invalid --k-values")
    if args.repeats < 2:
        raise SystemExit("--repeats must be >= 2 to report a meaningful std")
    if args.workers != 8:
        print(f"[Warning] Requested workers={args.workers}; the target setup uses 8.")
    if max(k_values) > args.vocab_size:
        raise SystemExit("max K must be <= vocab size")
    if args.occurrences_per_keyword < 1:
        raise SystemExit("--occurrences-per-keyword must be >= 1")
    if args.occurrences_per_keyword > args.blocks_per_file:
        raise SystemExit("--occurrences-per-keyword cannot exceed blocks per file")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    snapshot_dir = output_dir / "index_snapshots"
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 78)
    print("Index Generation Benchmark")
    print("Pairing              : SS512")
    print("Files                :", args.files)
    print("Keyword counts       :", k_values)
    print("Workers              :", args.workers)
    print("Repeats              :", args.repeats)
    print("Vocabulary size      :", args.vocab_size)
    print("Blocks per file      :", args.blocks_per_file)
    print("EDI occurrences/keyword:", args.occurrences_per_keyword)
    print("Timing               : precompute + index construction + result assembly")
    print("Excluded             : input generation, AES file encryption, process startup")
    print("Note                 : stage progress output is included in wall-clock time")
    print("=" * 78)

    print("[Setup] Building common synthetic input data...")
    dataset = build_dataset(
        args.files, max(k_values), args.vocab_size,
        args.blocks_per_file, args.seed
    )

    
    main_ctx = CryptoContext(args.seed)

    mp_ctx = mp.get_context("spawn")
    ready_queue = mp_ctx.Queue()
    pool = mp_ctx.Pool(
        processes=args.workers,
        initializer=_worker_initializer,
        initargs=(args.seed, ready_queue)
    )

    try:
        worker_pids = [
            ready_queue.get(timeout=180)
            for _ in range(args.workers)
        ]
        print(
            f"[Concurrent] {len(set(worker_pids))} worker processes initialized "
            f"(requested={args.workers}, PIDs={sorted(set(worker_pids))})"
        )

        raw_rows = []
        summary_rows = []

        for keyword_count in k_values:
            print("\n" + "-" * 78)
            print(f"Files = {args.files}, keywords/file = {keyword_count}")

            file_terms, postings, file_records, edi_file_records = workload_for_k(
                dataset, keyword_count, args.files, args.blocks_per_file,
                args.occurrences_per_keyword, args.seed
            )
            used_terms = sorted({
                term_id for terms in file_terms for term_id in terms
            })

            schemes = [
                ("EMS-PDP", run_ems_once),
                ("EDI-K", run_edi_once),
                ("OneProof", run_oneproof_once),
            ]

            for scheme_name, runner in schemes:
                samples = []
                size_primary = []
                size_auxiliary = []
                record_counts = []
                association_counts = []
                block_occurrence_counts = []
                last_result = None

                for repeat in range(args.repeats):
                    print("[Start] K={} | {} | repeat {}/{}".format(
                        keyword_count, scheme_name, repeat + 1, args.repeats), flush=True)
                    if scheme_name == "EMS-PDP":
                        result = runner(
                            pool, main_ctx, file_records, used_terms,
                            args.workers
                        )
                    elif scheme_name == "EDI-K":
                        result = runner(
                            pool, edi_file_records, args.workers
                        )
                    else:
                        result = runner(
                            pool, main_ctx, dataset["ciphertexts"],
                            postings, used_terms, args.workers
                        )

                    expected = args.files * keyword_count
                    if result["associations"] != expected:
                        raise RuntimeError("{}: expected {} associations, got {}".format(
                            scheme_name, expected, result["associations"]))
                    print("[Done] {} | repeat {}/{} | {:.3f} ms".format(
                        scheme_name, repeat + 1, args.repeats, result["elapsed_ms"]), flush=True)
                    samples.append(result["elapsed_ms"])
                    size_primary.append(len(result["primary"]))
                    size_auxiliary.append(len(result["auxiliary"]))
                    record_counts.append(result["records"])
                    association_counts.append(result["associations"])
                    block_occurrence_counts.append(
                        result.get("block_occurrences", 0)
                    )
                    last_result = result

                    raw_rows.append({
                        "files": args.files,
                        "keywords_per_file": keyword_count,
                        "scheme": scheme_name,
                        "repeat": repeat + 1,
                        "elapsed_ms": f'{result["elapsed_ms"]:.6f}',
                        "primary_index_bytes": len(result["primary"]),
                        "auxiliary_index_bytes": len(result["auxiliary"]),
                        "total_index_bytes": (
                            len(result["primary"]) + len(result["auxiliary"])
                        ),
                        "records": result["records"],
                        "keyword_file_associations": result["associations"],
                        "keyword_block_occurrences": result.get("block_occurrences", 0),
                        "workers": args.workers,
                    })
                    
                    csv_write(output_dir / "index_generation_raw.csv",
                              raw_rows, list(raw_rows[0]))

                stats = summarize(samples)
                primary_bytes = int(statistics.median(size_primary))
                auxiliary_bytes = int(statistics.median(size_auxiliary))
                total_bytes = primary_bytes + auxiliary_bytes

                summary = {
                    "files": args.files,
                    "keywords_per_file": keyword_count,
                    "scheme": scheme_name,
                    "workers": args.workers,
                    "repeats": args.repeats,
                    "mean_ms": f'{stats["mean_ms"]:.6f}',
                    "median_ms": f'{stats["median_ms"]:.6f}',
                    "std_ms": f'{stats["std_ms"]:.6f}',
                    "min_ms": f'{stats["min_ms"]:.6f}',
                    "max_ms": f'{stats["max_ms"]:.6f}',
                    "primary_index_bytes": primary_bytes,
                    "auxiliary_index_bytes": auxiliary_bytes,
                    "total_index_bytes": total_bytes,
                    "total_index_MiB": f'{total_bytes / (1024 * 1024):.6f}',
                    "records": int(statistics.median(record_counts)),
                    "keyword_file_associations": int(
                        statistics.median(association_counts)
                    ),
                    "keyword_block_occurrences": int(
                        statistics.median(block_occurrence_counts)
                    ),
                }
                summary_rows.append(summary)
                csv_write(output_dir / "index_generation_summary.csv",
                          summary_rows, list(summary_rows[0]))

                print(
                    f"{scheme_name:<12} "
                    f"mean={stats['mean_ms']:.3f} ms, "
                    f"median={stats['median_ms']:.3f} ms, "
                    f"std={stats['std_ms']:.3f} ms, "
                    f"index={total_bytes / (1024 * 1024):.3f} MiB"
                )

                
                if (keyword_count == max(k_values)
                        and scheme_name == "EMS-PDP"):
                    (snapshot_dir / "ems_ctCS.bin").write_bytes(
                        last_result["primary"]
                    )
                    (snapshot_dir / "ems_ctTPA.bin").write_bytes(
                        last_result["auxiliary"]
                    )
                elif (keyword_count == max(k_values)
                      and scheme_name == "EDI-K"):
                    (snapshot_dir / "edi_k_keyword_chain_index.bin").write_bytes(
                        last_result["primary"]
                    )
                elif (keyword_count == max(k_values)
                      and scheme_name == "OneProof"):
                    (snapshot_dir / "oneproof_DB.bin").write_bytes(
                        last_result["primary"]
                    )
                    (snapshot_dir / "oneproof_SS_state_collection.bin").write_bytes(
                        last_result["auxiliary"]
                    )

        raw_fields = [
            "files", "keywords_per_file", "scheme", "repeat", "elapsed_ms",
            "primary_index_bytes", "auxiliary_index_bytes", "total_index_bytes",
            "records", "keyword_file_associations",
            "keyword_block_occurrences", "workers"
        ]
        summary_fields = [
            "files", "keywords_per_file", "scheme", "workers", "repeats",
            "mean_ms", "median_ms", "std_ms", "min_ms", "max_ms",
            "primary_index_bytes", "auxiliary_index_bytes",
            "total_index_bytes", "total_index_MiB", "records",
            "keyword_file_associations", "keyword_block_occurrences"
        ]

        csv_write(output_dir / "index_generation_raw.csv", raw_rows, raw_fields)
        csv_write(
            output_dir / "index_generation_summary.csv",
            summary_rows, summary_fields
        )

        print("\n" + "=" * 78)
        print("Finished.")
        print("Raw results     :", output_dir / "index_generation_raw.csv")
        print("Summary results :", output_dir / "index_generation_summary.csv")
        print("Index snapshots :", snapshot_dir)
        print("=" * 78)

    except BaseException:
        pool.terminate()
        raise
    else:
        pool.close()
    finally:
        pool.join()
        ready_queue.close()


if __name__ == "__main__":
    mp.freeze_support()
    main()

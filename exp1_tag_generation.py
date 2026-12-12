
"""Experiment 1: Tag generation using 8 worker processes."""

from bench_common import (
    CryptoContext, ConcurrentExecutor, split_ranges, concurrent_benchmark,
    print_result, save_csv
)

N_WORKERS = 8
FILE_COUNTS = list(range(50, 501, 50))
BLOCKS_PER_FILE = 50
KEYWORDS_PER_FILE = 10
REPEATS = 3


def make_tasks(scheme, file_count):
    return [
        {"op": "tag_chunk", "scheme": scheme, "start": start,
         "end": end, "blocks": BLOCKS_PER_FILE}
        for start, end in split_ranges(file_count, N_WORKERS)
    ]


def main():
    ctx = CryptoContext()
    rows = []
    print("Experiment 1 - Tag Generation")
    print(f"Worker processes: {N_WORKERS}")
    print(f"Detected logical CPUs: {__import__('os').cpu_count()}")
    print("Blocks/file =", BLOCKS_PER_FILE,
          "| Keywords/file =", KEYWORDS_PER_FILE)

    with ConcurrentExecutor(ctx, N_WORKERS) as pool:
        for file_count in FILE_COUNTS:
            print("\nFiles =", file_count)
            for scheme in ("EMS-PDP", "EDI-K-proxy", "OneProof"):
                result, counts = concurrent_benchmark(
                    pool, make_tasks(scheme, file_count), REPEATS
                )
                print_result(scheme, result)
                rows.append({
                    "files": file_count,
                    "blocks_per_file": BLOCKS_PER_FILE,
                    "keywords_per_file": KEYWORDS_PER_FILE,
                    "scheme": scheme,
                    "workers": N_WORKERS,
                    "mean_ms": result[0],
                    "median_ms": result[1],
                    "std_ms": result[2],
                    "operations_per_run": sum(counts),
                })

    save_csv("exp1_tag_generation.csv", rows)
    print("\nSaved: exp1_tag_generation.csv")


if __name__ == "__main__":
    main()

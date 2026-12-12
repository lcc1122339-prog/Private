
import sys

from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, pair
import statistics
import time




timer = getattr(time, "perf_counter", time.time)


class MeasureOperations:
    """
    Benchmark primitive operations under the symmetric pairing:

        e: G1 x G1 -> GT

    Pairing parameter set: SS512
    """

    def __init__(self, group_obj):
        self.group = group_obj

    def warm_up(self, iterations=20):
        """
        Warm up Python, Charm-Crypto, and the underlying PBC library.
        """
        for i in range(iterations):
            a = self.group.random(G1)
            b = self.group.random(G1)
            k = self.group.random(ZR)

            _ = a * b
            _ = a ** k

            gt = pair(a, b)
            _ = gt ** k

            _ = self.group.hash(
                f"warm-up-{i}".encode("utf-8"),
                G1
            )

            _ = self.group.hash(
                f"warm-up-zr-{i}".encode("utf-8"),
                ZR
            )

    @staticmethod
    def benchmark(operation, rounds=30, batch_size=100):
        """
        Run an operation in batches.

        Returns per-operation times in milliseconds.
        """
        samples_ms = []

        
        for _ in range(5):
            operation()

        for _ in range(rounds):
            start = timer()

            for _ in range(batch_size):
                operation()

            end = timer()

            per_operation_ms = (
                (end - start) * 1000.0 / batch_size
            )
            samples_ms.append(per_operation_ms)

        mean_ms = statistics.mean(samples_ms)
        median_ms = statistics.median(samples_ms)

        if len(samples_ms) > 1:
            std_ms = statistics.stdev(samples_ms)
        else:
            std_ms = 0.0

        return mean_ms, median_ms, std_ms

    @staticmethod
    def print_result(name, result):
        mean_ms, median_ms, std_ms = result

        print(
            f"{name:<25} "
            f"mean={mean_ms:.6f} ms, "
            f"median={median_ms:.6f} ms, "
            f"std={std_ms:.6f} ms"
        )

    def measure_choose_g1(self):
        result = self.benchmark(
            operation=lambda: self.group.random(G1),
            rounds=30,
            batch_size=100
        )
        self.print_result("choose_G1", result)

    def measure_multiply_g1(self):
        a = self.group.random(G1)
        b = self.group.random(G1)

        result = self.benchmark(
            operation=lambda: a * b,
            rounds=30,
            batch_size=5000
        )
        self.print_result("multiply_G1", result)

    def measure_multiply_gt(self):
        a = self.group.random(G1)
        b = self.group.random(G1)
        c = self.group.random(G1)
        d = self.group.random(G1)

        
        gt_a = pair(a, b)
        gt_b = pair(c, d)

        result = self.benchmark(
            operation=lambda: gt_a * gt_b,
            rounds=30,
            batch_size=5000
        )
        self.print_result("multiply_GT", result)

    def measure_exp_g1(self):
        a = self.group.random(G1)
        k = self.group.random(ZR)

        result = self.benchmark(
            operation=lambda: a ** k,
            rounds=30,
            batch_size=100
        )
        self.print_result("exp_G1", result)

    def measure_exp_gt(self):
        a = self.group.random(G1)
        b = self.group.random(G1)
        k = self.group.random(ZR)

        
        gt_element = pair(a, b)

        result = self.benchmark(
            operation=lambda: gt_element ** k,
            rounds=30,
            batch_size=500
        )
        self.print_result("exp_GT", result)

    def measure_hash_g1(self):
        data = b"keyword-name|keyword-value"

        result = self.benchmark(
            operation=lambda: self.group.hash(data, G1),
            rounds=30,
            batch_size=100
        )
        self.print_result("hash_to_G1", result)

    def measure_hash_zr(self):
        data = b"keyword-name|keyword-value"

        result = self.benchmark(
            operation=lambda: self.group.hash(data, ZR),
            rounds=30,
            batch_size=100
        )
        self.print_result("hash_to_ZR", result)

    def measure_pair(self):
        a = self.group.random(G1)
        b = self.group.random(G1)

        result = self.benchmark(
            operation=lambda: pair(a, b),
            rounds=30,
            batch_size=100
        )
        self.print_result("pair_G1_G1_to_GT", result)


def main():
    pairing_group = PairingGroup("SS512")

    print("=" * 72)
    print("Pairing parameter : SS512")
    print("Pairing type      : Type-I symmetric pairing")
    print("Python version    :", sys.version.replace("\n", " "))
    print("Pairing map       : G1 x G1 -> GT")
    print("Output unit       : milliseconds per operation")
    print("=" * 72)

    measure = MeasureOperations(pairing_group)
    measure.warm_up()

    measure.measure_choose_g1()
    measure.measure_multiply_g1()
    measure.measure_multiply_gt()
    measure.measure_exp_g1()
    measure.measure_exp_gt()
    measure.measure_hash_g1()
    measure.measure_hash_zr()
    measure.measure_pair()


if __name__ == "__main__":
    main()

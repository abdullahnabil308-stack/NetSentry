from time import perf_counter
from src.nids.detector import DetectionEngine


def make_packet(index):
    return {
        "source_ip": f"10.0.{index % 255}.{(index % 254) + 1}",
        "destination_ip": "192.168.1.10",
        "protocol": "TCP",
        "source_port": 50000,
        "destination_port": 80,
        "tcp_flags": "A"
    }


def run_benchmark(packet_count):
    engine = DetectionEngine()

    start = perf_counter()

    for index in range(packet_count):
        engine.analyze(make_packet(index))

    elapsed = perf_counter() - start

    print(f"\nPackets: {packet_count:,}")
    print(f"Time: {elapsed:.4f} seconds")
    print(f"Throughput: {packet_count / elapsed:,.2f} packets/sec")
    print(f"Average: {(elapsed / packet_count) * 1000:.6f} ms/packet")


if __name__ == "__main__":
    print("========== NIDS LOAD BENCHMARK ==========")

    for count in [10_000, 100_000, 500_000]:
        run_benchmark(count)

    print("\n==========================================")

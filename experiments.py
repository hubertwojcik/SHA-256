import os
import time
import hashlib
import random
import matplotlib.pyplot as plt

from sha256 import sha256_custom, SHA256
from hamming import hamming_distance_bytes

# -------------------------------
# 1. Dowolna długość wejścia
# -------------------------------
def experiment_variable_input_size():
    print("[1] Zmienna długość wejścia")

    sizes = [0, 1, 10, 100, 1_000, 10_000, 100_000]
    output_lengths = []

    for size in sizes:
        data = os.urandom(size)
        digest = sha256_custom(data)
        output_lengths.append(len(digest))
        print(f"  Wejście: {size:>6} B → Wyjście: {len(digest)} B")

    plt.figure()
    plt.plot(sizes, output_lengths, marker="o")
    plt.title("Stała długość skrótu SHA-256")
    plt.xlabel("Długość wejścia [B]")
    plt.ylabel("Długość skrótu [B]")
    plt.grid()
    plt.show()


def flip_one_random_bit(data: bytes) -> tuple[bytes, int]:
    """
    Zwraca kopię danych z odwróconym jednym losowym bitem oraz indeks bitu.
    """
    if len(data) == 0:
        return data, -1
    bit_index = random.randrange(len(data) * 8)
    byte_index, bit_in_byte = divmod(bit_index, 8)
    mutable = bytearray(data)
    mutable[byte_index] ^= (1 << (7 - bit_in_byte))
    return bytes(mutable), bit_index


# -------------------------------
# 2. Efekt lawinowy
# -------------------------------
def experiment_avalanche_effect():
    print("\n[2] Efekt lawinowy (zmiana 1 bitu)")

    message = b"Test wiadomosci do sprawdzenia efektu lawinowego"
    distances = []

    for i in range(50):
        modified, _ = flip_one_random_bit(message)
        h1 = sha256_custom(message)
        h2 = sha256_custom(modified)
        dist = hamming_distance_bytes(h1, h2)
        distances.append(dist)

    print(f"  Średnia odległość Hamminga: {sum(distances)/len(distances):.2f} bitów")

    plt.figure()
    plt.hist(distances, bins=10)
    plt.title("Efekt lawinowy – rozkład odległości Hamminga")
    plt.xlabel("Odległość Hamminga [bity]")
    plt.ylabel("Liczba przypadków")
    plt.grid()
    plt.show()


# -------------------------------
# 3. Odległość Hamminga – różne teksty
# -------------------------------
def experiment_hamming_distance_random_texts():
    print("\n[3] Odległość Hamminga dla losowych tekstów")

    distances = []

    for _ in range(50):
        a = os.urandom(64)
        b = os.urandom(64)
        ha = sha256_custom(a)
        hb = sha256_custom(b)
        distances.append(hamming_distance_bytes(ha, hb))

    print(f"  Średnia odległość Hamminga: {sum(distances)/len(distances):.2f} bitów")

    plt.figure()
    plt.hist(distances, bins=10)
    plt.title("Odległość Hamminga dla losowych danych")
    plt.xlabel("Odległość Hamminga [bity]")
    plt.ylabel("Liczba przypadków")
    plt.grid()
    plt.show()


# -------------------------------
# 4. Porównanie czasu
# -------------------------------
def experiment_time_comparison():
    print("\n[4] Porównanie czasu – custom vs hashlib")

    data = os.urandom(1024)
    iterations = 5000

    start = time.perf_counter()
    for _ in range(iterations):
        sha256_custom(data)
    custom_time = time.perf_counter() - start

    start = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha256(data).digest()
    lib_time = time.perf_counter() - start

    print(f"  Custom   : {custom_time:.4f} s")
    print(f"  hashlib : {lib_time:.4f} s")

    plt.figure()
    plt.bar(["Custom", "hashlib"], [custom_time, lib_time])
    plt.title("Porównanie czasu generowania SHA-256")
    plt.ylabel("Czas [s]")
    plt.grid(axis="y")
    plt.show()

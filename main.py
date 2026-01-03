from __future__ import annotations

"""
main.py – punkt wejścia do eksperymentów SHA-256
Uruchom:
    python main.py
"""

from experiments import (
    experiment_variable_input_size,
    experiment_avalanche_effect,
    experiment_hamming_distance_random_texts,
    experiment_time_comparison,
)

def main():
    print("=== LAB 4: SHA-256 – EKSPERYMENTY ===\n")

    experiment_variable_input_size()
    experiment_avalanche_effect()
    experiment_hamming_distance_random_texts()
    experiment_time_comparison()

    print("\n=== KONIEC EKSPERYMENTÓW ===")

if __name__ == "__main__":
    main()

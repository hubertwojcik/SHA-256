class Hamming:
    @staticmethod
    def distance_bytes(a: bytes, b: bytes) -> int:
        """
        Oblicza odległość Hamminga pomiędzy dwoma ciągami bajtów.
        Odległość Hamminga = liczba różniących się bitów.
        """
        if len(a) != len(b):
            raise ValueError("Ciągi muszą mieć tę samą długość")

        def _popcount8(v: int) -> int:
            # Kompatybilność dla starszych wersji Pythona bez int.bit_count
            try:
                return v.bit_count()  # type: ignore[attr-defined]
            except AttributeError:
                return bin(v).count("1")

        distance = 0
        for x, y in zip(a, b):
            distance += _popcount8(x ^ y)

        return distance


def hamming_distance_bytes(a: bytes, b: bytes) -> int:
    """
    Zachowana kompatybilność funkcjonalna – wywołuje metodę klasową.
    """
    return Hamming.distance_bytes(a, b)

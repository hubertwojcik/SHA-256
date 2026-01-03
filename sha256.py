class SHA256:
    """
    Implementacja SHA-256 w podejściu obiektowym.
    Klasa jest bezstanowa; metody klasowe/ statyczne realizują obliczenia.
    """

    # Stałe K – 64 słowa 32-bitowe
    K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    # Wartości początkowe rejestrów (H0–H7)
    H0 = [
        0x6a09e667,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ]

    @staticmethod
    def _rotr(x: int, n: int) -> int:
        return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF))

    @staticmethod
    def _shr(x: int, n: int) -> int:
        return x >> n

    @staticmethod
    def _ch(x: int, y: int, z: int) -> int:
        return (x & y) ^ (~x & z)

    @staticmethod
    def _maj(x: int, y: int, z: int) -> int:
        return (x & y) ^ (x & z) ^ (y & z)

    @classmethod
    def _big_sigma0(cls, x: int) -> int:
        return cls._rotr(x, 2) ^ cls._rotr(x, 13) ^ cls._rotr(x, 22)

    @classmethod
    def _big_sigma1(cls, x: int) -> int:
        return cls._rotr(x, 6) ^ cls._rotr(x, 11) ^ cls._rotr(x, 25)

    @classmethod
    def _small_sigma0(cls, x: int) -> int:
        return cls._rotr(x, 7) ^ cls._rotr(x, 18) ^ cls._shr(x, 3)

    @classmethod
    def _small_sigma1(cls, x: int) -> int:
        return cls._rotr(x, 17) ^ cls._rotr(x, 19) ^ cls._shr(x, 10)

    @staticmethod
    def _pad_message(data: bytes) -> bytes:
        ml = len(data) * 8
        padded = data + b"\x80"
        while (len(padded) % 64) != 56:
            padded += b"\x00"
        padded += ml.to_bytes(8, "big")
        return padded

    @classmethod
    def digest(cls, data: bytes) -> bytes:
        h = cls.H0[:]
        padded_data = cls._pad_message(data)

        for i in range(0, len(padded_data), 64):
            block = padded_data[i:i + 64]

            W = [0] * 64
            for t in range(16):
                W[t] = int.from_bytes(block[t*4:(t+1)*4], "big")
            for t in range(16, 64):
                W[t] = (
                    W[t - 16]
                    + cls._small_sigma0(W[t - 15])
                    + W[t - 7]
                    + cls._small_sigma1(W[t - 2])
                ) & 0xFFFFFFFF

            a, b, c, d, e, f, g, h_temp = h

            for t in range(64):
                T1 = (
                    h_temp
                    + cls._big_sigma1(e)
                    + cls._ch(e, f, g)
                    + cls.K[t]
                    + W[t]
                ) & 0xFFFFFFFF

                T2 = (cls._big_sigma0(a) + cls._maj(a, b, c)) & 0xFFFFFFFF

                h_temp = g
                g = f
                f = e
                e = (d + T1) & 0xFFFFFFFF
                d = c
                c = b
                b = a
                a = (T1 + T2) & 0xFFFFFFFF

            h = [
                (h[0] + a) & 0xFFFFFFFF,
                (h[1] + b) & 0xFFFFFFFF,
                (h[2] + c) & 0xFFFFFFFF,
                (h[3] + d) & 0xFFFFFFFF,
                (h[4] + e) & 0xFFFFFFFF,
                (h[5] + f) & 0xFFFFFFFF,
                (h[6] + g) & 0xFFFFFFFF,
                (h[7] + h_temp) & 0xFFFFFFFF,
            ]

        return b"".join(x.to_bytes(4, "big") for x in h)


def sha256_custom(data: bytes) -> bytes:
    """
    Wrapper dla kompatybilności – wywołuje klasową implementację.
    """
    return SHA256.digest(data)

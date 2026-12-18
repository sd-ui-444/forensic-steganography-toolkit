
import hashlib
import hmac


PBKDF2_ITERATIONS = 600_000


def derive_position_key(password: str, salt: bytes) -> bytes:
    """
    Derive a cryptographic key from a password and random salt.
    """

    if not password:
        raise ValueError("Password cannot be empty.")

    if len(salt) < 16:
        raise ValueError("Salt must contain at least 16 bytes.")

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )


class HMACRandom:
    """
    Generate a deterministic cryptographic byte stream using HMAC-SHA256.
    """

    def __init__(self, key: bytes):
        if not key:
            raise ValueError("Key cannot be empty.")

        self.key = key
        self.counter = 0
        self.buffer = b""

    def read(self, count: int) -> bytes:
        while len(self.buffer) < count:
            block = hmac.new(
                self.key,
                self.counter.to_bytes(8, "big"),
                hashlib.sha256,
            ).digest()

            self.counter += 1
            self.buffer += block

        result = self.buffer[:count]
        self.buffer = self.buffer[count:]

        return result

    def randbelow(self, upper_bound: int) -> int:
        if upper_bound <= 0:
            raise ValueError("Upper bound must be positive.")

        byte_count = (upper_bound.bit_length() + 7) // 8
        range_size = 1 << (8 * byte_count)
        limit = range_size - (range_size % upper_bound)

        while True:
            candidate = int.from_bytes(
                self.read(byte_count),
                "big",
            )

            if candidate < limit:
                return candidate % upper_bound


def generate_positions(
    capacity: int,
    count: int,
    key: bytes,
) -> list[int]:
    """
    Generate unique pseudorandom positions within the given capacity.
    """

    if capacity < 0 or count < 0:
        raise ValueError("Capacity and count cannot be negative.")

    if count > capacity:
        raise ValueError("Requested positions exceed capacity.")

    generator = HMACRandom(key)

    swaps = {}
    positions = []

    for index in range(count):
        selected = index + generator.randbelow(capacity - index)

        current_value = swaps.get(index, index)
        selected_value = swaps.get(selected, selected)

        swaps[index] = selected_value
        swaps[selected] = current_value

        positions.append(selected_value)

    return positions

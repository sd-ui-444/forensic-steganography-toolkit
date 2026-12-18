def set_lsb(value: int, bit: int) -> int:
    """
    Replace the least significant bit of a value.
    """
    if not 0 <= value <= 255:
        raise ValueError("Value must be between 0 and 255.")

    if bit not in (0, 1):
        raise ValueError("Bit must be either 0 or 1.")

    return (value & 0b11111110) | bit


def get_lsb(value: int) -> int:
    """
    Extract the least significant bit of a value.
    """
    if not 0 <= value <= 255:
        raise ValueError("Value must be between 0 and 255.")

    return value & 1
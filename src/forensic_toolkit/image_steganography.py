from forensic_toolkit.bit_utils import bits_to_bytes
from forensic_toolkit.image_lsb import extract_bits_from_image
from forensic_toolkit.payload_handler import extract_payload
from pathlib import Path
import hashlib
import secrets
import struct

from PIL import Image

from forensic_toolkit.payload_handler import package_payload
from forensic_toolkit.bit_utils import bytes_to_bits
from forensic_toolkit.image_lsb import embed_bits_in_image
from forensic_toolkit.lsb_utils import set_lsb, get_lsb
from forensic_toolkit.position_utils import derive_position_key

BOOTSTRAP_SIZE = 22
BOOTSTRAP_BITS = BOOTSTRAP_SIZE * 8
BOOTSTRAP_VERSION = 1

BOOTSTRAP_FLAG_ENCRYPTED = 0x01

def build_bootstrap(
    salt: bytes,
    envelope_length: int,
    flags: int = 0,
) -> bytes:
    if len(salt) != 16:
        raise ValueError("Salt must be exactly 16 bytes.")

    if not 0 <= envelope_length <= 0xFFFFFFFF:
        raise ValueError("Invalid envelope length.")

    if not 0 <= flags <= 255:
        raise ValueError("Invalid flags.")

    return struct.pack(
        ">16sIBB",
        salt,
        envelope_length,
        BOOTSTRAP_VERSION,
        flags,
    )


def parse_bootstrap(data: bytes) -> tuple[bytes, int, int]:
    if len(data) != BOOTSTRAP_SIZE:
        raise ValueError("Invalid bootstrap size.")

    salt, envelope_length, version, flags = struct.unpack(
        ">16sIBB",
        data,
    )

    if version != BOOTSTRAP_VERSION:
        raise ValueError("Unsupported bootstrap version.")

    if flags & ~BOOTSTRAP_FLAG_ENCRYPTED:
        raise ValueError("Unsupported bootstrap flags.")

    return salt, envelope_length, flags

def embed_bootstrap(
    image_path: str | Path,
    output_path: str | Path,
    bootstrap_data: bytes,
) -> None:
    """Store bootstrap bytes sequentially in the first RGB channel positions."""

    if len(bootstrap_data) != BOOTSTRAP_SIZE:
        raise ValueError("Invalid bootstrap data size.")

    image_path = Path(image_path)
    output_path = Path(output_path)

    if image_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different.")

    with Image.open(image_path) as original:
        image_format = original.format

        if image_format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        image = original.convert("RGB")

    width, height = image.size
    capacity = width * height * 3

    if capacity < BOOTSTRAP_BITS:
        raise ValueError("Image is too small for the bootstrap header.")

    bits = bytes_to_bits(bootstrap_data)
    pixels = image.load()

    for position, bit in enumerate(bits):
        pixel_index, channel_index = divmod(position, 3)

        x = pixel_index % width
        y = pixel_index // width

        channels = list(pixels[x, y])

        channels[channel_index] = set_lsb(
            channels[channel_index],
            bit,
        )

        pixels[x, y] = tuple(channels)

    image.save(output_path, format=image_format)


def embed_file_in_image(
    carrier_path: str | Path,
    payload_path: str | Path,
    output_path: str | Path,
    password: str | None = None,
) -> dict:

    carrier_path = Path(carrier_path)
    payload_path = Path(payload_path)
    output_path = Path(output_path)

    if not carrier_path.is_file():
        raise FileNotFoundError(carrier_path)

    if not payload_path.is_file():
        raise FileNotFoundError(payload_path)

    if carrier_path.resolve() == output_path.resolve():
        raise ValueError("Carrier and output paths must be different.")

    payload = payload_path.read_bytes()

    # Package the payload, optionally encrypting it.
    envelope = package_payload(
        payload,
        payload_path.name,
        password=password,
    )

    # Generate a separate random salt for embedding positions.
    position_salt = secrets.token_bytes(16)

    if password is not None:
        position_key = derive_position_key(password, position_salt)
        bootstrap_flags = BOOTSTRAP_FLAG_ENCRYPTED
    else:
        position_key = hashlib.sha256(
            b"steganoo-public-position:" + position_salt
        ).digest()
        bootstrap_flags = 0

    # Prepare bootstrap information.
    bootstrap_data = build_bootstrap(
        position_salt,
        len(envelope),
        bootstrap_flags,
    )

    envelope_bits = bytes_to_bits(envelope)

    # Check carrier capacity before modifying the image.
    with Image.open(carrier_path) as image:
        if image.format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        capacity = image.width * image.height * 3

    required_bits = BOOTSTRAP_BITS + len(envelope_bits)

    if required_bits > capacity:
        raise ValueError("Payload is too large for this image.")

    # Use a temporary image to avoid overwriting the bootstrap.
    temporary_path = output_path.with_name(
        f".{output_path.stem}.bootstrap{output_path.suffix}"
    )

    try:
        embed_bootstrap(
            carrier_path,
            temporary_path,
            bootstrap_data,
        )

        embed_bits_in_image(
            temporary_path,
            output_path,
            envelope_bits,
            position_key,
            start_offset=BOOTSTRAP_BITS,
        )

    finally:
        if temporary_path.exists():
            temporary_path.unlink()

    return {
        "payload_size_bytes": len(payload),
        "envelope_size_bytes": len(envelope),
        "embedded_bits": required_bits,
        "capacity_bits": capacity,
        "capacity_used_percent": (required_bits / capacity) * 100,
    }

def extract_bootstrap(image_path: str | Path) -> tuple[bytes, int, int]:
    """Read bootstrap information from the first RGB channel positions."""

    with Image.open(image_path) as original:
        if original.format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")
        image = original.convert("RGB")

    width, height = image.size
    capacity = width * height * 3

    if capacity < BOOTSTRAP_BITS:
        raise ValueError("Image is too small for the bootstrap header.")

    pixels = image.load()
    extracted_bits = []

    for position in range(BOOTSTRAP_BITS):
        pixel_index, channel_index = divmod(position, 3)
        x = pixel_index % width
        y = pixel_index // width

        channel_value = pixels[x, y][channel_index]
        extracted_bits.append(get_lsb(channel_value))

    bootstrap_data = bytes(
        int(
            "".join(str(bit) for bit in extracted_bits[i:i + 8]),
            2,
        )
        for i in range(0, BOOTSTRAP_BITS, 8)
    )

    return parse_bootstrap(bootstrap_data)



def extract_file_from_image(
    image_path: str | Path,
    output_dir: str | Path,
    password: str | None = None,
) -> Path:

    image_path = Path(image_path)
    output_dir = Path(output_dir)

    if not image_path.is_file():
        raise FileNotFoundError(image_path)

    # Read the bootstrap header.
    position_salt, envelope_length, flags = extract_bootstrap(image_path)

    if envelope_length <= 0:
        raise ValueError("Invalid envelope length.")
     
    with Image.open(image_path) as image:
        capacity = image.width * image.height * 3

    available_capacity = capacity - BOOTSTRAP_BITS

    if envelope_length * 8 > available_capacity:
        raise ValueError("Envelope length exceeds image capacity.")

    # Derive the same key used during embedding.
    if flags & BOOTSTRAP_FLAG_ENCRYPTED:
        if password is None:
            raise ValueError("This payload requires a password.")

        position_key = derive_position_key(password, position_salt)

    else:
        position_key = hashlib.sha256(
            b"steganoo-public-position:" + position_salt
        ).digest()

    # Extract the envelope from the image.
    envelope_bits = extract_bits_from_image(
        image_path,
        envelope_length * 8,
        position_key,
        start_offset=BOOTSTRAP_BITS,
    )

    envelope_data = bits_to_bytes(envelope_bits)

    # Recover the original filename and payload.
    original_filename, payload = extract_payload(
        envelope_data,
        password=password,
    )

    # Prevent path traversal.
    safe_filename = Path(original_filename).name

    if safe_filename in ("", ".", "..") or safe_filename != original_filename:
        raise ValueError("Unsafe filename in payload.")

    output_dir.mkdir(parents=True, exist_ok=True)
    output_dir = output_dir.resolve()

    output_path = (output_dir / safe_filename).resolve()

    if output_path.parent != output_dir:
        raise ValueError("Output path is outside the output directory.")

    if output_path.exists():
        raise FileExistsError(f"Output file already exists: {output_path}")

    output_path.write_bytes(payload)

    return output_path



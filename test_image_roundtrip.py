from pathlib import Path
from PIL import Image

from forensic_toolkit.image_steganography import (
    embed_file_in_image,
    extract_file_from_image,
)
import shutil

if Path("recovered").exists():
    shutil.rmtree("recovered")

# Create test directories
Path("samples/carriers").mkdir(parents=True, exist_ok=True)
Path("samples/payloads").mkdir(parents=True, exist_ok=True)
Path("recovered").mkdir(parents=True, exist_ok=True)

# Create a test carrier image
carrier = Path("samples/carriers/test.png")
Image.new("RGB", (300, 300), color=(120, 150, 180)).save(carrier)

# Create a test payload
payload = Path("samples/payloads/secret.txt")
payload.write_text("This is a secret message for testing.")

# Password for encryption
password = "TestPassword123"

# Embed payload
embed_file_in_image(
    carrier,
    payload,
    "samples/carriers/stego.png",
    password=password,
)

print("Embedding successful!")

# Extract payload
recovered = extract_file_from_image(
    "samples/carriers/stego.png",
    "recovered/encrypted_test2",
    password=password,
)

print("Extraction successful!")
print("Recovered file:", recovered)
print("Recovered content:", recovered.read_text())

# Verify recovered content
assert recovered.read_bytes() == payload.read_bytes()

print("END-TO-END TEST PASSED!")


# Test unencrypted embedding and extraction
embed_file_in_image(
    carrier,
    payload,
    "samples/carriers/stego_unencrypted.png",
)

recovered_unencrypted = extract_file_from_image(
    "samples/carriers/stego_unencrypted.png",
    "recovered/unencrypted_test2",
)

assert recovered_unencrypted.read_bytes() == payload.read_bytes()

print("UNENCRYPTED TEST PASSED!")

# Test wrong password rejection
try:
    extract_file_from_image(
        "samples/carriers/stego.png",
        "recovered/wrong_password",
        password="WrongPassword123",
    )
    raise AssertionError("Wrong password was incorrectly accepted!")

except ValueError as error:
    print("WRONG PASSWORD TEST PASSED!")
    print("Error:", error)



import shutil

# Create a BMP carrier
bmp_carrier = Path("samples/carriers/test.bmp")
Image.new("RGB", (300, 300), color=(120, 150, 180)).save(
    bmp_carrier,
    format="BMP",
)

bmp_stego = Path("samples/carriers/stego.bmp")
bmp_output_dir = Path("recovered/bmp")

# Clean previous BMP test output
if bmp_output_dir.exists():
    shutil.rmtree(bmp_output_dir)

# Embed password-protected payload
embed_file_in_image(
    bmp_carrier,
    payload,
    bmp_stego,
    password=password,
)

# Extract payload
bmp_recovered = extract_file_from_image(
    bmp_stego,
    bmp_output_dir,
    password=password,
)

assert bmp_recovered.read_bytes() == payload.read_bytes()

print("BMP EMBEDDING AND EXTRACTION TEST PASSED!")

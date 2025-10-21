import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

# ---------------- SHA-256 Hash Function ---------------- #
def generate_sha256():
    """Generate SHA-256 hash for a given message"""
    message = input("Enter a message to hash: ").strip()
    hash_value = hashlib.sha256(message.encode()).hexdigest()
    print(f"\n🔐 SHA-256 Hash: {hash_value}\n")


# ---------------- Digital Signature Functions ---------------- #
def generate_keys():
    """Generate a public-private RSA key pair"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def sign_message(private_key, message):
    """Sign a message using the private key"""
    signature = private_key.sign(
        message.encode(),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )
    return signature


def verify_signature(public_key, message, signature):
    """Verify a digital signature using the public key"""
    try:
        public_key.verify(
            signature,
            message.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def digital_signature_menu():
    """Menu for digital signature operations"""
    print("\n🔏 Digital Signature System")
    private_key, public_key = generate_keys()
    print("✅ Public-Private key pair generated successfully!")

    message = input("Enter a message to sign: ").strip()
    signature = sign_message(private_key, message)
    print("\n🖋️ Message signed successfully.")
    print(f"Signature (hex): {signature.hex()[:80]}...")  # show only part for readability

    verify = input("\nDo you want to verify the signature? (y/n): ").strip().lower()
    if verify == "y":
        is_valid = verify_signature(public_key, message, signature)
        if is_valid:
            print("✅ Signature is VALID and verified successfully!\n")
        else:
            print("❌ Signature verification FAILED!\n")


# ---------------- Vehicle Registration System ---------------- #
class VehicleRegistry:
    """Class to manage vehicle registration"""
    def __init__(self):
        self.vehicles = {}  # Format: {number_plate: {"owner": owner_name, "model": model_name}}

    def register_vehicle(self):
        number_plate = input("Enter Vehicle Number Plate: ").strip().upper()
        if number_plate in self.vehicles:
            print("⚠️ This vehicle number is already registered!\n")
            return

        owner = input("Enter Owner Name: ").strip()
        model = input("Enter Vehicle Model: ").strip()

        self.vehicles[number_plate] = {"owner": owner, "model": model}
        print(f"✅ Vehicle {number_plate} registered successfully!\n")

    def get_vehicle(self):
        number_plate = input("Enter Vehicle Number Plate to retrieve: ").strip().upper()
        if number_plate in self.vehicles:
            vehicle = self.vehicles[number_plate]
            print(f"\n🚗 Vehicle Found:")
            print(f"Number Plate: {number_plate}")
            print(f"Owner: {vehicle['owner']}")
            print(f"Model: {vehicle['model']}\n")
        else:
            print("❌ Vehicle not found in the registry!\n")

    def show_all(self):
        if not self.vehicles:
            print("ℹ️ No vehicles registered yet.\n")
            return
        print("\n--- Registered Vehicles ---")
        for num, details in self.vehicles.items():
            print(f"{num}: Owner={details['owner']}, Model={details['model']}")
        print("-----------------------------\n")


# ---------------- Main Menu Loop ---------------- #
def main():
    """Main menu-driven loop"""
    registry = VehicleRegistry()

    while True:
        print("=== 🧠 Cryptography & Blockchain Fundamentals ===")
        print("1. Generate SHA-256 Hash")
        print("2. Digital Signature (Create & Verify)")
        print("3. Register Vehicle")
        print("4. Retrieve Vehicle Details")
        print("5. Show All Vehicles")
        print("6. Exit")

        choice = input("Enter your choice: ").strip()

        if choice == "1":
            generate_sha256()
        elif choice == "2":
            digital_signature_menu()
        elif choice == "3":
            registry.register_vehicle()
        elif choice == "4":
            registry.get_vehicle()
        elif choice == "5":
            registry.show_all()
        elif choice == "6":
            print("👋 Exiting... Thank you for using the system.")
            break
        else:
            print("⚠️ Invalid choice. Please try again.\n")


if __name__ == "__main__":
    main()

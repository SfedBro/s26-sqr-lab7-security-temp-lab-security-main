from collections import namedtuple
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import secrets

Order = namedtuple("Order", "id, items")
Item = namedtuple("Item", "type, description, amount, quantity")

CENT = Decimal("0.01")
MAX_ORDER_TOTAL = Decimal("1000000.00")


def _to_decimal(value):
    return Decimal(str(value))


def validorder(order: Order):
    total_payments = Decimal("0")
    total_products = Decimal("0")

    for item in order.items:
        amount = _to_decimal(item.amount)
        quantity = _to_decimal(item.quantity)

        if item.type == "payment":
            total_payments += amount
        elif item.type == "product":
            total_products += amount * quantity
        else:
            return f"Invalid item type: {item.type}"

    if total_products > MAX_ORDER_TOTAL:
        return "Total amount payable for an order exceeded"

    net = (total_payments - total_products).quantize(CENT, rounding=ROUND_HALF_UP)
    if net != Decimal("0.00"):
        return f"Order ID: {order.id} - Payment imbalance: ${net:.2f}"

    return f"Order ID: {order.id} - Full payment received!"


class Hasher:
    _ALGORITHM = "sha256"
    _ITERATIONS = 200_000
    _SALT_BYTES = 16

    def _normalize_password(self, password):
        if isinstance(password, bytes):
            return password
        return str(password).encode("utf-8")

    def password_hash(self, password):
        password_bytes = self._normalize_password(password)
        salt = secrets.token_bytes(self._SALT_BYTES)
        derived_key = hashlib.pbkdf2_hmac(
            self._ALGORITHM,
            password_bytes,
            salt,
            self._ITERATIONS,
        )
        # Store the algorithm metadata together with the random salt.
        return (
            f"pbkdf2_{self._ALGORITHM}"
            f"${self._ITERATIONS}"
            f"${salt.hex()}"
            f"${derived_key.hex()}"
        )

    def password_verification(self, password, password_hash):
        try:
            algorithm, iterations, salt_hex, expected_hex = password_hash.split("$")
            if algorithm != f"pbkdf2_{self._ALGORITHM}":
                return False
            salt = bytes.fromhex(salt_hex)
            expected_hash = bytes.fromhex(expected_hex)
        except ValueError:
            return False

        password_bytes = self._normalize_password(password)
        derived_key = hashlib.pbkdf2_hmac(
            self._ALGORITHM,
            password_bytes,
            salt,
            int(iterations),
        )
        return secrets.compare_digest(derived_key, expected_hash)

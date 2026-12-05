from __future__ import annotations

try:
    import pyotp
except ImportError as exc:
    raise SystemExit("Instale pyotp: pip install pyotp") from exc


def main() -> None:
    secret = pyotp.random_base32()
    print("Cole este valor no .env:")
    print("GUARDIAN_ADMIN_TOTP_SECRET=" + secret)
    print("\nCadastre o segredo em um aplicativo TOTP compatível.")


if __name__ == "__main__":
    main()

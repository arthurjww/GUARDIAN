from __future__ import annotations

import getpass
from werkzeug.security import generate_password_hash


def main() -> None:
    password = getpass.getpass("Nova senha do administrador: ")
    confirmation = getpass.getpass("Confirme a senha: ")

    if not password:
        raise SystemExit("A senha não pode estar vazia.")
    if password != confirmation:
        raise SystemExit("As senhas não coincidem.")
    if len(password) < 12:
        raise SystemExit("Use pelo menos 12 caracteres.")

    print("\nCole este valor no .env:")
    print("GUARDIAN_ADMIN_PASSWORD_HASH=" + generate_password_hash(password))


if __name__ == "__main__":
    main()

from pathlib import Path

import pytest

from secret_app import build_parser, decrypt_message, encrypt_message, read_secret, store_secret


def test_round_trip():
    token = encrypt_message("Top secret message", "swordfish")
    assert decrypt_message(token, "swordfish") == "Top secret message"


def test_wrong_password_fails():
    token = encrypt_message("Top secret message", "swordfish")
    with pytest.raises(ValueError):
        decrypt_message(token, "incorrect")


def test_one_time_secret_is_deleted_after_read(tmp_path: Path):
    secret_id = store_secret("Burn after reading", "shared-pass", tmp_path)

    assert read_secret(secret_id, "shared-pass", tmp_path) == "Burn after reading"

    with pytest.raises(ValueError, match="already read"):
        read_secret(secret_id, "shared-pass", tmp_path)


def test_wrong_password_does_not_delete_secret(tmp_path: Path):
    secret_id = store_secret("Try again", "correct-pass", tmp_path)

    with pytest.raises(ValueError):
        read_secret(secret_id, "bad-pass", tmp_path)

    assert read_secret(secret_id, "correct-pass", tmp_path) == "Try again"


def test_parser_includes_serve_command():
    parser = build_parser()
    args = parser.parse_args(["serve", "--host", "127.0.0.1", "--port", "8010"])
    assert args.command == "serve"
    assert args.host == "127.0.0.1"
    assert args.port == 8010

from datetime import timedelta, datetime, UTC
from typing import Any

import jwt
from jwt import ExpiredSignatureError, InvalidTokenError
from pwdlib import PasswordHash

from exceptions import InvalidTokenTypeError
from src.config import settings

password_hash = PasswordHash.recommended()


def verify_password(plain_password: str, hashed_password: str):
    return password_hash.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return password_hash.hash(password)



def create_access_token(user_id: int) -> str:
    expires_delta = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    return _create_jwt_token(
        user_id=user_id,
        expires_delta=expires_delta,
        token_type="access",
    )


def create_refresh_token(user_id: int) -> str:
    expires_delta = timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    return _create_jwt_token(
        user_id=user_id,
        expires_delta=expires_delta,
        token_type="refresh",
    )


def _create_jwt_token(
    user_id: int,
    expires_delta: timedelta,
    token_type: str,
) -> str:
    now = datetime.now(tz=UTC)

    payload = {
        "sub": str(user_id),
        "type": token_type,
        "iat": now,
        "exp": now + expires_delta,
    }

    return jwt.encode(
        payload,
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_token(token: str, expected_type: str) -> dict[str, Any] | None:
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except ExpiredSignatureError:
        return None
    except InvalidTokenError:
        return None

    if payload.get("type") != expected_type:
        return None

    return payload
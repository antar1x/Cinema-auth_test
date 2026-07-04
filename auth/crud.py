from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.models import Users, RefreshToken
from auth.schemas import UserCreateSchema
from src.config import settings
from src.security import get_password_hash, verify_password


async def create_user(db: AsyncSession, user_data: UserCreateSchema) -> Users:
    hashed_password = get_password_hash(user_data.password)

    user = Users(
        **user_data.model_dump(exclude={"password"}),
        hashed_password=hashed_password
    )

    db.add(user)
    await db.commit()
    await db.refresh(user)

    return user


async def get_user_by_id(db: AsyncSession, user_id: int) -> Users | None:
    return await db.get(Users, user_id)


async def get_user_by_email(db: AsyncSession, email: str) -> Users:
    return await db.scalar(select(Users).where(Users.email == email))


async def authenticate_user(
    db: AsyncSession,
    email: str,
    password: str,
) -> Users | None:
    user = await get_user_by_email(db, email)

    if user is None:
        return None

    if not verify_password(password, user.hashed_password):
        return None

    return user


async def create_refresh_token_record(
    db: AsyncSession,
    user_id: int,
    token: str,
) -> RefreshToken:
    expires_at = datetime.now(tz=UTC) + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )

    refresh_token = RefreshToken(
        user_id=user_id,
        token=token,
        expires_at=expires_at,
    )

    db.add(refresh_token)
    await db.commit()
    await db.refresh(refresh_token)

    return refresh_token


async def get_refresh_token(
    db: AsyncSession,
    token: str,
) -> RefreshToken | None:
    return await db.scalar(
        select(RefreshToken).where(RefreshToken.token == token)
    )


async def delete_refresh_token(
    db: AsyncSession,
    token: str,
) -> bool:
    refresh_token = await get_refresh_token(db=db, token=token)

    if refresh_token is None:
        return False

    await db.delete(refresh_token)
    await db.commit()

    return True

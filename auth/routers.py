from fastapi import APIRouter, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from auth import crud
from auth.dependencies import get_current_user
from auth.models import Users
from auth.schemas import UserReadSchema, UserCreateSchema, TokenPairSchema, UserLoginSchema, RefreshTokenSchema, \
    AccessTokenSchema, MessageSchema
from starlette import status
from fastapi import Depends
from src.database import get_db
from src.security import create_access_token, create_refresh_token, decode_token

router = APIRouter(tags=["auth"], prefix="/auth")

@router.post("/register", response_model=UserReadSchema)
async def register_user(user: UserCreateSchema, db: AsyncSession = Depends(get_db)):
    existing_user = await crud.get_user_by_email(db, email=user.email)
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Email already registered"
        )

    user = await crud.create_user(db, user)
    return user


@router.post("/login", response_model=TokenPairSchema)
async def login_user(
    user_data: UserLoginSchema,
    db: AsyncSession = Depends(get_db),
):
    user = await crud.authenticate_user(
        db=db,
        email=user_data.email,
        password=user_data.password,
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    access_token = create_access_token(user.id)
    refresh_token = create_refresh_token(user.id)

    return TokenPairSchema(
        access_token=access_token,
        refresh_token=refresh_token,
    )


@router.get("/me", response_model=UserReadSchema)
async def get_me(
    current_user: Users = Depends(get_current_user),
):
    return current_user


@router.post("/refresh", response_model=AccessTokenSchema)
async def refresh_access_token(
    token_data: RefreshTokenSchema,
    db: AsyncSession = Depends(get_db),
):
    payload = decode_token(
        token=token_data.refresh_token,
        expected_type="refresh",
    )

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    refresh_token_record = await crud.get_refresh_token(
        db=db,
        token=token_data.refresh_token,
    )

    if refresh_token_record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token was revoked",
        )

    user_id = payload.get("sub")

    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token payload",
        )

    access_token = create_access_token(int(user_id))

    return AccessTokenSchema(access_token=access_token)


@router.post("/logout", response_model=MessageSchema)
async def logout_user(
    token_data: RefreshTokenSchema,
    db: AsyncSession = Depends(get_db),
):
    deleted = await crud.delete_refresh_token(
        db=db,
        token=token_data.refresh_token,
    )

    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    return MessageSchema(message="Logged out successfully")
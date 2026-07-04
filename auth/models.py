import datetime
from enum import Enum

from sqlalchemy import String, Boolean, DateTime, ForeignKey, func, Date
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.database import Base


class UserGroupEnum(str, Enum):
    USER = "USER"
    MODERATOR = "MODERATOR"
    ADMIN = "ADMIN"

class UserGroups(Base):
    __tablename__ = 'user_groups'
    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    name: Mapped[UserGroupEnum] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
    )
    users: Mapped[list["Users"]] = relationship(back_populates="group")


class Users(Base):
    __tablename__ = 'users'
    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True),
                                                 server_default=func.now())
    updated_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True),
                                                          server_default=func.now(),
                                                 onupdate=func.now())
    group_id: Mapped[int] = mapped_column(ForeignKey("user_groups.id"), nullable=True)
    # nullable need be false, but not now
    group: Mapped["UserGroups"] = relationship(back_populates="users")
    profile: Mapped["UserProfile"] = relationship(back_populates="user")


class GenderEnum(str, Enum):
    MAN = "MAN"
    WOMAN = "WOMAN"


class UserProfile(Base):
    __tablename__ = 'user_profiles'
    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        unique=True,
        nullable=False,
    )
    user: Mapped["Users"] = relationship(back_populates="profile")
    first_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    avatar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    gender: Mapped[GenderEnum | None] = mapped_column(String(20), nullable=True)
    date_of_birth: Mapped[datetime.date | None] = mapped_column(Date, nullable=True)
    info: Mapped[str | None] = mapped_column(String(500), nullable=True)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    token: Mapped[str] = mapped_column(
        String(512),
        unique=True,
        nullable=False,
        index=True,
    )

    expires_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    user: Mapped["Users"] = relationship()
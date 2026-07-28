import os

from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

from fastapi import (
    Depends,
    HTTPException,
    status,
)

from fastapi.security import OAuth2PasswordBearer

from jose import JWTError, jwt

from passlib.context import CryptContext

from sqlmodel import Session, select

from database.session import get_session

from models.user import User

from models.blacklist import TokenBlacklist


load_dotenv()


SECRET_KEY = os.getenv(
    "SECRET_KEY"
)

ALGORITHM = os.getenv(
    "ALGORITHM",
    "HS256"
)

ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv(
        "ACCESS_TOKEN_EXPIRE_MINUTES",
        "30"
    )
)


if not SECRET_KEY:

    raise RuntimeError(
        "SECRET_KEY is not configured"
    )


pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)


oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="login"
)


# ============================================================
# PASSWORD HASHING
# ============================================================

def hash_password(
    password: str
) -> str:

    return pwd_context.hash(
        password
    )


def verify_password(
    plain_password: str,
    hashed_password: str
) -> bool:

    return pwd_context.verify(
        plain_password,
        hashed_password
    )


# ============================================================
# JWT
# ============================================================

def create_access_token(
    data: dict,
    expires_delta: timedelta | None = None
):

    to_encode = data.copy()

    now = datetime.now(
        timezone.utc
    )

    expire = (
        now + expires_delta
        if expires_delta
        else now
        + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    )

    to_encode.update(
        {
            "exp": expire,
            "iat": now
        }
    )

    return jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def decode_access_token(
    token: str
):

    try:

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        username = payload.get(
            "sub"
        )

        if not username:

            raise HTTPException(
                status_code=401,
                detail="Invalid token"
            )

        return payload

    except JWTError:

        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )


# ============================================================
# CURRENT USER
# ============================================================

def get_current_user(
    token: str = Depends(
        oauth2_scheme
    ),
    session: Session = Depends(
        get_session
    )
) -> User:

    # Check blacklist first

    blacklisted = session.exec(
        select(TokenBlacklist).where(
            TokenBlacklist.token == token
        )
    ).first()

    if blacklisted:

        raise HTTPException(
            status_code=401,
            detail="Token has been logged out"
        )

    payload = decode_access_token(
        token
    )

    username = payload.get(
        "sub"
    )

    user = session.exec(
        select(User).where(
            User.username == username
        )
    ).first()

    if not user:

        raise HTTPException(
            status_code=401,
            detail="User not found"
        )

    return user


def get_current_active_user(
    current_user: User = Depends(
        get_current_user
    )
) -> User:

    if not current_user.is_active:

        raise HTTPException(
            status_code=403,
            detail="Inactive user"
        )

    return current_user


def get_current_doctor(
    current_user: User = Depends(
        get_current_active_user
    )
) -> User:

    if current_user.role not in [
        "doctor",
        "admin"
    ]:

        raise HTTPException(
            status_code=403,
            detail=(
                "Doctor or admin privileges required"
            )
        )

    return current_user


def get_current_admin(
    current_user: User = Depends(
        get_current_active_user
    )
) -> User:

    if current_user.role != "admin":

        raise HTTPException(
            status_code=403,
            detail="Admin privileges required"
        )

    return current_user
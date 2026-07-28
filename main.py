from datetime import (
    datetime,
    timedelta,
    timezone,
)

from typing import Optional

import secrets

import pyotp

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    status,
)

from fastapi.security import (
    OAuth2PasswordRequestForm,
)

from sqlmodel import (
    Session,
    select,
)

from database.session import (
    create_db_and_tables,
    get_session,
)

from models.user import (
    User,
    UserCreate,
    UserResponse,
    UserUpdate,
)

from models.patient import (
    Patient,
    PatientCreate,
    PatientResponse,
)

from models.blacklist import (
    TokenBlacklist,
)

from auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    get_current_active_user,
    get_current_doctor,
    get_current_admin,
    decode_access_token,
)


app = FastAPI(
    title="HealthTrack API",
    version="1.0.0",
)


@app.on_event("startup")
def startup():

    create_db_and_tables()


# ============================================================
# REGISTER
# ============================================================

@app.post(
    "/register",
    response_model=UserResponse,
    status_code=201
)
def register_user(
    user_data: UserCreate,
    session: Session = Depends(
        get_session
    )
):

    existing_username = session.exec(
        select(User).where(
            User.username
            == user_data.username
        )
    ).first()

    if existing_username:

        raise HTTPException(
            status_code=409,
            detail="Username already exists"
        )

    existing_email = session.exec(
        select(User).where(
            User.email
            == user_data.email
        )
    ).first()

    if existing_email:

        raise HTTPException(
            status_code=409,
            detail="Email already exists"
        )

    if user_data.role not in [
        "patient",
        "doctor",
        "admin"
    ]:

        raise HTTPException(
            status_code=400,
            detail="Invalid role"
        )

    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hash_password(
            user_data.password
        ),
        full_name=user_data.full_name,
        role=user_data.role,
    )

    session.add(user)

    session.commit()

    session.refresh(user)

    return user


# ============================================================
# LOGIN
# ============================================================

@app.post("/login")
def login_user(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(
        get_session
    )
):

    user = session.exec(
        select(User).where(
            User.username
            == form_data.username
        )
    ).first()

    if not user:

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if not verify_password(
        form_data.password,
        user.hashed_password
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if not user.is_active:

        raise HTTPException(
            status_code=403,
            detail="User account is inactive"
        )

    user.last_login = datetime.now(
        timezone.utc
    )

    user.updated_at = datetime.now(
        timezone.utc
    )

    session.add(user)

    session.commit()

    # If 2FA is enabled,
    # return a temporary response.

    if user.two_factor_enabled:

        temporary_token = create_access_token(
            {
                "sub": user.username,
                "type": "2fa_pending"
            },
            timedelta(minutes=5)
        )

        return {
            "requires_2fa": True,
            "temporary_token": temporary_token,
            "message": (
                "Enter your 2FA code"
            )
        }

    access_token = create_access_token(
        {
            "sub": user.username
        }
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


# ============================================================
# LOGOUT
# ============================================================

@app.post("/logout")
def logout_user(
    token: str = Depends(
        __import__(
            "fastapi.security",
            fromlist=[
                "OAuth2PasswordBearer"
            ]
        ).OAuth2PasswordBearer(
            tokenUrl="login"
        )
    ),
    current_user: User = Depends(
        get_current_user
    ),
    session: Session = Depends(
        get_session
    )
):

    payload = decode_access_token(
        token
    )

    expires_timestamp = payload.get(
        "exp"
    )

    expires_at = datetime.fromtimestamp(
        expires_timestamp,
        tz=timezone.utc
    )

    existing = session.exec(
        select(TokenBlacklist).where(
            TokenBlacklist.token
            == token
        )
    ).first()

    if not existing:

        blacklist_entry = TokenBlacklist(
            token=token,
            expires_at=expires_at
        )

        session.add(
            blacklist_entry
        )

        session.commit()

    return {
        "message": (
            "Successfully logged out"
        )
    }


# ============================================================
# CURRENT USER
# ============================================================

@app.get(
    "/users/me",
    response_model=UserResponse
)
def get_current_user_profile(
    current_user: User = Depends(
        get_current_active_user
    )
):

    return current_user


# ============================================================
# UPDATE PROFILE
# ============================================================

@app.put(
    "/users/me",
    response_model=UserResponse
)
def update_current_user_profile(
    user_update: UserUpdate,
    current_user: User = Depends(
        get_current_active_user
    ),
    session: Session = Depends(
        get_session
    )
):

    if user_update.email:

        existing = session.exec(
            select(User).where(
                User.email
                == user_update.email,
                User.id
                != current_user.id
            )
        ).first()

        if existing:

            raise HTTPException(
                status_code=409,
                detail="Email already exists"
            )

        current_user.email = (
            user_update.email
        )

    if user_update.full_name:

        current_user.full_name = (
            user_update.full_name
        )

    current_user.updated_at = (
        datetime.now(timezone.utc)
    )

    session.add(
        current_user
    )

    session.commit()

    session.refresh(
        current_user
    )

    return current_user


# ============================================================
# LIST USERS - ADMIN ONLY
# ============================================================

@app.get(
    "/users",
    response_model=list[UserResponse]
)
def list_users(
    skip: int = 0,
    limit: int = 10,
    role: Optional[str] = None,
    current_user: User = Depends(
        get_current_admin
    ),
    session: Session = Depends(
        get_session
    )
):

    query = select(User)

    if role:

        query = query.where(
            User.role == role
        )

    users = session.exec(
        query.offset(skip)
        .limit(limit)
    ).all()

    return users


# ============================================================
# PASSWORD RESET
# ============================================================

@app.post("/forgot-password")
def forgot_password(
    email: str,
    session: Session = Depends(
        get_session
    )
):

    user = session.exec(
        select(User).where(
            User.email == email
        )
    ).first()

    # Do not reveal whether
    # email exists in production.

    if not user:

        return {
            "message": (
                "If the email exists, "
                "a reset link has been sent"
            )
        }

    reset_token = create_access_token(
        {
            "sub": user.username,
            "type": "password_reset"
        },
        timedelta(hours=1)
    )

    # Simulation only.
    # In production, email this token.

    return {
        "message": (
            "Password reset token generated"
        ),
        "reset_token": reset_token
    }


@app.post("/reset-password")
def reset_password(
    token: str,
    new_password: str,
    session: Session = Depends(
        get_session
    )
):

    if len(new_password) < 8:

        raise HTTPException(
            status_code=400,
            detail=(
                "Password must contain "
                "at least 8 characters"
            )
        )

    payload = decode_access_token(
        token
    )

    if payload.get("type") != "password_reset":

        raise HTTPException(
            status_code=400,
            detail="Invalid reset token"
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
            status_code=404,
            detail="User not found"
        )

    user.hashed_password = (
        hash_password(
            new_password
        )
    )

    user.updated_at = (
        datetime.now(timezone.utc)
    )

    session.add(
        user
    )

    session.commit()

    return {
        "message": (
            "Password reset successfully"
        )
    }


# ============================================================
# PATIENTS - DOCTOR OR ADMIN
# ============================================================

@app.post(
    "/patients",
    response_model=PatientResponse
)
def create_patient(
    patient_data: PatientCreate,
    current_user: User = Depends(
        get_current_doctor
    ),
    session: Session = Depends(
        get_session
    )
):

    patient_user = session.get(
        User,
        patient_data.user_id
    )

    if not patient_user:

        raise HTTPException(
            status_code=404,
            detail="Patient user not found"
        )

    if patient_user.role != "patient":

        raise HTTPException(
            status_code=400,
            detail=(
                "Patient must have "
                "patient role"
            )
        )

    if patient_data.doctor_id:

        doctor = session.get(
            User,
            patient_data.doctor_id
        )

        if not doctor:

            raise HTTPException(
                status_code=404,
                detail="Doctor not found"
            )

        if doctor.role not in [
            "doctor",
            "admin"
        ]:

            raise HTTPException(
                status_code=400,
                detail=(
                    "Assigned user must "
                    "be a doctor or admin"
                )
            )

    patient = Patient(
        user_id=patient_data.user_id,
        doctor_id=patient_data.doctor_id,
        medical_history=(
            patient_data.medical_history
        )
    )

    session.add(
        patient
    )

    session.commit()

    session.refresh(
        patient
    )

    return patient


@app.get(
    "/patients",
    response_model=list[PatientResponse]
)
def list_patients(
    current_user: User = Depends(
        get_current_doctor
    ),
    session: Session = Depends(
        get_session
    )
):

    if current_user.role == "admin":

        return session.exec(
            select(Patient)
        ).all()

    return session.exec(
        select(Patient).where(
            Patient.doctor_id
            == current_user.id
        )
    ).all()


# ============================================================
# GET SINGLE PATIENT
# ============================================================

@app.get(
    "/patients/{patient_id}",
    response_model=PatientResponse
)
def get_patient(
    patient_id: int,
    current_user: User = Depends(
        get_current_active_user
    ),
    session: Session = Depends(
        get_session
    )
):

    patient = session.get(
        Patient,
        patient_id
    )

    if not patient:

        raise HTTPException(
            status_code=404,
            detail="Patient record not found"
        )

    # Admin can access everything.

    if current_user.role == "admin":

        return patient

    # Patient can access
    # their own record.

    if (
        current_user.role == "patient"
        and patient.user_id
        == current_user.id
    ):

        return patient

    # Doctor can access
    # their assigned patients.

    if (
        current_user.role == "doctor"
        and patient.doctor_id
        == current_user.id
    ):

        return patient

    raise HTTPException(
        status_code=403,
        detail=(
            "You are not authorized "
            "to access this patient record"
        )
    )


# ============================================================
# ENABLE 2FA
# ============================================================

@app.post(
    "/users/enable-2fa"
)
def enable_2fa(
    current_user: User = Depends(
        get_current_active_user
    ),
    session: Session = Depends(
        get_session
    )
):

    secret = pyotp.random_base32()

    current_user.two_factor_secret = (
        secret
    )

    session.add(
        current_user
    )

    session.commit()

    return {
        "message": (
            "2FA secret generated. "
            "Verify the code to enable 2FA."
        ),
        "secret": secret
    }


# ============================================================
# VERIFY 2FA
# ============================================================

@app.post(
    "/users/verify-2fa"
)
def verify_2fa(
    code: str,
    current_user: User = Depends(
        get_current_active_user
    ),
    session: Session = Depends(
        get_session
    )
):

    if not current_user.two_factor_secret:

        raise HTTPException(
            status_code=400,
            detail=(
                "Enable 2FA first"
            )
        )

    valid = pyotp.TOTP(
        current_user.two_factor_secret
    ).verify(
        code
    )

    if not valid:

        raise HTTPException(
            status_code=400,
            detail="Invalid 2FA code"
        )

    current_user.two_factor_enabled = True

    session.add(
        current_user
    )

    session.commit()

    return {
        "message": (
            "2FA enabled successfully"
        )
    }


# ============================================================
# LOGIN WITH 2FA
# ============================================================

@app.post(
    "/login-2fa"
)
def login_with_2fa(
    username: str,
    code: str,
    session: Session = Depends(
        get_session
    )
):

    user = session.exec(
        select(User).where(
            User.username
            == username
        )
    ).first()

    if not user:

        raise HTTPException(
            status_code=401,
            detail="Invalid user"
        )

    if not user.two_factor_enabled:

        raise HTTPException(
            status_code=400,
            detail=(
                "2FA is not enabled"
            )
        )

    valid = pyotp.TOTP(
        user.two_factor_secret
    ).verify(
        code
    )

    if not valid:

        raise HTTPException(
            status_code=401,
            detail="Invalid 2FA code"
        )

    access_token = create_access_token(
        {
            "sub": user.username
        }
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/")
def health_check():

    return {
        "message": (
            "HealthTrack API is running"
        )
    }
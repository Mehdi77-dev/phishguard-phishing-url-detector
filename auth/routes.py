from fastapi import APIRouter, Depends, HTTPException, status, Response
from auth.models import LoginRequest, User
from auth.security import verify_password, create_access_token, get_db_connection, ACCESS_TOKEN_EXPIRE_MINUTES
from auth.dependencies import get_current_user
from datetime import timedelta

router = APIRouter(prefix="/api/auth", tags=["auth"])

@router.post("/login")
def login(request: LoginRequest, response: Response):
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (request.email,)).fetchone()
    conn.close()
    
    if not user or not verify_password(request.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password"
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["email"]}, expires_delta=access_token_expires
    )
    
    # HttpOnly cookie
    response.set_cookie(
        key="phishguard_session",
        value=access_token,
        httponly=True,
        samesite="lax", # acceptable CSRF risk mitigation for the local demo configuration
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        expires=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        secure=False, # True if HTTPS in prod
    )
    
    return {"message": "Successfully logged in", "user": {"email": user["email"], "display_name": user["display_name"], "role": user["role"]}}

@router.post("/logout")
def logout(response: Response):
    response.delete_cookie("phishguard_session", httponly=True, samesite="lax")
    return {"message": "Successfully logged out"}

@router.get("/me")
def get_me(current_user: User = Depends(get_current_user)):
    return {"authenticated": True, "user": current_user.model_dump()}

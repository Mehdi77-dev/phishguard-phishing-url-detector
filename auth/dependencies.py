from fastapi import Depends, HTTPException, status, Request
from jose import JWTError, jwt
from auth.security import SECRET_KEY, ALGORITHM, get_db_connection
from auth.models import User

def get_current_user(request: Request) -> User:
    token = request.cookies.get("phishguard_session")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid session payload")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
        
    conn = get_db_connection()
    user = conn.execute("SELECT id, email, display_name, role FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
        
    return User(**dict(user))

def get_optional_user(request: Request) -> User | None:
    token = request.cookies.get("phishguard_session")
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            return None
    except JWTError:
        return None
        
    conn = get_db_connection()
    user = conn.execute("SELECT id, email, display_name, role FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    
    if user is None:
        return None
        
    return User(**dict(user))

def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this resource"
        )
    return current_user

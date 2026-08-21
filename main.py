import os
import random
import hashlib
import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv

from fastapi import FastAPI, Depends, HTTPException, Request, Header
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import httpx
import aiosmtplib
from email.message import EmailMessage

from sqlalchemy import create_engine, Column, Integer, String, DateTime, Boolean
from sqlalchemy.orm import sessionmaker, declarative_base, Session

load_dotenv()

# Env variables
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", 465))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")

CRYSTAL_AUTH_LOGIN = os.getenv("CRYSTAL_AUTH_LOGIN", "")
CRYSTAL_AUTH_SECRET = os.getenv("CRYSTAL_AUTH_SECRET", "")
CRYSTAL_SECRET_2 = os.getenv("CRYSTAL_SECRET_2", "")
JWT_SECRET = os.getenv("JWT_SECRET", "super-secret-key-123")

# Pricing setup
PRICES = {
    "sub_14": 100,
    "sub_30": 150,
    "sub_60": 200,
    "sub_90": 250,
    "sub_180": 300,
    "sub_lifetime": 350,
    "hwid_reset": 50
}

# DB Setup
DATABASE_URL = "sqlite:///./database.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    password_hash = Column(String)
    hwid = Column(String, nullable=True)
    sub_end_date = Column(DateTime, nullable=True)
    is_verified = Column(Boolean, default=False)

class EmailCode(Base):
    __tablename__ = "email_codes"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, index=True)
    code = Column(String)
    expires_at = Column(DateTime)

Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

app = FastAPI(title="Heavy Software Backend")
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def read_index():
    return FileResponse("static/index.html")

# --- AUTH UTILS ---
def create_jwt(user_id: int):
    payload = {
        "user_id": user_id,
        "exp": datetime.now(timezone.utc) + timedelta(days=7)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def get_current_user(authorization: str = Header(None), db: Session = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
    token = authorization.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        user_id = payload.get("user_id")
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

# --- SMTP MAILER ---
async def send_verification_email(email: str, code: str):
    message = EmailMessage()
    message["From"] = SMTP_USER
    message["To"] = email
    message["Subject"] = "Heavy Software - Подтверждение регистрации"
    message.set_content(f"Ваш код для подтверждения регистрации: {code}\nКод действителен 10 минут.")

    try:
        await aiosmtplib.send(
            message,
            hostname=SMTP_HOST,
            port=SMTP_PORT,
            username=SMTP_USER,
            password=SMTP_PASSWORD,
            use_tls=True if SMTP_PORT == 465 else False,
            start_tls=True if SMTP_PORT == 587 else False
        )
    except Exception as e:
        print(f"Error sending email: {e}")

# --- WEB AUTH ENDPOINTS ---
class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str

@app.post("/api/auth/register-request")
async def register_request(req: RegisterRequest, db: Session = Depends(get_db)):
    existing_user = db.query(User).filter((User.username == req.username) | (User.email == req.email)).first()
    if existing_user and existing_user.is_verified:
        raise HTTPException(status_code=400, detail="Пользователь или email уже зарегистрирован")
    
    hashed = bcrypt.hashpw(req.password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    if existing_user:
        existing_user.username = req.username
        existing_user.email = req.email
        existing_user.password_hash = hashed
    else:
        new_user = User(username=req.username, email=req.email, password_hash=hashed, is_verified=False)
        db.add(new_user)
    
    db.commit()

    code = str(random.randint(1000, 9999))
    email_code = EmailCode(
        email=req.email, 
        code=code, 
        expires_at=datetime.utcnow() + timedelta(minutes=10)
    )
    db.add(email_code)
    db.commit()

    await send_verification_email(req.email, code)
    return {"status": "success", "message": "Код отправлен на почту"}

class VerifyRequest(BaseModel):
    email: str
    code: str

@app.post("/api/auth/verify-code")
def verify_code(req: VerifyRequest, db: Session = Depends(get_db)):
    record = db.query(EmailCode).filter(
        EmailCode.email == req.email, 
        EmailCode.code == req.code,
        EmailCode.expires_at > datetime.utcnow()
    ).first()

    if not record:
        raise HTTPException(status_code=400, detail="Неверный код или срок его действия истёк")
    
    user = db.query(User).filter(User.email == req.email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    
    user.is_verified = True
    db.commit()

    # Clean up codes
    db.query(EmailCode).filter(EmailCode.email == req.email).delete()
    db.commit()

    token = create_jwt(user.id)
    return {"status": "success", "token": token}

class WebLoginRequest(BaseModel):
    username: str
    password: str

@app.post("/api/auth/login")
def auth_login(req: WebLoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user:
        user = db.query(User).filter(User.email == req.username).first()
        
    if not user or not bcrypt.checkpw(req.password.encode('utf-8'), user.password_hash.encode('utf-8')):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    if not user.is_verified:
        raise HTTPException(status_code=403, detail="Аккаунт не подтвержден. Пожалуйста, зарегистрируйтесь заново.")

    token = create_jwt(user.id)
    return {"status": "success", "token": token}

@app.get("/api/auth/me")
def auth_me(user: User = Depends(get_current_user)):
    is_sub_active = False
    days_left = 0
    if user.sub_end_date:
        delta = user.sub_end_date - datetime.utcnow()
        if delta.total_seconds() > 0:
            is_sub_active = True
            days_left = delta.days
            if days_left > 10000:
                days_left = "Lifetime"

    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "hwid": user.hwid,
        "is_sub_active": is_sub_active,
        "days_left": days_left
    }

# --- CRYSTALPAY ENDPOINTS ---
class PaymentCreateRequest(BaseModel):
    item_type: str

@app.post("/api/payment/create")
async def create_payment(req: PaymentCreateRequest, user: User = Depends(get_current_user)):
    if req.item_type not in PRICES:
        raise HTTPException(status_code=400, detail="Invalid item type")
    
    amount = PRICES[req.item_type]
    
    payload = {
        "auth_login": CRYSTAL_AUTH_LOGIN,
        "auth_secret": CRYSTAL_AUTH_SECRET,
        "amount": amount,
        "type": "purchase",
        "description": f"Покупка {req.item_type} ({user.username})",
        "extra": f"{user.id}:{req.item_type}",
        "lifetime": 120
    }
    
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post("https://api.crystalpay.io/v2/invoice/create/", json=payload)
            data = resp.json()
            if data.get("error"):
                raise HTTPException(status_code=500, detail="Ошибка платежной системы")
            
            return {"pay_url": data["url"]}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/payment/webhook")
async def payment_webhook(request: Request, db: Session = Depends(get_db)):
    data = await request.json()
    
    # Verify signature
    payment_id = data.get("id")
    signature = data.get("signature")
    if not payment_id or not signature:
        return JSONResponse(status_code=400, content={"error": "Missing parameters"})
        
    calc_sign = hashlib.sha1(f"{payment_id}:{CRYSTAL_SECRET_2}".encode('utf-8')).hexdigest()
    if calc_sign != signature:
        return JSONResponse(status_code=400, content={"error": "Invalid signature"})
        
    if data.get("state") != "payed":
        return {"status": "ignored"}
        
    extra = data.get("extra", "")
    if ":" not in extra:
        return JSONResponse(status_code=400, content={"error": "Invalid extra"})
        
    user_id_str, item_type = extra.split(":", 1)
    user = db.query(User).filter(User.id == int(user_id_str)).first()
    
    if not user:
        return JSONResponse(status_code=404, content={"error": "User not found"})
        
    if item_type == "hwid_reset":
        user.hwid = None
        db.commit()
    elif item_type.startswith("sub_"):
        days_str = item_type.split("_")[1]
        days = 36500 if days_str == "lifetime" else int(days_str)
        
        if user.sub_end_date and user.sub_end_date > datetime.utcnow():
            user.sub_end_date += timedelta(days=days)
        else:
            user.sub_end_date = datetime.utcnow() + timedelta(days=days)
        db.commit()

    return {"status": "ok"}

# --- LOADER API (Preserved for compatibility) ---
class LoginRequest(BaseModel):
    username: str
    password: str
    hwid: str

@app.post("/api/login")
def loader_login(req: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not user.is_verified:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    if not bcrypt.checkpw(req.password.encode('utf-8'), user.password_hash.encode('utf-8')):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
        
    if user.hwid is None or user.hwid == "":
        user.hwid = req.hwid
        db.commit()
    elif user.hwid != req.hwid:
        raise HTTPException(status_code=403, detail="Ошибка HWID. Привязан к другому ПК.")
        
    if user.sub_end_date is None or user.sub_end_date < datetime.utcnow():
        raise HTTPException(status_code=403, detail="Подписка истекла или отсутствует")
        
    return {"status": "success", "message": "Успешный вход", "expires_at": user.sub_end_date}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

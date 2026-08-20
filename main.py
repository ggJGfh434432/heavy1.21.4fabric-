import os
import hashlib
import bcrypt
from datetime import datetime, timedelta
from dotenv import load_dotenv

from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from sqlalchemy import create_engine, Column, Integer, String, DateTime
from sqlalchemy.orm import sessionmaker, declarative_base, Session

# Load environment variables
load_dotenv()
AAIO_MERCHANT_ID = os.getenv("AAIO_MERCHANT_ID")
AAIO_SECRET_KEY = os.getenv("AAIO_SECRET_KEY")

# Database setup
DATABASE_URL = "sqlite:///./database.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    hwid = Column(String, nullable=True)
    sub_expires_at = Column(DateTime, nullable=True)

Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

app = FastAPI(title="Wyvern Backend")

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def read_index():
    return FileResponse("static/index.html")

# --- Loader API ---

class LoginRequest(BaseModel):
    username: str
    password: str
    hwid: str

@app.post("/api/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    # Check password directly with bcrypt
    if not bcrypt.checkpw(req.password.encode('utf-8'), user.password_hash.encode('utf-8')):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
        
    # Check HWID
    if user.hwid is None or user.hwid == "":
        user.hwid = req.hwid
        db.commit()
    elif user.hwid != req.hwid:
        raise HTTPException(status_code=403, detail="Ошибка HWID. Привязан к другому ПК.")
        
    # Check Subscription
    if user.sub_expires_at is None or user.sub_expires_at < datetime.utcnow():
        raise HTTPException(status_code=403, detail="Подписка истекла или отсутствует")
        
    return {"status": "success", "message": "Успешный вход", "expires_at": user.sub_expires_at}

# --- Payment Webhook (AAIO) ---

@app.post("/api/payment/webhook")
async def aaio_webhook(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    
    merchant_id = form.get("merchant_id")
    amount = form.get("amount")
    currency = form.get("currency")
    order_id = form.get("order_id")
    sign = form.get("sign")
    
    username = form.get("us_username")
    action = form.get("us_action")
    
    if not all([merchant_id, amount, currency, order_id, sign, username, action]):
        return JSONResponse(status_code=400, content={"error": "Missing parameters"})
        
    sign_string = f"{merchant_id}:{amount}:{currency}:{AAIO_SECRET_KEY}:{order_id}"
    calculated_sign = hashlib.md5(sign_string.encode('utf-8')).hexdigest()
    
    if sign != calculated_sign:
        return JSONResponse(status_code=400, content={"error": "Invalid signature"})
        
    user = db.query(User).filter(User.username == username).first()
    if not user:
        return JSONResponse(status_code=404, content={"error": "User not found"})
        
    if action == "reset_hwid":
        user.hwid = None
        db.commit()
    elif action == "extend_sub":
        days = int(form.get("us_days", 30))
        if user.sub_expires_at and user.sub_expires_at > datetime.utcnow():
            user.sub_expires_at += timedelta(days=days)
        else:
            user.sub_expires_at = datetime.utcnow() + timedelta(days=days)
        db.commit()
    
    return "OK"

if __name__ == "__main__":
    db = SessionLocal()
    test_user = db.query(User).filter(User.username == "pasterok").first()
    if not test_user:
        hashed = bcrypt.hashpw("12345".encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        test_user = User(
            username="pasterok", 
            password_hash=hashed, 
            hwid=None, 
            sub_expires_at=datetime.utcnow() + timedelta(days=30)
        )
        db.add(test_user)
        db.commit()
        print("Created test user: pasterok / 12345")
    db.close()
    
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

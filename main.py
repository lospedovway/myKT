import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

import bcrypt
import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import Column, ForeignKey, Integer, String, UniqueConstraint, create_engine
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

SECRET_KEY = os.getenv("SECRET_KEY", "super-secret-jwt-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24

SQLALCHEMY_DATABASE_URL = "sqlite:///./taxi.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

security = HTTPBearer(auto_error=False)
app = FastAPI(title="Taxi Service SSE")


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False)  

class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True, index=True)
    passenger_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    driver_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    origin = Column(String, nullable=False)
    destination = Column(String, nullable=False)
    price = Column(Integer, nullable=False)
    status = Column(String, default="open")  
    passenger = relationship("User", foreign_keys=[passenger_id])
    driver = relationship("User", foreign_keys=[driver_id])
    offers = relationship("Offer", back_populates="order", cascade="all, delete-orphan")


class Offer(Base):
    __tablename__ = "offers"
    id = Column(Integer, primary_key=True, index=True)
    order_id = Column(Integer, ForeignKey("orders.id"), nullable=False)
    driver_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    price = Column(Integer, nullable=False)
    eta_minutes = Column(Integer, nullable=False)
    status = Column(String, default="pending") 
    order = relationship("Order", back_populates="offers")
    driver = relationship("User", foreign_keys=[driver_id])

    __table_args__ = (UniqueConstraint("order_id", "driver_id", name="uq_order_driver"),)


Base.metadata.create_all(bind=engine)


class SSEManager:
    def __init__(self):
        self.connections: Dict[int, dict] = {}

    def connect(self, user_id: int, role: str) -> asyncio.Queue:
        queue = asyncio.Queue()
        if user_id not in self.connections:
            self.connections[user_id] = {"role": role, "queues": []}
        self.connections[user_id]["queues"].append(queue)
        return queue

    def disconnect(self, user_id: int, queue: asyncio.Queue):
        if user_id in self.connections:
            if queue in self.connections[user_id]["queues"]:
                self.connections[user_id]["queues"].remove(queue)
            if not self.connections[user_id]["queues"]:
                del self.connections[user_id]

    async def send_to_user(self, user_id: int, event: str, data: dict):
        if user_id in self.connections:
            payload = {"event": event, "data": data}
            for queue in list(self.connections[user_id]["queues"]):
                await queue.put(payload)

    async def broadcast_to_role(self, role: str, event: str, data: dict):
        payload = {"event": event, "data": data}
        for user_info in list(self.connections.values()):
            if user_info["role"] == role:
                for queue in list(user_info["queues"]):
                    await queue.put(payload)


sse_manager = SSEManager()


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)
    role: str


class LoginRequest(BaseModel):
    username: str
    password: str


class OrderCreate(BaseModel):
    origin: str = Field(..., min_length=1)
    destination: str = Field(..., min_length=1)
    price: int = Field(..., gt=0)


class OfferCreate(BaseModel):
    price: int = Field(..., gt=0)
    eta_minutes: int = Field(..., gt=0)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str, db: Session) -> User:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: Optional[str] = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный токен")
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Токен недействителен или истёк")

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Пользователь не найден")
    return user


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Требуется авторизация")
    return decode_token(credentials.credentials, db)


def require_passenger(user: User = Depends(get_current_user)) -> User:
    if user.role != "passenger":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Доступно только пассажирам")
    return user


def require_driver(user: User = Depends(get_current_user)) -> User:
    if user.role != "driver":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Доступно только водителям")
    return user


def serialize_order(order: Order) -> dict:
    return {
        "id": order.id,
        "passenger_username": order.passenger.username if order.passenger else None,
        "driver_username": order.driver.username if order.driver else None,
        "driver_id": order.driver_id,
        "origin": order.origin,
        "destination": order.destination,
        "price": order.price,
        "status": order.status,
        "offers": [
            {
                "id": o.id,
                "order_id": o.order_id,
                "driver_id": o.driver_id,
                "driver_username": o.driver.username if o.driver else None,
                "price": o.price,
                "eta_minutes": o.eta_minutes,
                "status": o.status,
            }
            for o in order.offers
        ],
    }


@app.post("/api/register", status_code=201)
def register(req: RegisterRequest, db: Session = Depends(get_db)):
    if req.role not in ("passenger", "driver"):
        raise HTTPException(status_code=400, detail="Роль должна быть passenger или driver")
    if db.query(User).filter(User.username == req.username).first():
        raise HTTPException(status_code=400, detail="Пользователь с таким логином уже существует")

    user = User(
        username=req.username,
        password_hash=hash_password(req.password),
        role=req.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "username": user.username, "role": user.role}


@app.post("/api/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный логин или пароль")

    token = create_access_token({"sub": user.username, "role": user.role, "user_id": user.id})
    return {"access_token": token, "token_type": "bearer", "role": user.role, "username": user.username}


@app.get("/api/me")
def get_me(user: User = Depends(get_current_user)):
    return {"id": user.id, "username": user.username, "role": user.role}


@app.post("/api/orders", status_code=201)
async def create_order(req: OrderCreate, user: User = Depends(require_passenger), db: Session = Depends(get_db)):
    order = Order(
        passenger_id=user.id,
        origin=req.origin,
        destination=req.destination,
        price=req.price,
        status="open",
    )
    db.add(order)
    db.commit()
    db.refresh(order)

    data = serialize_order(order)
    await sse_manager.broadcast_to_role("driver", "new_order", data)
    return data


@app.get("/api/orders")
def list_orders(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "passenger":
        orders = db.query(Order).filter(Order.passenger_id == user.id).order_by(Order.id.desc()).all()
    else:
     orders = (
        db.query(Order)
        .filter((Order.status == "open") | (Order.driver_id == user.id))
        .order_by(Order.id.desc())
        .all()
    )
    return [serialize_order(o) for o in orders]


@app.post("/api/orders/{order_id}/offers", status_code=201)
async def create_offer(
    order_id: int,
    req: OfferCreate,
    user: User = Depends(require_driver),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    if order.status != "open":
        raise HTTPException(status_code=400, detail="Заказ уже закрыт или отменён")

    existing_offer = (
        db.query(Offer)
        .filter(Offer.order_id == order_id, Offer.driver_id == user.id)
        .first()
    )
    if existing_offer:
        raise HTTPException(status_code=400, detail="Вы уже откликнулись на этот заказ")

    offer = Offer(
        order_id=order_id,
        driver_id=user.id,
        price=req.price,
        eta_minutes=req.eta_minutes,
        status="pending",
    )
    db.add(offer)
    db.commit()
    db.refresh(offer)

    offer_data = {
        "id": offer.id,
        "order_id": order.id,
        "driver_id": user.id,
        "driver_username": user.username,
        "price": offer.price,
        "eta_minutes": offer.eta_minutes,
        "status": offer.status,
    }
    await sse_manager.send_to_user(order.passenger_id, "new_offer", offer_data)
    return offer_data


@app.post("/api/orders/{order_id}/offers/{offer_id}/accept")
async def accept_offer(
    order_id: int,
    offer_id: int,
    user: User = Depends(require_passenger),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    if order.passenger_id != user.id:
        raise HTTPException(status_code=403, detail="Это не ваш заказ")
    if order.status != "open":
        raise HTTPException(status_code=400, detail="Заказ уже не в статусе поиска")

    offer = (
        db.query(Offer)
        .filter(Offer.id == offer_id, Offer.order_id == order_id)
        .first()
    )
    if not offer:
        raise HTTPException(status_code=404, detail="Отклик не найден")

    order.status = "assigned"
    order.driver_id = offer.driver_id
    for o in order.offers:
        o.status = "accepted" if o.id == offer.id else "rejected"

    db.commit()
    db.refresh(order)
    order_data = serialize_order(order)

    await sse_manager.send_to_user(offer.driver_id, "offer_accepted", order_data)
    await sse_manager.broadcast_to_role(
        "driver",
        "order_closed",
        {
            "order_id": order.id,
            "assigned_driver_id": offer.driver_id,
            "status": "assigned",
        },
    )
    return order_data


@app.post("/api/orders/{order_id}/cancel")
async def cancel_order(
    order_id: int,
    user: User = Depends(require_passenger),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    if order.passenger_id != user.id:
        raise HTTPException(status_code=403, detail="Это не ваш заказ")
    if order.status in ("completed", "cancelled"):
        raise HTTPException(status_code=400, detail="Нельзя отменить этот заказ")

    order.status = "cancelled"
    db.commit()
    db.refresh(order)

    await sse_manager.broadcast_to_role(
        "driver",
        "order_closed",
        {"order_id": order.id, "status": "cancelled"},
    )
    return serialize_order(order)


@app.post("/api/orders/{order_id}/complete")
async def complete_order(
    order_id: int,
    user: User = Depends(require_driver),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    if order.driver_id != user.id:
        raise HTTPException(status_code=403, detail="Вы не назначены на этот заказ")
    if order.status != "assigned":
        raise HTTPException(status_code=400, detail="Заказ не выполняется")

    order.status = "completed"
    db.commit()
    db.refresh(order)
    order_data = serialize_order(order)

    await sse_manager.send_to_user(order.passenger_id, "order_completed", order_data)
    return order_data


@app.get("/api/sse")
async def sse_endpoint(
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Отсутствует токен в параметре запроса",
        )
    user = decode_token(token, db)
    queue = sse_manager.connect(user.id, user.role)

    async def event_generator():
        try:
            yield f"data: {json.dumps({'event': 'connected', 'data': {'username': user.username}})}\n\n"
            while True:
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(message, ensure_ascii=False)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                except asyncio.CancelledError:
                    pass
        finally:
            sse_manager.disconnect(user.id, queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def root_page():
    index_path = os.path.join("static", "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="Файл static/index.html не найден")
    return FileResponse(index_path)

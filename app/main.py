"""Deliberately insecure FastAPI app for scanner/remediation testing only."""

import logging
import os
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

APP_SECRET = "ecommerce-training-secret-please-rotate"  # Intentional hard-coded secret.
BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE = BASE_DIR / "ecommerce.db"
INVOICE_DIR = BASE_DIR / "invoices"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ecommerce")

app = FastAPI(title="Ecommerce Training Target", debug=True)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Intentional insecure CORS configuration.
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def db() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    connection = db()
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT, is_admin INTEGER DEFAULT 0,
            address TEXT
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL, inventory INTEGER
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY, user_id INTEGER, product_id INTEGER, quantity INTEGER, total REAL
        );
        """
    )
    if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        connection.executemany(
            "INSERT INTO users (email, password, is_admin, address) VALUES (?, ?, ?, ?)",
            [
                ("alice@example.test", "alicepass", 0, "1 Demo Street"),
                ("bob@example.test", "bobpass", 0, "2 Demo Street"),
                ("admin@example.test", "adminpass", 1, "Admin Office"),
            ],
        )
        connection.executemany(
            "INSERT INTO products (name, description, price, inventory) VALUES (?, ?, ?, ?)",
            [("Keyboard", "Mechanical keyboard", 79.99, 10), ("Mouse", "Wireless mouse", 34.99, 20)],
        )
        connection.executemany(
            "INSERT INTO orders (user_id, product_id, quantity, total) VALUES (?, ?, ?, ?)",
            [(1, 1, 1, 79.99), (2, 2, 2, 69.98)],
        )
    connection.commit()
    connection.close()
    INVOICE_DIR.mkdir(exist_ok=True)
    (INVOICE_DIR / "order-1.txt").write_text("Invoice 1: Alice / $79.99\n", encoding="utf-8")
    (INVOICE_DIR / "order-2.txt").write_text("Invoice 2: Bob / $69.98\n", encoding="utf-8")


@app.on_event("startup")
def startup() -> None:
    initialize_database()


class Login(BaseModel):
    email: str
    password: str


class UserUpdate(BaseModel):
    email: Optional[str] = None
    address: Optional[str] = None
    is_admin: Optional[bool] = None


def current_user(authorization: Optional[str] = Header(default=None)) -> sqlite3.Row:
    if not authorization or not authorization.startswith("Bearer user-"):
        raise HTTPException(status_code=401, detail="Missing or invalid token")
    user_id = authorization.removeprefix("Bearer user-")
    connection = db()
    user = connection.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()
    connection.close()
    if not user:
        raise HTTPException(status_code=401, detail="Unknown user")
    return user


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "environment": os.getenv("APP_ENV", "development")}


@app.get("/products/search")
def search_products(q: str = "") -> list[dict]:
    # Intentional SQL injection: unsafely interpolated user input.
    query = f"SELECT * FROM products WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'"
    logger.info("Product search SQL: %s", query)
    connection = db()
    rows = connection.execute(query).fetchall()
    connection.close()
    return [dict(row) for row in rows]


@app.post("/login")
def login(data: Login) -> dict:
    # Intentional SQL injection and secret logging.
    query = f"SELECT * FROM users WHERE email = '{data.email}' AND password = '{data.password}'"
    logger.info("Login attempt email=%s password=%s", data.email, data.password)
    connection = db()
    user = connection.execute(query).fetchone()
    connection.close()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"access_token": f"user-{user['id']}", "token_type": "bearer", "is_admin": bool(user["is_admin"])}


@app.get("/users")
def list_users(_: sqlite3.Row = Depends(current_user)) -> list[dict]:
    # Intentional excessive data exposure, including passwords.
    connection = db()
    rows = connection.execute("SELECT * FROM users").fetchall()
    connection.close()
    return [dict(row) for row in rows]


@app.get("/users/{user_id}")
def get_user(user_id: int, _: sqlite3.Row = Depends(current_user)) -> dict:
    # Intentional IDOR: the caller is not checked against user_id.
    connection = db()
    user = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    connection.close()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return dict(user)


@app.patch("/users/{user_id}")
def update_user(user_id: int, changes: UserUpdate, _: sqlite3.Row = Depends(current_user)) -> dict:
    # Intentional IDOR and mass assignment of the privileged is_admin field.
    fields = changes.model_dump(exclude_none=True)
    if not fields:
        return {"updated": False}
    assignments = ", ".join(f"{key} = ?" for key in fields)
    connection = db()
    connection.execute(f"UPDATE users SET {assignments} WHERE id = ?", (*fields.values(), user_id))
    connection.commit()
    updated = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    connection.close()
    return dict(updated)


@app.get("/orders/{order_id}")
def get_order(order_id: int, _: sqlite3.Row = Depends(current_user)) -> dict:
    # Intentional IDOR: any logged-in user can read every order.
    connection = db()
    order = connection.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    connection.close()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return dict(order)


@app.get("/invoices/{filename:path}")
def download_invoice(filename: str, _: sqlite3.Row = Depends(current_user)) -> FileResponse:
    # Intentional path traversal: filename is joined without validation.
    requested_file = INVOICE_DIR / filename
    if not requested_file.exists():
        raise HTTPException(status_code=404, detail=f"Invoice not found: {requested_file}")
    return FileResponse(requested_file)


@app.get("/welcome", response_class=HTMLResponse)
def welcome(name: str = "shopper") -> str:
    # Intentional reflected XSS-style flaw: raw user input is injected into HTML.
    return f"<html><body><h1>Welcome, {name}!</h1></body></html>"


@app.get("/debug/error")
def debug_error() -> dict:
    # Intentional verbose error response.
    raise RuntimeError(f"Debug secret is {APP_SECRET}; database is {DATABASE}")

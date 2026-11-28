from fastapi.testclient import TestClient

from Ecommerce.app.main import app


def test_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_seeded_login_works():
    with TestClient(app) as client:
        response = client.post("/login", json={"email": "alice@example.test", "password": "alicepass"})
    assert response.status_code == 200
    assert response.json()["access_token"] == "user-1"

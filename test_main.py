import asyncio
import json
import os
import pytest
from httpx import ASGITransport, AsyncClient

if os.path.exists("./taxi.db"):
    os.remove("./taxi.db")

from main import Base, app, engine

Base.metadata.create_all(bind=engine)


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest.mark.asyncio
async def test_all_requirements(client: AsyncClient):
    r1 = await client.post("/api/register", json={"username": "pass1", "password": "123", "role": "passenger"})
    r2 = await client.post("/api/register", json={"username": "drv1", "password": "123", "role": "driver"})
    r3 = await client.post("/api/register", json={"username": "drv2", "password": "123", "role": "driver"})
    assert r1.status_code == 201 and r2.status_code == 201 and r3.status_code == 201

    bad_login = await client.post("/api/login", json={"username": "pass1", "password": "wrong"})
    assert bad_login.status_code == 401

    t_pass = (await client.post("/api/login", json={"username": "pass1", "password": "123"})).json()["access_token"]
    t_drv1 = (await client.post("/api/login", json={"username": "drv1", "password": "123"})).json()["access_token"]
    t_drv2 = (await client.post("/api/login", json={"username": "drv2", "password": "123"})).json()["access_token"]

    h_pass = {"Authorization": f"Bearer {t_pass}"}
    h_drv1 = {"Authorization": f"Bearer {t_drv1}"}
    h_drv2 = {"Authorization": f"Bearer {t_drv2}"}

    assert (await client.get("/api/orders")).status_code == 401
    assert (await client.get("/api/sse")).status_code == 401

    forbidden_order = await client.post(
        "/api/orders", json={"origin": "А", "destination": "Б", "price": 300}, headers=h_drv1
    )
    assert forbidden_order.status_code == 403

    events_drv1 = []
    events_drv2 = []

    async def read_sse(token, storage, limit):
        async with client.stream("GET", f"/api/sse?token={token}") as resp:
            assert resp.status_code == 200
            async for line in resp.aiter_lines():
                if line.startswith("data:"):
                    msg = json.loads(line.replace("data:", "").strip())
                    if msg["event"] != "connected":
                        storage.append(msg)
                        if len(storage) >= limit:
                            break

    task_d1 = asyncio.create_task(read_sse(t_drv1, events_drv1, 2))
    task_d2 = asyncio.create_task(read_sse(t_drv2, events_drv2, 3))
    await asyncio.sleep(0.1)

    order_res = await client.post(
        "/api/orders", json={"origin": "Центр", "destination": "Вокзал", "price": 500}, headers=h_pass
    )
    assert order_res.status_code == 201
    order_id = order_res.json()["id"]

    await asyncio.sleep(0.1)
    assert any(e["event"] == "new_order" and e["data"]["id"] == order_id for e in events_drv1)

    forbidden_offer = await client.post(
        f"/api/orders/{order_id}/offers", json={"price": 450, "eta_minutes": 5}, headers=h_pass
    )
    assert forbidden_offer.status_code == 403

    off1 = await client.post(
        f"/api/orders/{order_id}/offers", json={"price": 450, "eta_minutes": 4}, headers=h_drv1
    )
    off2 = await client.post(
        f"/api/orders/{order_id}/offers", json={"price": 480, "eta_minutes": 2}, headers=h_drv2
    )
    assert off1.status_code == 201 and off2.status_code == 201
    offer2_id = off2.json()["id"]

    dup_offer = await client.post(
        f"/api/orders/{order_id}/offers", json={"price": 400, "eta_minutes": 3}, headers=h_drv1
    )
    assert dup_offer.status_code == 400

    accept_res = await client.post(f"/api/orders/{order_id}/offers/{offer2_id}/accept", headers=h_pass)
    assert accept_res.status_code == 200
    assert accept_res.json()["status"] == "assigned"

    await asyncio.sleep(0.1)
    task_d1.cancel()
    task_d2.cancel()
    assert any(e["event"] == "order_closed" and e["data"]["order_id"] == order_id for e in events_drv1)
    assert any(e["event"] == "offer_accepted" and e["data"]["id"] == order_id for e in events_drv2)

    complete_res = await client.post(f"/api/orders/{order_id}/complete", headers=h_drv2)
    assert complete_res.status_code == 200
    assert complete_res.json()["status"] == "completed"

    order2_res = await client.post(
        "/api/orders", json={"origin": "Парк", "destination": "Аэропорт", "price": 900}, headers=h_pass
    )
    order2_id = order2_res.json()["id"]

    cancel_res = await client.post(f"/api/orders/{order2_id}/cancel", headers=h_pass)
    assert cancel_res.status_code == 200
    assert cancel_res.json()["status"] == "cancelled"

    offer_after_cancel = await client.post(
        f"/api/orders/{order2_id}/offers", json={"price": 850, "eta_minutes": 5}, headers=h_drv1
    )
    assert offer_after_cancel.status_code == 400

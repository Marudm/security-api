import pytest
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import app, analyze_ip, analyze_log_line

@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert b"ok" in r.data

def test_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Security Analysis API" in r.data

def test_analyze_ip_valid(client):
    r = client.post("/analyze/ip",
        json={"ip": "185.220.101.47"},
        content_type="application/json")
    assert r.status_code == 200
    data = r.get_json()
    assert data["valid"] == True
    assert data["risk"] == "HIGH"

def test_analyze_ip_clean(client):
    r = client.post("/analyze/ip",
        json={"ip": "8.8.8.8"},
        content_type="application/json")
    assert r.status_code == 200
    data = r.get_json()
    assert data["valid"] == True
    assert data["risk"] == "LOW"

def test_analyze_ip_invalid(client):
    r = client.post("/analyze/ip",
        json={"ip": "not-an-ip"},
        content_type="application/json")
    assert r.status_code == 200
    data = r.get_json()
    assert data["valid"] == False

def test_analyze_log_brute_force(client):
    r = client.post("/analyze/log",
        json={"line": "Failed password for root from 185.220.101.47"},
        content_type="application/json")
    assert r.status_code == 200
    data = r.get_json()
    assert len(data["alerts"]) > 0

def test_analyze_ip_missing_field(client):
    r = client.post("/analyze/ip",
        json={},
        content_type="application/json")
    assert r.status_code == 400
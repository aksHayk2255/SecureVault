"""Tests for independent multi-agent discovery and contracts."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

EXPECTED_AGENT_IDS = {
    "file_analysis_agent",
    "encryption_recommendation_agent",
    "key_management_agent",
    "access_authentication_agent",
    "anomaly_detection_agent",
    "secure_storage_agent",
    "alert_notification_agent",
}


def test_list_all_seven_agents() -> None:
    response = client.get("/api/v1/agents")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 7
    returned_ids = {agent["agent_id"] for agent in body["agents"]}
    assert returned_ids == EXPECTED_AGENT_IDS


def test_unknown_agent_returns_structured_404() -> None:
    response = client.get("/api/v1/agents/nonexistent_agent")
    assert response.status_code == 404
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "NOT_FOUND"


def test_agent_preview_contract() -> None:
    response = client.post("/api/v1/agents/key_management_agent/preview")
    assert response.status_code == 200
    body = response.json()
    assert body["agent_id"] == "key_management_agent"
    assert body["implemented"] is False

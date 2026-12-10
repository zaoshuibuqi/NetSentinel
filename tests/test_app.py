from web import create_app


def test_health_endpoint(tmp_path):
    app = create_app(
        {
            "DATABASE_PATH": str(tmp_path / "health.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "SECRET_KEY": "test-secret",
        }
    )
    app.config["TESTING"] = True

    client = app.test_client()

    response = client.get("/api/health")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "ok"
    assert data["project"] == "NetSentinel"
    assert data["version"] == "0.1.0"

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


def test_demo_paths_can_be_configured_with_environment(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "demo.db"
    upload_path = tmp_path / "demo-uploads"
    monkeypatch.setenv("NETSENTINEL_DATABASE_PATH", str(database_path))
    monkeypatch.setenv("NETSENTINEL_UPLOAD_FOLDER", str(upload_path))

    app = create_app({"SECRET_KEY": "test-secret"})

    assert app.config["DATABASE_PATH"] == str(database_path)
    assert app.config["UPLOAD_FOLDER"] == str(upload_path)
    assert database_path.exists()

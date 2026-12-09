from flask import Blueprint, jsonify

api = Blueprint("api", __name__)


@api.get("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "project": "NetSentinel",
        "version": "0.1.0"
    })
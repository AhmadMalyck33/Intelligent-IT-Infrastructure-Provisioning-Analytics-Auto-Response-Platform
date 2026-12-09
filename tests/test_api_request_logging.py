import json
import logging


def test_after_request_logs_request_id_route_and_status(client, caplog):
    caplog.set_level(logging.INFO)

    response = client.get("/api/systems/")

    record = next(
        entry
        for entry in caplog.records
        if json.loads(entry.getMessage()).get("event") == "request_complete"
    )
    fields = json.loads(record.getMessage())
    assert response.headers["X-Request-ID"] == record.request_id
    assert fields["request_id"] == record.request_id
    assert fields["route"] == "/api/systems/"
    assert fields["status"] == 200

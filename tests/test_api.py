import json

import pytest

from api.app import create_app
from api.storage import Counter, resolve_data_dir


@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path))
    app.config.update(TESTING=True)
    return app.test_client()


def test_health_answers_ok(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"ok": True}


def test_the_index_lists_the_routes(client):
    body = client.get("/").get_json()

    assert "GET /health" in body["routes"]


def test_hello_uses_the_name_it_is_given(client):
    assert client.get("/api/hello?name=bernis").get_json() == {"hello": "bernis"}
    assert client.get("/api/hello").get_json() == {"hello": "world"}


def test_a_very_long_name_is_cut_down(client):
    assert len(client.get("/api/hello?name=" + "x" * 500).get_json()["hello"]) == 60


def test_echo_gives_back_the_json_it_was_sent(client):
    response = client.post("/api/echo", json={"a": 1})

    assert response.get_json() == {"youSent": {"a": 1}}


def test_broken_json_does_not_blow_up(client):
    response = client.post("/api/echo", data="{ not json", content_type="application/json")

    assert response.status_code == 200
    assert response.get_json() == {"youSent": None}


def test_the_visit_counter_goes_up(client):
    first = client.get("/api/visits").get_json()["visits"]
    second = client.get("/api/visits").get_json()["visits"]

    assert second == first + 1


def test_an_unknown_route_answers_404_as_json(client):
    response = client.get("/nope")

    assert response.status_code == 404
    assert "error" in response.get_json()


def test_the_counter_survives_a_restart(tmp_path):
    Counter(tmp_path).bump()

    assert Counter(tmp_path).read() == 1


def test_a_corrupt_counter_file_reads_as_zero(tmp_path):
    (tmp_path / "visits.json").write_text("{ not json", encoding="utf-8")

    assert Counter(tmp_path).read() == 0


def test_resolve_data_dir_uses_the_directory_it_is_given(tmp_path):
    assert resolve_data_dir(str(tmp_path)) == tmp_path

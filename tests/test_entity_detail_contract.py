"""Backend contract test: the entity-detail wire shape the frontend reads.

Plan phase 3 (Option A) + W2 + V4, 2026-12-11-entity-detail-recencyset-crash.md.

The detail endpoint ships profile.to_dict() with no declared response
model, and the frontend hand-types that shape — so this test locks the
wire from the backend side:

- per-type EWMA fields must match frontend/src/lib/ewmaFields.json (the
  SAME file the EWMA card renders — W2: one data file, both sides read);
- typical_ips / typical_hours must serialize as RecencySet
  {members, last_seen} objects (the crash this plan fixes shipped because
  a hand-typed interface said string[] while the wire said object);
- member types must be truthful (ips: str, hours: int, last_seen keys: str
  — F3's note, locked here until the post-filming response model).

Canaries (V4/R2): the same assertion helpers must FAIL against planted
wrong payloads — a bare-list typical_ips, and a profile class whose
_EWMA_FIELDS gained a field the UI file does not list.
"""

import json
import os

import pytest

from nabla.baselines import (
    EntityProfileStore,
    HostProfile,
    IPProfile,
    RecencySet,
    UserProfile,
)

FRONTEND_EWMA = os.path.join(
    os.path.dirname(__file__), "..", "frontend", "src", "lib", "ewmaFields.json"
)

TS = "2026-08-09T12:00:00+00:00"


def _load_ui_fields():
    with open(FRONTEND_EWMA) as f:
        return json.load(f)


def _populate(profile, ewma_values):
    for field, value in ewma_values.items():
        getattr(profile, field).value = value
    return profile


def _seed_profiles(temp_data_dir):
    path = os.path.join(temp_data_dir, "entity_profiles.json")
    store = EntityProfileStore(path)

    user = UserProfile(entity_id="alice")
    user.typical_ips = RecencySet(members={"10.0.0.5"}, last_seen={"10.0.0.5": TS}, max_size=50)
    user.typical_hours = RecencySet(members={9, 14}, last_seen={"9": TS, "14": TS}, max_size=48)
    _populate(user, {
        "typical_event_count": 12.5,
        "auth_failure_ratio": 0.1,
        "off_hours_ratio": 0.2,
        "network_event_rate": 3.0,
    })

    host = HostProfile(entity_id="server1")
    _populate(host, {
        "typical_process_count": 40.0,
        "typical_user_count": 3.0,
        "typical_network_count": 25.0,
        "typical_auth_count": 8.0,
        "typical_auth_failure_ratio": 0.05,
    })

    ip = IPProfile(entity_id="10.0.0.5")
    _populate(ip, {"typical_event_count": 30.0})

    store.users["alice"] = user
    store.hosts["server1"] = host
    store.ips["10.0.0.5"] = ip
    store.save()
    return path


def _get_detail(app_client, entity_id):
    resp = app_client.get(f"/api/entities/{entity_id}")
    assert resp.status_code == 200, resp.text
    return resp.json()


def _assert_ewma_fields(payload, type_name):
    fields = {e["field"] for e in _load_ui_fields()[type_name]}
    for field in fields:
        ew = payload.get(field)
        assert isinstance(ew, dict), f"{type_name}.{field} missing from wire"
        assert {"value", "variance", "alpha", "n"} <= set(ew.keys()), (
            f"{type_name}.{field} wire keys drifted: {sorted(ew.keys())}"
        )


def _assert_user_shape(payload):
    ips = payload.get("typical_ips")
    assert isinstance(ips, dict) and "members" in ips, (
        f"typical_ips must be the RecencySet object, got {type(ips).__name__}"
    )
    assert all(isinstance(m, str) for m in ips["members"]), "ip members must be str"
    hours = payload.get("typical_hours")
    assert isinstance(hours, dict) and "members" in hours
    assert all(isinstance(m, int) for m in hours["members"]), "hour members must be int"
    assert all(isinstance(k, str) for k in hours["last_seen"]), "last_seen keys must be str"


def _assert_class_matches_ui(cls, type_name):
    ui = {e["field"] for e in _load_ui_fields()[type_name]}
    assert set(cls._EWMA_FIELDS) == ui, (
        f"{cls.__name__}._EWMA_FIELDS drifted from frontend ewmaFields.json: "
        f"class={sorted(cls._EWMA_FIELDS)} ui={sorted(ui)}"
    )


class TestEntityDetailWireContract:
    """Real profiles through the real endpoint — the shape the UI hand-types."""

    def test_user_wire(self, app_client, temp_data_dir):
        _seed_profiles(temp_data_dir)
        payload = _get_detail(app_client, "alice")
        _assert_user_shape(payload)
        _assert_ewma_fields(payload, "user")
        assert payload.get("type") == "user"

    def test_host_wire(self, app_client, temp_data_dir):
        _seed_profiles(temp_data_dir)
        payload = _get_detail(app_client, "server1")
        _assert_ewma_fields(payload, "host")
        assert payload.get("type") == "host"
        # hosts carry no RecencySet fields (F2: the crash was user-only)
        assert "typical_ips" not in payload
        assert "typical_hours" not in payload

    def test_ip_wire(self, app_client, temp_data_dir):
        _seed_profiles(temp_data_dir)
        payload = _get_detail(app_client, "10.0.0.5")
        _assert_ewma_fields(payload, "ip")
        assert payload.get("type") == "ip"
        assert "typical_ips" not in payload

    def test_ewma_json_matches_profile_classes(self):
        """W2: one data file, both sides read. Adding an EWMA field to a
        profile class without updating the UI file fails HERE."""
        _assert_class_matches_ui(UserProfile, "user")
        _assert_class_matches_ui(HostProfile, "host")
        _assert_class_matches_ui(IPProfile, "ip")


class TestContractCanaries:
    """V4/R2: the assertions above must be ABLE to fail."""

    def test_bare_list_typical_ips_fails(self, app_client, temp_data_dir):
        _seed_profiles(temp_data_dir)
        payload = _get_detail(app_client, "alice")
        payload["typical_ips"] = ["10.0.0.5"]  # the old lie that shipped the crash
        with pytest.raises(AssertionError):
            _assert_user_shape(payload)

    def test_extra_ewma_field_fails(self, monkeypatch):
        monkeypatch.setattr(
            UserProfile, "_EWMA_FIELDS", UserProfile._EWMA_FIELDS | {"phantom_field"}
        )
        with pytest.raises(AssertionError):
            _assert_class_matches_ui(UserProfile, "user")

    def test_missing_ewma_field_fails(self):
        payload = {"typical_event_count": {"value": 1.0, "variance": 0, "alpha": 0.3, "n": 1}}
        with pytest.raises(AssertionError):
            _assert_ewma_fields(payload, "user")

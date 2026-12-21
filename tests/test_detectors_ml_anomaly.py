import pytest

from core.config import MLConfig
from core.models import Flow
from detectors.ml_anomaly import (
    MLAnomalyDetector,
    ModelIntegrityError,
    checksum_path,
    flow_features,
)


def _flow(
    duration,
    packets,
    byte_count,
    syn_count=0,
    flag_diversity=1,
    src="10.0.0.5",
    dst="10.0.0.1",
    dport=443,
):
    flow = Flow(
        proto="TCP", src=src, sport=40000, dst=dst, dport=dport, start_ts=0.0, last_ts=duration
    )
    flow.packet_count = packets
    flow.byte_count = byte_count
    flow.syn_count = syn_count
    flow.flags_seen = {f"F{i}" for i in range(flag_diversity)}
    return flow


def _train_flows(n=200, seed_offset=0):
    return [
        _flow(
            duration=(i % 8) + 0.5,
            packets=(i % 15) + 2,
            byte_count=((i % 15) + 2) * 300,
            src=f"10.1.0.{i % 250 + 1}",
        )
        for i in range(n)
    ]


def test_predict_returns_none_before_training():
    detector = MLAnomalyDetector(MLConfig())
    flow = _flow(duration=1000.0, packets=50000, byte_count=50000 * 1400)
    assert detector.predict(flow, now=1.0) is None


def test_predict_flags_extreme_flow_after_training():
    detector = MLAnomalyDetector(MLConfig(contamination=0.02, min_flow_packets=2, cooldown=0.0))
    detector.train(_train_flows())
    anomalous = _flow(
        duration=3000.0, packets=40000, byte_count=40000 * 1450, syn_count=200, src="10.9.0.9"
    )
    alert = detector.predict(anomalous, now=3001.0)
    assert alert is not None
    assert alert.kind == "ml_anomaly"


def test_predict_does_not_flag_typical_flow_after_training():
    detector = MLAnomalyDetector(MLConfig(contamination=0.02, min_flow_packets=2, cooldown=0.0))
    detector.train(_train_flows())
    typical = _flow(duration=2.0, packets=10, byte_count=10 * 400, src="10.1.0.222")
    assert detector.predict(typical, now=2.0) is None


def test_predict_respects_min_flow_packets():
    detector = MLAnomalyDetector(MLConfig(min_flow_packets=5))
    detector.train(_train_flows())
    tiny = _flow(duration=1000.0, packets=1, byte_count=1000)
    assert detector.predict(tiny, now=1.0) is None


def test_cooldown_suppresses_repeat_alerts():
    detector = MLAnomalyDetector(MLConfig(contamination=0.02, min_flow_packets=2, cooldown=60.0))
    detector.train(_train_flows())
    anomalous = _flow(
        duration=3000.0, packets=40000, byte_count=40000 * 1450, syn_count=200, src="10.9.0.9"
    )
    first = detector.predict(anomalous, now=0.0)
    second = detector.predict(anomalous, now=1.0)
    assert first is not None
    assert second is None


def test_save_and_load_round_trip(tmp_path):
    detector = MLAnomalyDetector(MLConfig(contamination=0.02))
    detector.train(_train_flows())
    path = tmp_path / "model.joblib"
    detector.save(str(path))

    reloaded = MLAnomalyDetector(MLConfig(contamination=0.02, min_flow_packets=2, cooldown=0.0))
    reloaded.load(str(path))
    anomalous = _flow(
        duration=3000.0, packets=40000, byte_count=40000 * 1450, syn_count=200, src="10.9.0.9"
    )
    assert reloaded.predict(anomalous, now=0.0) is not None


def test_flow_features_shape():
    flow = _flow(duration=1.0, packets=5, byte_count=500, syn_count=1, flag_diversity=2)
    features = flow_features(flow)
    assert len(features) == 6
    assert features[1] == 5.0


def _saved_model(tmp_path):
    detector = MLAnomalyDetector(MLConfig(contamination=0.02))
    detector.train(_train_flows())
    path = tmp_path / "model.joblib"
    detector.save(str(path))
    return path


def test_save_writes_checksum_sidecar(tmp_path):
    import hashlib

    path = _saved_model(tmp_path)
    sidecar = checksum_path(path)
    assert sidecar.read_text().strip() == hashlib.sha256(path.read_bytes()).hexdigest()


def test_load_rejects_tampered_model_without_unpickling(tmp_path, monkeypatch):
    import joblib

    path = _saved_model(tmp_path)
    with path.open("ab") as fh:
        fh.write(b"tampered")
    calls = []
    monkeypatch.setattr(joblib, "load", lambda *a, **k: calls.append(a))
    with pytest.raises(ModelIntegrityError):
        MLAnomalyDetector(MLConfig()).load(str(path))
    assert calls == []


def test_load_rejects_missing_checksum(tmp_path):
    path = _saved_model(tmp_path)
    checksum_path(path).unlink()
    with pytest.raises(ModelIntegrityError):
        MLAnomalyDetector(MLConfig()).load(str(path))


def test_load_uses_pinned_checksum_over_sidecar(tmp_path):
    path = _saved_model(tmp_path)
    checksum_path(path).unlink()
    import hashlib

    pinned = hashlib.sha256(path.read_bytes()).hexdigest()
    detector = MLAnomalyDetector(MLConfig(model_sha256=pinned))
    detector.load(str(path))
    assert detector.model is not None
    with pytest.raises(ModelIntegrityError):
        MLAnomalyDetector(MLConfig(model_sha256="0" * 64)).load(str(path))


def test_load_missing_file_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        MLAnomalyDetector(MLConfig()).load(str(tmp_path / "absent.joblib"))


def _ml_config(tmp_path, model_path):
    from core.config import IDSConfig

    config = IDSConfig(db_path=str(tmp_path / "ids.db"))
    config.ml = MLConfig(enabled=True, model_path=str(model_path))
    return config


def test_build_engine_warns_with_retrain_hint_on_missing_model(tmp_path, capsys):
    from mini_ids import build_engine

    build_engine(_ml_config(tmp_path, tmp_path / "absent.joblib"))
    err = capsys.readouterr().err
    assert "ML detector disabled: no model at" in err
    assert "python -m evals.run_detection" in err


def test_build_engine_warns_with_retrain_hint_on_tampered_model(tmp_path, capsys):
    from mini_ids import build_engine

    path = _saved_model(tmp_path)
    with path.open("ab") as fh:
        fh.write(b"tampered")
    build_engine(_ml_config(tmp_path, path))
    err = capsys.readouterr().err
    assert "sha256 mismatch" in err
    assert "python -m evals.run_detection" in err

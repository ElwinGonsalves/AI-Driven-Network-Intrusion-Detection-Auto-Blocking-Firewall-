from __future__ import annotations

import logging
from collections import deque
from typing import Optional

import numpy as np

from ids.models import PacketInfo

logger = logging.getLogger(__name__)

try:
    from sklearn.ensemble import IsolationForest

    SKLEARN_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on env
    IsolationForest = None  # type: ignore[assignment]
    SKLEARN_AVAILABLE = False


class AnomalyDetector:
    def __init__(
        self,
        enabled: bool,
        min_samples: int,
        retrain_every: int,
        random_state: int = 42,
    ) -> None:
        self.enabled = enabled and SKLEARN_AVAILABLE
        self.min_samples = max(min_samples, 100)
        self.retrain_every = max(retrain_every, 100)
        self.random_state = random_state
        self._samples: deque[list[float]] = deque(maxlen=5000)
        self._model = None
        self._since_retrain = 0

        if enabled and not SKLEARN_AVAILABLE:
            logger.warning(
                "NIDS_ML_ENABLED is true but scikit-learn is not available. ML detection disabled."
            )

    @staticmethod
    def _protocol_to_int(protocol: str) -> int:
        mapping = {"TCP": 1, "UDP": 2, "ICMP": 3}
        return mapping.get(protocol, 0)

    def _to_vector(self, packet: PacketInfo) -> list[float]:
        return [
            float(packet.packet_length),
            float(self._protocol_to_int(packet.protocol)),
            float(packet.src_port or 0),
            float(packet.dst_port or 0),
            float(packet.tcp_flags or 0),
            float(packet.icmp_type or 0),
        ]

    def _retrain(self) -> None:
        if not self.enabled:
            return
        if len(self._samples) < self.min_samples:
            return
        sample_array = np.array(self._samples, dtype=np.float64)
        self._model = IsolationForest(
            contamination=0.02,
            n_estimators=120,
            random_state=self.random_state,
            n_jobs=1,
        )
        self._model.fit(sample_array)
        self._since_retrain = 0
        logger.info("ML anomaly model retrained with %s samples", len(sample_array))

    def score(self, packet: PacketInfo) -> Optional[float]:
        if not self.enabled:
            return None

        vector = self._to_vector(packet)
        self._samples.append(vector)
        self._since_retrain += 1

        if self._model is None and len(self._samples) >= self.min_samples:
            self._retrain()
            return None

        if self._model is None:
            return None

        if self._since_retrain >= self.retrain_every:
            self._retrain()

        array = np.array([vector], dtype=np.float64)
        decision = float(self._model.decision_function(array)[0])
        return decision

    @staticmethod
    def is_anomalous(score: float) -> bool:
        return score < -0.12


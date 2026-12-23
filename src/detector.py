import joblib
import pandas as pd


class IntrusionDetector:
    def __init__(self, model_path: str = "models/random_forest.pkl", threshold: float = 0.80):
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.features = bundle["features"]
        self.threshold = threshold

    def predict(self, flow_features: dict) -> tuple[bool, float]:
        """Retourne (est_attaque, probabilité_attaque)."""
        df = pd.DataFrame([flow_features])[self.features]
        proba_attack = float(self.model.predict_proba(df)[0][1])
        return proba_attack >= self.threshold, proba_attack

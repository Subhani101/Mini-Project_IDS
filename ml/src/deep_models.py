"""
deep_models.py — PyTorch BiLSTM and Tabular Transformer architectures for NSL-KDD,
plus a unified wrapper exposing .predict(), .predict_proba(), and Captum DeepLIFT.
"""

import os
import numpy as np
import torch
import torch.nn as nn


class BiLSTMClassifier(nn.Module):
    """Bidirectional LSTM over learned feature-group tokens."""

    def __init__(self, input_dim: int = 128, num_classes: int = 5, n_tokens: int = 8, token_dim: int = 32, hidden_dim: int = 64):
        super().__init__()
        self.input_dim = input_dim
        self.num_classes = num_classes
        self.n_tokens = n_tokens
        self.token_dim = token_dim
        self.proj = nn.Linear(input_dim, n_tokens * token_dim)
        self.lstm = nn.LSTM(
            token_dim, hidden_dim, num_layers=2,
            batch_first=True, bidirectional=True, dropout=0.2,
        )
        self.head = nn.Sequential(
            nn.LayerNorm(hidden_dim * 2),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(hidden_dim * 2, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.proj(x).view(x.size(0), self.n_tokens, self.token_dim)
        out, _ = self.lstm(h)
        return self.head(out[:, -1, :])


class TabTransformerClassifier(nn.Module):
    """Self-attention Transformer encoder over learned tabular feature tokens."""

    def __init__(self, input_dim: int = 128, num_classes: int = 5, n_tokens: int = 8, d_model: int = 64, nhead: int = 4):
        super().__init__()
        self.input_dim = input_dim
        self.num_classes = num_classes
        self.n_tokens = n_tokens
        self.d_model = d_model
        self.proj = nn.Linear(input_dim, n_tokens * d_model)
        self.pos = nn.Parameter(torch.zeros(1, n_tokens, d_model))
        enc_layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=128,
            dropout=0.15, batch_first=True,
        )
        self.encoder = nn.TransformerEncoder(enc_layer, num_layers=2)
        self.head = nn.Sequential(
            nn.LayerNorm(d_model),
            nn.ReLU(),
            nn.Dropout(0.15),
            nn.Linear(d_model, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.proj(x).view(x.size(0), self.n_tokens, self.d_model) + self.pos
        out = self.encoder(h)
        return self.head(out.mean(dim=1))


MODEL_REGISTRY = {
    "lstm": BiLSTMClassifier,
    "transformer": TabTransformerClassifier,
}


class TorchModelWrapper:
    """Sklearn-compatible inference wrapper around a trained PyTorch classifier."""

    def __init__(self, model: nn.Module, arch: str, input_dim: int, num_classes: int):
        self.model = model.eval()
        self.arch = arch
        self.input_dim = input_dim
        self.num_classes = num_classes

    @torch.no_grad()
    def predict_proba(self, X: np.ndarray, batch_size: int = 1024) -> np.ndarray:
        arr = np.asarray(X, dtype=np.float32)
        probs = []
        for start in range(0, len(arr), batch_size):
            xb = torch.from_numpy(arr[start:start + batch_size])
            logits = self.model(xb)
            probs.append(torch.softmax(logits, dim=1).cpu().numpy())
        return np.vstack(probs)

    def predict(self, X: np.ndarray, batch_size: int = 1024) -> np.ndarray:
        return self.predict_proba(X, batch_size=batch_size).argmax(axis=1)

    def explain_deeplift(self, X_row: np.ndarray, target_class: int) -> np.ndarray:
        """Compute Captum DeepLIFT feature attributions for a single (1, D) scaled row."""
        from captum.attr import DeepLift

        x_tensor = torch.tensor(np.asarray(X_row, dtype=np.float32), requires_grad=True)
        baseline = torch.zeros_like(x_tensor)
        self.model.eval()
        dl = DeepLift(self.model)
        attr = dl.attribute(x_tensor, baselines=baseline, target=int(target_class))
        return attr.detach().cpu().numpy()[0]


def save_torch_checkpoint(model: nn.Module, arch: str, path: str, input_dim: int, num_classes: int):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    torch.save(
        {
            "arch": arch,
            "input_dim": int(input_dim),
            "num_classes": int(num_classes),
            "state_dict": model.state_dict(),
        },
        path,
    )


def load_torch_model(path: str) -> TorchModelWrapper:
    ckpt = torch.load(path, map_location="cpu", weights_only=True)
    arch = ckpt["arch"]
    cls = MODEL_REGISTRY[arch]
    model = cls(input_dim=ckpt["input_dim"], num_classes=ckpt["num_classes"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    return TorchModelWrapper(model, arch, ckpt["input_dim"], ckpt["num_classes"])

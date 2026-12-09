"""
train_deep.py — Train PyTorch BiLSTM and Tabular Transformer models (binary + 5-class)
on processed NSL-KDD arrays and save checkpoints to ml/models/*.pt.

Usage:
    python ml/src/train_deep.py
"""

import os
import sys
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from deep_models import MODEL_REGISTRY, save_torch_checkpoint

BASE_DIR = os.path.dirname(SRC_DIR)
PROC_DIR = os.path.join(BASE_DIR, "data", "processed")
MODEL_DIR = os.path.join(BASE_DIR, "models")


def set_seed(seed: int = 42):
    np.random.seed(seed)
    torch.manual_seed(seed)


def compute_inv_sqrt_weights(y: np.ndarray, num_classes: int) -> torch.Tensor:
    counts = np.bincount(y.astype(np.int64), minlength=num_classes).astype(np.float64)
    counts = np.maximum(counts, 1.0)
    weights = 1.0 / np.sqrt(counts)
    weights = weights / weights.mean()
    return torch.tensor(weights, dtype=torch.float32)


def train_single_model(
    arch: str,
    X_train: np.ndarray,
    y_train: np.ndarray,
    num_classes: int,
    out_name: str,
    epochs: int = 8,
    batch_size: int = 1024,
    lr: float = 1.5e-3,
    skip_existing: bool = True,
):
    out_path = os.path.join(MODEL_DIR, out_name)
    if skip_existing and os.path.exists(out_path):
        print(f"[SKIP] {out_name} already exists.", flush=True)
        return None

    set_seed(42)
    input_dim = X_train.shape[1]
    model = MODEL_REGISTRY[arch](input_dim=input_dim, num_classes=num_classes)

    class_weights = compute_inv_sqrt_weights(y_train, num_classes)
    criterion = nn.CrossEntropyLoss(weight=class_weights)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    ds = TensorDataset(
        torch.tensor(X_train, dtype=torch.float32),
        torch.tensor(y_train, dtype=torch.long),
    )
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True)

    print(f"\n[{arch.upper()}] Training {out_name} (input={input_dim}, classes={num_classes}, epochs={epochs})...", flush=True)
    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for xb, yb in loader:
            optimizer.zero_grad()
            logits = model(xb)
            loss = criterion(logits, yb)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
            total_loss += loss.item() * len(xb)
        scheduler.step()
        print(f"  epoch {epoch:2d}/{epochs}  loss={total_loss / len(ds):.4f}", flush=True)

    save_torch_checkpoint(model, arch, out_path, input_dim, num_classes)
    print(f"[OK] Saved → {out_path}", flush=True)
    return model


def main():
    train = np.load(os.path.join(PROC_DIR, "train.npz"))
    train_smote = np.load(os.path.join(PROC_DIR, "train_smote.npz"))

    X_train, y_train_bin = train["X"], train["y_binary"]
    X_smote, y_smote = train_smote["X"], train_smote["y_5class"]

    train_single_model("lstm", X_train, y_train_bin, num_classes=2, out_name="lstm_binary.pt", epochs=8)
    train_single_model("transformer", X_train, y_train_bin, num_classes=2, out_name="transformer_binary.pt", epochs=8)
    train_single_model("lstm", X_smote, y_smote, num_classes=5, out_name="lstm_5class.pt", epochs=8)
    train_single_model("transformer", X_smote, y_smote, num_classes=5, out_name="transformer_5class.pt", epochs=8)

    print("\n" + "=" * 60)
    print("Deep models saved to ml/models/:")
    print("  lstm_binary.pt         lstm_5class.pt")
    print("  transformer_binary.pt  transformer_5class.pt")


if __name__ == "__main__":
    main()

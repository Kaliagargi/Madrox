"""Generate a deterministic, team-owned PyTorch ExportedProgram (.pt2) fixture
and a sample ingestion ZIP for local end-to-end verification.

Usage:
    python scripts/generate_fixture.py
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import zipfile

import torch


class TinyClassifier(torch.nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.net = torch.nn.Sequential(
            torch.nn.Linear(4, 8),
            torch.nn.ReLU(),
            torch.nn.Linear(8, 2),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def main() -> None:
    root = pathlib.Path(__file__).resolve().parent.parent
    testdata_dir = root / "testdata"
    testdata_dir.mkdir(parents=True, exist_ok=True)

    torch.manual_seed(42)
    model = TinyClassifier().eval()
    example_input = (torch.randn(2, 4),)
    exported = torch.export.export(model, example_input)

    pt2_path = testdata_dir / "classifier.pt2"
    torch.export.save(exported, str(pt2_path))

    # Verify the generated .pt2 fixture loads cleanly and runs inference.
    reloaded = torch.export.load(str(pt2_path))
    with torch.no_grad():
        orig_out = exported.module()(example_input[0])
        load_out = reloaded.module()(example_input[0])
    assert torch.allclose(orig_out, load_out), "reloaded .pt2 output mismatch"

    raw_pt2 = pt2_path.read_bytes()
    sha256 = hashlib.sha256(raw_pt2).hexdigest()

    zip_path = testdata_dir / "sample-job.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("job.json", json.dumps({"model_path": "models/classifier.pt2"}))
        zf.writestr("models/classifier.pt2", raw_pt2)

    print(f"Generated {pt2_path} ({len(raw_pt2)} bytes, sha256={sha256})")
    print(f"Generated {zip_path} ({zip_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

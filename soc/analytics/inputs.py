# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Combine independently exported feature batches with a private-source provenance manifest."""
import hashlib
from io import BytesIO
from pathlib import Path

import pandas as pd

from soc.analytics.behavior import validate_frame


def load_hourly_exports(paths):
    if not paths:
        raise ValueError("Supply at least one source CSV")
    frames, manifest = [], []
    for path in paths:
        path = Path(path)
        # Hash the exact bytes that are parsed, not a later filesystem version.
        raw = path.read_bytes()
        frame = pd.read_csv(BytesIO(raw))
        checked = validate_frame(frame)
        frames.append(frame)
        manifest.append({
            "sha256": hashlib.sha256(raw).hexdigest(),
            "rows": len(checked),
            "observed_hour_bins": int(checked["_time"].nunique()),
            "first_hour_utc": checked["_time"].min().isoformat(),
            "last_hour_utc": checked["_time"].max().isoformat(),
        })
    # Validate combined keys, timestamps and consistent label coverage across all sources.
    combined = pd.concat(frames, ignore_index=True)
    validate_frame(combined)
    return combined, manifest

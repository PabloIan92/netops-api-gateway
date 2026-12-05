#!/usr/bin/env python3
"""Export FastAPI OpenAPI spec to openapi.json"""

import json
import sys
from pathlib import Path

# Add app to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.main import app

if __name__ == "__main__":
    output_path = Path(__file__).parent.parent / "openapi.json"
    with output_path.open("w") as f:
        json.dump(app.openapi(), f, indent=2)
    print(f"OpenAPI spec written to {output_path}")
"""
ScamShield AI - Streamlit Community Cloud Root Entrypoint
Automatically routes to src/main.py for 1-click cloud deployment.
"""

import sys
import runpy
from pathlib import Path

# Ensure project root is in sys.path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

# Execute the primary Streamlit application
runpy.run_path(str(ROOT_DIR / "src" / "main.py"), run_name="__main__")

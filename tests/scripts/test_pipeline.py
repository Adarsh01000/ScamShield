import os
import sys
import json

# Ensure the project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.agents.orchestrator import OrchestratorAgent


def run_test():
    image_path = r'C:\Users\DELL\.gemini\antigravity-ide\brain\a041d42d-4071-4cd1-9330-3315b8ed65df\.user_uploaded\media_1791013618007.png'

    if not os.path.exists(image_path):
        print(f"Error: Image not found at {image_path}")
        return

    orchestrator = OrchestratorAgent()

    print(f"Running pipeline on: {image_path}")

    with open(image_path, "rb") as f:
        img_bytes = f.read()

    result = orchestrator.analyze(content=image_path, modality="screenshot", image_bytes=img_bytes)

    output = {
        "score": result.risk_score,
        "level": result.risk_level,
        "indicators": result.indicators,
        "explanation": result.explanation,
    }

    print("--- RESULT ---")
    print(json.dumps(output, indent=2))


if __name__ == '__main__':
    run_test()

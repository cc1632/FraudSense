# Task-Oriented Fraud App Detection

A three-stage hierarchical Fraudulence Application Detection System based on comprehensive intent perception.

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run analysis directly on an APK
python src/scam_intent/hierarchical_fraud.py path/to/target.apk
```

You can also import it in your Python scripts:

```python
from src.scam_intent.hierarchical_fraud import analyze_apk

result = analyze_apk("path/to/target.apk")
print(result.decision)
```

## Project Structure

```text
├── data/                    # Generated runtime data and cache (multimodal outputs)
├── dataset/                 # Dataset notes and access information
├── exp/                     # Experimental testing and validation scripts
│   ├── ablation/            # Ablation experiment scripts
│   └── API/                 # API testing and execution logic
├── prompts/                 # Prompt templates english translations
├── src/                     # Core system source code
│   ├── scam_intent/         # Core 3-stage Detector pipeline (Execution Entry)
│   └── utils/               # LLM clients and logging tools
├── README.md                # Project documentation
└── requirements.txt         # Python dependencies
```

## Requirements

- Python 3.10+
- aapt2 / apktool (For APK parsing)
- Pillow (For Image Processing)

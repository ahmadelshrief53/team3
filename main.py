"""ORVEX — entry point that connects all modules.
Only AI 4 edits this file.
"""
import yaml


def load_config(path="config.yaml"):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main():
    config = load_config()
    print("ORVEX starting")
    print(f"Model: {config['model']['name']}")
    print(f"Allowed IP range: {config['network']['allowed_ip_range']}")
    # TODO: wire in scanning, traffic, detection and platform modules


if __name__ == "__main__":
    main()

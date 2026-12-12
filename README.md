# ORVEX

AI-powered network security assistant.

## What it does
- **scanning/** — scans the allowed network range (Group 1)
- **traffic/** — captures and analyzes traffic (Group 2)
- **detection/** — detects attacks (Group 3)
- **platform/** — guard checks, request understanding and interface (Group 4)

Modules exchange data in the shared JSON format described in `docs/`.

## How to run
1. Install and start [Ollama](https://ollama.com), then:
   ```
   ollama pull llama3.2:3b
   ```
2. Install the libraries:
   ```
   pip install -r requirements.txt
   ```
3. Set the allowed IP range in `config.yaml`.
4. Run:
   ```
   python main.py
   ```

# Wireless Intrusion Detection & Prevention System (WIDS/WIPS) Prototype

A Python-based Wireless Intrusion Detection and Prevention System prototype that uses a scikit-learn **Decision Tree** classifier to detect Wi-Fi **Deauthentication Flood** attacks from captured `.pcap` traffic, raise alerts via a GUI, and trigger automated MAC blocking/logging.

## Repository Structure
- `src/wids_decision_tree.py` – GUI, feature extraction, Decision Tree model, alerts & WIPS firewall action
- `src/generate_pcap.py` – Isolated lab traffic generator
- `data/attack_traffic.pcap` – Isolated lab testbed capture
- `results/` – Exported dashboard screenshot, confusion matrix, and evaluation metrics
- `poster/` – Final A1 project poster (PDF)
- `requirements.txt` – Python dependencies

## Setup & Usage
1. Create and activate a virtual environment:
   `python3 -m venv wids-env && source wids-env/bin/activate`
2. Install dependencies:
   `pip install -r requirements.txt`
3. Run the WIDS/WIPS prototype:
   `python3 src/wids_decision_tree.py`
4. Click **Analyze data/attack_traffic.pcap** in the GUI to process the capture, view model accuracy and attack timeline, and trigger automated WIPS firewall rules.

## Ethical Compliance & Testbed Containment
All wireless traffic capture, packet generation, and deauthentication flood simulations were strictly confined to an isolated, authorized local lab testbed on Kali Linux. No external, public, or unauthorized networks or devices were targeted or monitored.

## AI Assistant Usage Statement
AI coding assistants were used to assist with code structuring, debugging file paths, documentation formatting, and reviewing evaluation metrics. All machine learning pipeline logic, feature selection, and testing were verified and understood by the author.

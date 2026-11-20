# Detecting Rogue Access Points in IEEE 802.11 Networks Using Machine Learning

A research and experimentation project for identifying potentially rogue or impersonating Wi-Fi access points from captured IEEE 802.11 beacon and probe-response frames. The pipeline combines wireless packet capture, 802.11 information-element feature extraction, preprocessing, and supervised machine learning.

> **Use responsibly:** capture only networks and traffic for which you have explicit authorization. Monitor-mode capture may require elevated privileges and can interrupt the host's network connection.

## Project workflow

1. **Capture** wireless traffic on the selected SSID and channel with `capture_ap.py`.
2. **Extract features** from filtered beacon/probe-response PCAP files with `build_training_row.py`.
3. **Prepare the data** in `ML_and_preprocessing.ipynb`.
4. **Train and compare** a decision tree and random forest using nested, stratified cross-validation.

The extracted features include Extended Capabilities bytes, information-element tag sequences, WPS tag length, serial-number consistency, and whether beacon/probe-response tag patterns match.

## Repository contents

| File | Description |
| --- | --- |
| `capture_ap.py` | Scans Wi-Fi channels, captures traffic, and filters frames for a selected SSID. |
| `build_training_row.py` | Converts one filtered PCAP into one labeled CSV row. |
| `ML_and_preprocessing.ipynb` | Cleans, transforms, visualizes, and evaluates the machine-learning data. |
| `dataset_before.csv` | Raw feature dataset before notebook preprocessing. |
| `dataset_after.csv` | Processed feature dataset used for model training. |

Labels use `0` for a legitimate/known access point and `1` for a rogue access point.

## Requirements

- Linux with a compatible Wi-Fi adapter supporting monitor mode
- Python 3.9 or newer
- Root privileges for wireless capture
- `tshark`, `capinfos`, `iw`, and `airmon-ng`
- Python packages: `scapy`, `pandas`, `numpy`, `scikit-learn`, `matplotlib`, and `seaborn`
- Jupyter Notebook or JupyterLab for the notebook

Install the system tools on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install tshark aircrack-ng iw
```

Install Python dependencies:

```bash
python3 -m pip install scapy pandas numpy scikit-learn matplotlib seaborn jupyter
```

## Capture wireless data

Run the capture program as root:

```bash
sudo python3 capture_ap.py
```

The program will:

- select a wireless interface and enable monitor mode;
- scan supported 2.4 GHz and 5 GHz channels;
- let you choose an observed SSID or enter one manually;
- capture full traffic for each channel where the SSID is found; and
- write full PCAP files plus SSID-filtered beacon/probe-response PCAP files to `captures/`.

The default capture duration is 10 seconds per discovered channel. Adjust `CAPTURE_DURATION_SEC` or `DISCOVERY_SECONDS_PER_CHANNEL` in `capture_ap.py` if needed.

## Build a labeled dataset row

For a legitimate access point, use label `0`; for a rogue access point, use label `1`:

```bash
python3 build_training_row.py captures/capture_<SSID>_ch6_<timestamp>.pcap 0
python3 build_training_row.py captures/capture_<SSID>_ch6_<timestamp>.pcap 1
```

If the label is omitted, the script prompts for it:

```bash
python3 build_training_row.py path/to/filtered_capture.pcap
```

The script appends or replaces the matching source file in `dataset_raw.csv`.

## Run the machine-learning notebook

Open the notebook with Jupyter:

```bash
jupyter notebook ML_and_preprocessing.ipynb
```

The notebook expects the raw dataset to be selected when prompted. It then:

- preserves hexadecimal values as text and repairs common spreadsheet formatting damage;
- expands Extended Capabilities into numeric byte features;
- derives features from repeated information-element tag sequences;
- fills missing values, removes duplicates and all-zero columns;
- writes a processed dataset; and
- evaluates a decision tree and random forest with stratified, nested cross-validation.

When using the checked-in datasets, `dataset_before.csv` corresponds to the raw feature format and `dataset_after.csv` to the processed format.

## Example results

The checked-in experiment contains 72 samples: 29 labeled `0` and 43 labeled `1`. On the reported nested cross-validation evaluation:

| Model | Accuracy | Balanced accuracy | Macro F1 |
| --- | ---: | ---: | ---: |
| Decision tree | 0.903 | 0.913 | 0.901 |
| Random forest | 0.931 | 0.942 | 0.929 |

The results are dataset-specific and should not be treated as a general accuracy guarantee. Collect additional captures across access-point models, channels, environments, and attack scenarios before drawing operational conclusions.

## Limitations

- Detection quality depends on the diversity and correctness of the labeled captures.
- A small dataset can produce unstable estimates and overstate generalization.
- Some wireless adapters, virtual machines, or drivers do not expose raw 802.11 frames.
- SSIDs, WPS information, and vendor-specific fields may be absent or changed by device firmware.
- The tooling is intended for analysis and detection; it does not automatically block or deauthenticate access points.

## License

No license is currently specified for this repository. Add a license before redistributing the project.
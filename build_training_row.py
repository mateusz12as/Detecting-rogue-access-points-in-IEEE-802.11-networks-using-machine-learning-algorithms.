"""
build_training_row.py
=====================
Z jednego pliku .pcap (juz przefiltrowanego po jednym SSID, tylko beacon
i probe response) robi JEDEN wiersz i dopisuje go do pliku CSV:

  dataset_raw.csv    - dane PRZED obrobka (czytelne: hex, listy tagow)

Uzycie:
  python build_training_row.py plik.pcap 0      (0 = legalny AP)
  python build_training_row.py plik.pcap 1      (1 = rogue AP)
  python build_training_row.py plik.pcap        (program zapyta o etykiete)
"""

import csv
import os
import sys
from collections import Counter

from scapy.all import rdpcap, Dot11Beacon, Dot11ProbeResp

RAW_CSV = "dataset_raw.csv"

# ---------------------------------------------------------------------------
# Kolumny
# ---------------------------------------------------------------------------

RAW_COLUMNS = [
    "source_file",
    "n_beacon",
    "n_probe_resp",
    "extcap_raw",
    "extcap_same",
    "tags_beacon",
    "tags_beacon_same",
    "tags_probe",
    "tags_probe_same",
    "serial_number",
    "serial_same",
    "wps_tag_length",
    "wps_tag_length_same",
    "label",
]


# ---------------------------------------------------------------------------
# Czytanie ramek
# ---------------------------------------------------------------------------

def read_tags(frame):
    """Zwraca liste (numer_tagu, bajty) dla ramki, w kolejnosci z ramki."""
    # surowe bajty od pierwszego tagu (SSID) do konca ramki
    if frame.haslayer(Dot11Beacon):
        raw = frame[Dot11Beacon].payload.original
    else:
        raw = frame[Dot11ProbeResp].payload.original

    tags = []
    pos = 0
    while pos + 2 <= len(raw):
        tag_id = raw[pos]
        length = raw[pos + 1]
        if pos + 2 + length > len(raw):
            break
        data = raw[pos + 2: pos + 2 + length]
        tags.append((tag_id, data))
        pos = pos + 2 + length
    return tags


def find_tag(tags, tag_id):
    """Zwraca bajty pierwszego tagu o danym numerze albo None."""
    for number, data in tags:
        if number == tag_id:
            return data
    return None


def read_wps_serial(data):
    """data = zawartosc WPS (po OUI i typie). Szuka atrybutu 0x1042 (Serial Number)."""
    pos = 0
    while pos + 4 <= len(data):
        attr = int.from_bytes(data[pos:pos + 2], "big")
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        value = data[pos + 4: pos + 4 + length]
        if attr == 0x1042:
            return value.decode("utf-8", errors="replace")
        pos = pos + 4 + length
    return ""


def find_serial(tags):
    """Serial z Vendor Specific (tag 221) Microsoft WPS (OUI 00:50:f2, typ 4)."""
    for number, data in tags:
        if number == 221 and data[:4] == bytes([0x00, 0x50, 0xF2, 0x04]):
            serial = read_wps_serial(data[4:])
            if serial != "":
                return serial
    return ""


def find_wps_length(tags):
    """Dlugosc (Tag length, w bajtach) tagu Vendor Specific Microsoft WPS. Brak = ''."""
    for number, data in tags:
        if number == 221 and data[:4] == bytes([0x00, 0x50, 0xF2, 0x04]):
            return len(data)
    return ""


def tag_part_hex(tags, tag_id, start, end):
    """Wycina bajty [start:end] z tagu i zwraca jako hex. Brak tagu = ''."""
    data = find_tag(tags, tag_id)
    if data is None or len(data) < end:
        return ""
    return data[start:end].hex()


# ---------------------------------------------------------------------------
# Male funkcje pomocnicze
# ---------------------------------------------------------------------------

def most_common(values):
    """Najczesciej wystepujaca wartosc z listy (albo '' gdy lista pusta)."""
    if len(values) == 0:
        return ""
    return Counter(values).most_common(1)[0][0]


def all_same(values):
    """1 jesli wszystkie wartosci sa takie same i niepuste, w przeciwnym razie 0."""
    if len(values) == 0:
        return 0
    if len(set(values)) != 1:
        return 0
    if values[0] == "" or values[0] == ():
        return 0
    return 1


def tags_to_text(tag_tuple):
    """(0, 1, 3, 221) -> '0,1,3,221'"""
    if tag_tuple == "":
        return ""
    return ",".join(str(t) for t in tag_tuple)


# ---------------------------------------------------------------------------
# Budowa wiersza
# ---------------------------------------------------------------------------

def build_raw_row(pcap_path, label):
    """Czyta pcap i zwraca slownik z kolumnami RAW_COLUMNS."""
    beacons = []   # lista ramek, kazda ramka = lista tagow
    probes = []
    for frame in rdpcap(pcap_path):
        if frame.haslayer(Dot11Beacon):
            beacons.append(read_tags(frame))
        elif frame.haslayer(Dot11ProbeResp):
            probes.append(read_tags(frame))

    if len(beacons) + len(probes) == 0:
        print("BLAD: w pliku nie ma ramek beacon ani probe response.")
        sys.exit(1)

    all_frames = beacons + probes

    # Extended Capabilities (tag 127) - beacon i probe response razem
    extcaps = [tag_part_hex(f, 127, 0, len(find_tag(f, 127) or b"")) for f in all_frames]

    # Listy tagow - osobno dla beacon i probe response
    tag_lists_beacon = [tuple(number for number, data in f) for f in beacons]
    tag_lists_probe = [tuple(number for number, data in f) for f in probes]

    # Serial - tylko z probe response
    serials = [find_serial(f) for f in probes]
    serial_number = ""
    for s in serials:
        if s != "":
            serial_number = s
            break

    # Dlugosc tagu WPS - tylko z probe response (bierzemy najczestsza niepusta)
    wps_lengths = [find_wps_length(f) for f in probes]
    wps_found = [n for n in wps_lengths if n != ""]

    row = {}
    row["source_file"] = os.path.basename(pcap_path)
    row["n_beacon"] = len(beacons)
    row["n_probe_resp"] = len(probes)
    row["extcap_raw"] = most_common(extcaps)
    row["extcap_same"] = all_same(extcaps)
    row["tags_beacon"] = tags_to_text(most_common(tag_lists_beacon))
    row["tags_beacon_same"] = all_same(tag_lists_beacon)
    row["tags_probe"] = tags_to_text(most_common(tag_lists_probe))
    row["tags_probe_same"] = all_same(tag_lists_probe)
    row["serial_number"] = serial_number
    row["serial_same"] = all_same(serials)
    row["wps_tag_length"] = most_common(wps_found)
    row["wps_tag_length_same"] = all_same(wps_lengths)
    row["label"] = label
    return row


# ---------------------------------------------------------------------------
# Zapis do CSV
# ---------------------------------------------------------------------------

def save_row(csv_path, columns, row):
    """Dopisuje wiersz do CSV. Jesli ten source_file juz jest, zastepuje stary wiersz.
    Zwraca True gdy zastapiono stary wiersz."""
    old_rows = []
    replaced = False

    if os.path.exists(csv_path):
        with open(csv_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != columns:
                print("BLAD: plik " + csv_path + " ma inne kolumny (stary format).")
                print("Zmien mu nazwe albo usun go i uruchom program jeszcze raz.")
                sys.exit(1)
            for old in reader:
                if old["source_file"] == row["source_file"]:
                    replaced = True
                else:
                    old_rows.append(old)

    old_rows.append(row)

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(old_rows)
    return replaced


# ---------------------------------------------------------------------------
# Program glowny
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return

    pcap_path = sys.argv[1]
    if not os.path.exists(pcap_path):
        print("BLAD: nie ma pliku " + pcap_path)
        sys.exit(1)

    if len(sys.argv) >= 3:
        label = int(sys.argv[2])
    else:
        answer = input("Czy to przechwycenie pochodzi od ROGUE AP? [t/n]: ")
        if answer.strip().lower() == "t":
            label = 1
        else:
            label = 0

    raw = build_raw_row(pcap_path, label)
    replaced_raw = save_row(RAW_CSV, RAW_COLUMNS, raw)

    print("Plik: " + raw["source_file"] + "  etykieta: " + str(label))
    print("  beacon: " + str(raw["n_beacon"]) + ", probe response: " + str(raw["n_probe_resp"]))
    print("  extcap: " + raw["extcap_raw"] + " (same=" + str(raw["extcap_same"]) + ")")
    print("  tagi beacon (same=" + str(raw["tags_beacon_same"]) + "): " + raw["tags_beacon"])
    print("  tagi probe  (same=" + str(raw["tags_probe_same"]) + "): " + raw["tags_probe"])
    if raw["serial_number"] == "":
        print("  serial: null (brak WPS w probe response), same=" + str(raw["serial_same"]))
    else:
        print("  serial: " + raw["serial_number"] + " (same=" + str(raw["serial_same"]) + ")")
    if raw["wps_tag_length"] == "":
        print("  dlugosc tagu WPS: null (brak WPS w probe response)")
    else:
        print("  dlugosc tagu WPS: " + str(raw["wps_tag_length"]) + " bajtow (same=" + str(raw["wps_tag_length_same"]) + ")")
    if replaced_raw:
        print("UWAGA: ten plik byl juz w datasecie - stary wiersz zostal zastapiony.")
    print("Dopisano do: " + RAW_CSV)


if __name__ == "__main__":
    main()

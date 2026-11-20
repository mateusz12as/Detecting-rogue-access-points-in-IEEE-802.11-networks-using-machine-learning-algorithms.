#!/usr/bin/env python3
"""
capture_ap.py

Program do:
1. Włączenia trybu monitor na wybranym interfejsie WiFi (airmon-ng).
2. Zeskanowania wszystkich kanałów i pokazania listy dostępnych SSID,
   żeby użytkownik mógł wybrać badaną sieć z listy (albo podać ręcznie).
3. Przechwycenia ruchu 802.11 przez CAPTURE_DURATION_SEC sekund na kanale
   (kanałach), na których dana sieć została znaleziona.
4. Sprawdzenia POZOSTAŁYCH kanałów pod kątem tego samego SSID - jeśli ten sam
   SSID nadaje też gdzie indziej (możliwy rogue AP / evil twin), robi tam
   osobne pełne przechwytywanie.
5. Dla każdego sprawdzonego kanału zapisania dwóch plików:
   - capture_full_ch<N>_<timestamp>.pcap   -> cały ruch na tym kanale
   - capture_<SSID>_ch<N>_<timestamp>.pcap -> tylko beacon/probe response tej sieci

Wymagania:
    sudo apt install tshark aircrack-ng iw
    pip install scapy --break-system-packages

Uruchomienie (wymaga roota / uprawnień do trybu monitor):
    sudo python3 capture_ap.py

"""

import subprocess
import sys
import os
import shutil
import tempfile
from datetime import datetime

from scapy.all import rdpcap, wrpcap, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt

# ---------------------------------------------------------------------------
# Konfiguracja
# ---------------------------------------------------------------------------

CAPTURE_DURATION_SEC = 10
DISCOVERY_SECONDS_PER_CHANNEL = 1
OUTPUT_DIR = "captures"

# Mapowanie standardowych numerów kanałów WiFi na częstotliwości (MHz).
CHANNEL_TO_FREQ = {
    1: 2412, 2: 2417, 3: 2422, 4: 2427, 5: 2432, 6: 2437, 7: 2442,
    8: 2447, 9: 2452, 10: 2457, 11: 2462, 12: 2467, 13: 2472, 14: 2484,
    36: 5180, 40: 5200, 44: 5220, 48: 5240,
    52: 5260, 56: 5280, 60: 5300, 64: 5320,
    100: 5500, 104: 5520, 108: 5540, 112: 5560,
    116: 5580, 120: 5600, 124: 5620, 128: 5640,
    132: 5660, 136: 5680, 140: 5700, 144: 5720,
    149: 5745, 153: 5765, 157: 5785, 161: 5805, 165: 5825,
}
FREQ_TO_CHANNEL = {freq: ch for ch, freq in CHANNEL_TO_FREQ.items()}


# ---------------------------------------------------------------------------
# Uprawnienia plików/folderów
# ---------------------------------------------------------------------------

def chmod_777(path):
    """Ustawia chmod 777 na pliku/folderze. Nie przerywa programu, jeśli się nie uda."""
    try:
        os.chmod(path, 0o777)
    except OSError as e:
        print(f"[UWAGA] Nie udało się ustawić chmod 777 dla {path}: {e}")


# ---------------------------------------------------------------------------
# Sprawdzanie środowiska
# ---------------------------------------------------------------------------

def check_root():
    if os.geteuid() != 0:
        print("[BŁĄD] Ten skrypt wymaga uprawnień roota (tryb monitor, przechwytywanie ramek).")
        print("Uruchom ponownie z: sudo python3 capture_ap.py")
        sys.exit(1)


def check_dependencies():
    required = ["tshark", "iw", "airmon-ng", "capinfos"]
    missing = [tool for tool in required if shutil.which(tool) is None]
    if missing:
        print(f"[BŁĄD] Brakuje wymaganych narzędzi: {', '.join(missing)}")
        print("Zainstaluj je poleceniem: sudo apt install tshark aircrack-ng iw")
        sys.exit(1)


def list_wireless_interfaces():
    """Zwraca listę interfejsów bezprzewodowych widocznych przez `iw dev`."""
    result = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    interfaces = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("Interface"):
            interfaces.append(line.split()[1])
    return interfaces


def choose_interface():
    interfaces = list_wireless_interfaces()
    if not interfaces:
        print("[BŁĄD] Nie znaleziono żadnego interfejsu bezprzewodowego (iw dev).")
        sys.exit(1)

    if len(interfaces) == 1:
        print(f"[INFO] Wykryto interfejs: {interfaces[0]}")
        return interfaces[0]

    print("Wykryto kilka interfejsów bezprzewodowych:")
    for idx, iface in enumerate(interfaces, start=1):
        print(f"  {idx}. {iface}")
    while True:
        choice = input("Wybierz numer interfejsu do użycia: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(interfaces):
            return interfaces[int(choice) - 1]
        print("Nieprawidłowy wybór, spróbuj ponownie.")


# ---------------------------------------------------------------------------
# Tryb monitor (airmon-ng)
# ---------------------------------------------------------------------------

def enable_monitor_mode(iface):
    """
    Włącza tryb monitor: airmon-ng check kill + airmon-ng start <iface>.
    `check kill` ubija procesy (NetworkManager, wpa_supplicant itd.), które
    w tle resetują kartę z powrotem do trybu managed. Zwraca nazwę
    interfejsu monitorującego (zwykle <iface>mon).
    """
    print("[INFO] Zatrzymuję procesy kolidujące z trybem monitor (airmon-ng check kill)...")
    subprocess.run(["airmon-ng", "check", "kill"], check=True)

    print(f"[INFO] Włączam tryb monitor na {iface} (airmon-ng start)...")
    result = subprocess.run(["airmon-ng", "start", iface], capture_output=True, text=True)
    print(result.stdout)

    monitor_iface = find_monitor_interface_name(iface, result.stdout)
    if monitor_iface is None:
        print("[BŁĄD] Nie udało się ustalić nazwy interfejsu w trybie monitor.")
        print("       Sprawdź ręcznie wynik `iw dev` i podaj poprawną nazwę.")
        sys.exit(1)

    info = subprocess.run(["iw", monitor_iface, "info"], capture_output=True, text=True)
    if "type monitor" not in info.stdout:
        print(f"[BŁĄD] Interfejs {monitor_iface} nie jest w trybie monitor.")
        print(info.stdout)
        sys.exit(1)

    print(f"[OK] Interfejs {monitor_iface} jest w trybie monitor.")
    return monitor_iface


def find_monitor_interface_name(original_iface, airmon_output):
    """Ustala nazwę interfejsu monitorującego stworzonego przez airmon-ng."""
    for line in airmon_output.splitlines():
        if "monitor mode vif enabled" in line and "on [" in line:
            candidate = line.split("on [")[-1].split("]")[-1].strip(")")
            if candidate:
                return candidate.strip()

    guess = f"{original_iface}mon"
    if guess in list_wireless_interfaces():
        return guess
    return None


def disable_monitor_mode(monitor_iface):
    """Wyłącza tryb monitor (airmon-ng stop) i przywraca NetworkManager."""
    print(f"[INFO] Wyłączam tryb monitor na {monitor_iface} (airmon-ng stop)...")
    subprocess.run(["airmon-ng", "stop", monitor_iface], capture_output=True, text=True)

    print("[INFO] Przywracam NetworkManager...")
    subprocess.run(["systemctl", "restart", "NetworkManager"], capture_output=True, text=True)


def set_frequency(iface, freq_mhz):
    """Ustawia częstotliwość nasłuchu: sudo iw dev <iface> set freq <freq_mhz>."""
    print(f"[INFO] Ustawiam częstotliwość {freq_mhz} MHz na {iface}...")
    result = subprocess.run(
        ["iw", "dev", iface, "set", "freq", str(freq_mhz)],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"[BŁĄD] Nie udało się ustawić częstotliwości: {result.stderr.strip()}")
        sys.exit(1)
    print(f"[OK] Interfejs {iface} nasłuchuje na {freq_mhz} MHz.")


# ---------------------------------------------------------------------------
# Przechwytywanie ruchu (tshark)
# ---------------------------------------------------------------------------

def capture_traffic(iface, duration_sec, output_file):
    """Przechwytuje ruch 802.11 przez duration_sec sekund i zapisuje do pcap."""
    print(f"[INFO] Rozpoczynam przechwytywanie ruchu na {iface} przez {duration_sec}s...")
    print(f"       Plik wyjściowy: {output_file}")

    cmd = ["tshark", "-i", iface, "-a", f"duration:{duration_sec}", "-w", output_file]

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[BŁĄD] tshark zakończył się błędem: {e}")
        sys.exit(1)

    print(f"[OK] Przechwytywanie zakończone. Zapisano do {output_file}")
    verify_capture_is_wireless(output_file)


def capture_traffic_quiet(iface, duration_sec, output_file):
    """Cicha wersja capture_traffic, używana do skanowania kanałów."""
    cmd = ["tshark", "-i", iface, "-a", f"duration:{duration_sec}", "-w", output_file]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def verify_capture_is_wireless(pcap_file):
    """
    Sprawdza przez `capinfos -L`, czy plik zawiera surowe ramki 802.11,
    a nie zwykły Ethernet (typowe przy VM albo błędnie wybranym interfejsie).
    """
    result = subprocess.run(["capinfos", "-L", pcap_file], capture_output=True, text=True)
    output = (result.stdout + result.stderr).lower()

    if "802.11" in output:
        print("[OK] Weryfikacja: plik zawiera surowe ramki 802.11 (radio).")
        return

    print("\n[UWAGA] ⚠ Przechwycony plik NIE wygląda na surowy ruch 802.11!")
    print("        Sprawdź ręcznie: systemd-detect-virt, iw list, tshark -D\n")


# ---------------------------------------------------------------------------
# Parsowanie ramek / SSID
# ---------------------------------------------------------------------------

def get_ssid_from_frame(pkt):
    """Wyciąga SSID z ramki 802.11 (IE ID=0). Zwraca None, jeśli ukryty/pusty."""
    elt = pkt.getlayer(Dot11Elt)
    while isinstance(elt, Dot11Elt):
        if elt.ID == 0:
            try:
                ssid = elt.info.decode("utf-8", errors="ignore")
            except Exception:
                ssid = ""
            return ssid if ssid else None
        elt = elt.payload.getlayer(Dot11Elt)
    return None


def collect_ssids_in_capture(pcap_file):
    """Zwraca zbiór wszystkich (niepustych) SSID widocznych w danym pliku pcap."""
    ssids = set()
    try:
        packets = rdpcap(pcap_file)
    except Exception:
        return ssids

    for pkt in packets:
        if not pkt.haslayer(Dot11):
            continue
        if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
            continue
        ssid = get_ssid_from_frame(pkt)
        if ssid:
            ssids.add(ssid)
    return ssids


def quick_check_ssid_present(pcap_file, target_ssid):
    """Sprawdza, czy w pliku pcap jest choć jedna ramka beacon/probe resp z danym SSID."""
    return target_ssid in collect_ssids_in_capture(pcap_file)


def filter_beacon_proberesp_by_ssid(input_file, output_file, target_ssid):
    """Filtruje plik pcap do samych ramek beacon/probe response o danym SSID."""
    print(f"[INFO] Wczytuję {input_file} do filtrowania...")
    packets = rdpcap(input_file)

    matched = []
    for pkt in packets:
        if not pkt.haslayer(Dot11):
            continue
        if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
            continue
        if get_ssid_from_frame(pkt) == target_ssid:
            matched.append(pkt)

    if not matched:
        print(f"[UWAGA] Nie znaleziono żadnych ramek beacon/probe response dla SSID='{target_ssid}'.")
    else:
        wrpcap(output_file, matched)
        chmod_777(output_file)
        print(f"[OK] Zapisano {len(matched)} ramek do {output_file}")

    return len(matched)


# ---------------------------------------------------------------------------
# Skanowanie kanałów
# ---------------------------------------------------------------------------

def discover_ssids_all_channels(monitor_iface, seconds_per_channel=DISCOVERY_SECONDS_PER_CHANNEL):
    """
    Przechodzi po wszystkich znanych kanałach i zbiera WSZYSTKIE widoczne SSID
    wraz z kanałami, na których się pojawiły. Zwraca dict: ssid -> set(kanały).
    """
    print(f"\n[INFO] Skanuję wszystkie kanały w poszukiwaniu dostępnych sieci "
          f"({seconds_per_channel}s na kanał, to może chwilę potrwać)...\n")

    discovered = {}
    channels_sorted = sorted(CHANNEL_TO_FREQ.items(), key=lambda item: item[0])

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_file = os.path.join(tmp_dir, "scan.pcap")

        for channel, freq in channels_sorted:
            print(f"  -> kanał {channel} ({freq} MHz)...", end=" ", flush=True)

            set_result = subprocess.run(
                ["iw", "dev", monitor_iface, "set", "freq", str(freq)],
                capture_output=True, text=True
            )
            if set_result.returncode != 0:
                print("pominięto (nieobsługiwana częstotliwość)")
                continue

            if os.path.exists(tmp_file):
                os.remove(tmp_file)

            try:
                capture_traffic_quiet(monitor_iface, seconds_per_channel, tmp_file)
            except subprocess.CalledProcessError:
                print("błąd przechwytywania, pomijam")
                continue

            ssids_here = collect_ssids_in_capture(tmp_file)
            print(", ".join(sorted(ssids_here)) if ssids_here else "brak")

            for ssid in ssids_here:
                discovered.setdefault(ssid, set()).add(channel)

    return discovered


def find_all_channels_for_ssid(monitor_iface, target_ssid, seconds_per_channel=1, skip_channels=None):
    """
    Sprawdza WSZYSTKIE znane kanały (poza `skip_channels`) pod kątem obecności
    danego SSID i zwraca zbiór wszystkich kanałów, na których go znaleziono
    (nie przerywa na pierwszym trafieniu - to jest kluczowe do wykrycia
    tej samej sieci nadawanej na kilku kanałach jednocześnie).
    """
    skip_channels = skip_channels or set()
    found = set()
    channels_sorted = sorted(CHANNEL_TO_FREQ.items(), key=lambda item: item[0])

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_file = os.path.join(tmp_dir, "scan.pcap")

        for channel, freq in channels_sorted:
            if channel in skip_channels:
                continue

            print(f"  -> kanał {channel} ({freq} MHz)...", end=" ", flush=True)

            set_result = subprocess.run(
                ["iw", "dev", monitor_iface, "set", "freq", str(freq)],
                capture_output=True, text=True
            )
            if set_result.returncode != 0:
                print("pominięto (nieobsługiwana częstotliwość)")
                continue

            if os.path.exists(tmp_file):
                os.remove(tmp_file)

            try:
                capture_traffic_quiet(monitor_iface, seconds_per_channel, tmp_file)
            except subprocess.CalledProcessError:
                print("błąd przechwytywania, pomijam")
                continue

            if quick_check_ssid_present(tmp_file, target_ssid):
                print("ZNALEZIONO ✔")
                found.add(channel)
            else:
                print("brak")

    return found


def choose_ssid_from_discovery(discovered):
    """
    Pokazuje listę wykrytych SSID (z liczbą kanałów) i pozwala wybrać jeden
    numerem, albo wpisać SSID ręcznie (sieć ukryta / nieaktywna w trakcie skanu).
    Zwraca (ssid, znane_kanały) - znane_kanały to set() (może być pusty przy
    ręcznym wpisaniu SSID spoza listy).
    """
    if discovered:
        print("\nWykryte sieci:")
        items = sorted(discovered.items(), key=lambda kv: kv[0].lower())
        for idx, (ssid, channels) in enumerate(items, start=1):
            channels_str = ", ".join(str(c) for c in sorted(channels))
            print(f"  {idx}. {ssid}  (kanały: {channels_str})")
        print("  0. Wpisz SSID ręcznie (sieć ukryta / nieaktywna w trakcie skanu)")

        while True:
            choice = input("\nWybierz numer sieci: ").strip()
            if choice == "0":
                break
            if choice.isdigit() and 1 <= int(choice) <= len(items):
                ssid, channels = items[int(choice) - 1]
                return ssid, channels
            print("Nieprawidłowy wybór, spróbuj ponownie.")
    else:
        print("\n[UWAGA] Nie wykryto żadnych sieci podczas skanowania.")

    ssid = input("Podaj SSID badanej sieci ręcznie: ").strip()
    if not ssid:
        print("[BŁĄD] SSID nie może być puste.")
        sys.exit(1)
    return ssid, set()


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    check_root()
    check_dependencies()

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    chmod_777(OUTPUT_DIR)

    iface = choose_interface()

    monitor_iface = None
    results = []          # (channel_label, full_path, filtered_path, count)
    captured_channels = set()
    target_ssid = None

    try:
        monitor_iface = enable_monitor_mode(iface)

        # 1) Pokaż dostępne SSID, niech użytkownik wybierze
        discovered = discover_ssids_all_channels(monitor_iface)
        target_ssid, known_channels = choose_ssid_from_discovery(discovered)

        # 2) Jeśli wpisano ręcznie SSID spoza listy - poszukaj go na wszystkich kanałach
        if not known_channels:
            print(f"\n[INFO] Szukam kanału dla SSID '{target_ssid}' na wszystkich kanałach...")
            known_channels = find_all_channels_for_ssid(monitor_iface, target_ssid)

        if not known_channels:
            print(f"[BŁĄD] Nie znaleziono SSID '{target_ssid}' na żadnym znanym kanale.")
            print("       Sieć może być akurat wyłączona lub nadawać na nietypowej częstotliwości.")
            sys.exit(1)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # 3) Pełne przechwytywanie (CAPTURE_DURATION_SEC) na każdym znalezionym kanale
        for channel in sorted(known_channels):
            freq = CHANNEL_TO_FREQ[channel]
            print(f"\n=== Przechwytywanie na kanale {channel} ({freq} MHz) ===")
            set_frequency(monitor_iface, freq)

            full_path = os.path.join(OUTPUT_DIR, f"capture_full_ch{channel}_{timestamp}.pcap")
            filtered_path = os.path.join(OUTPUT_DIR, f"capture_{target_ssid}_ch{channel}_{timestamp}.pcap")

            capture_traffic(monitor_iface, CAPTURE_DURATION_SEC, full_path)
            chmod_777(full_path)

            count = filter_beacon_proberesp_by_ssid(full_path, filtered_path, target_ssid)

            results.append((channel, full_path, filtered_path, count))
            captured_channels.add(channel)

    finally:
        if monitor_iface:
            disable_monitor_mode(monitor_iface)

    # --- Podsumowanie ---
    print("\n--- Podsumowanie ---")
    print(f"SSID: {target_ssid}")
    print(f"Kanały, na których znaleziono tę sieć: {sorted(captured_channels)}")

    for channel, full_path, filtered_path, count in results:
        print(f"\nKanał {channel}:")
        print(f"  Pełny ruch:  {full_path}")
        if count > 0:
            print(f"  Ramki SSID:  {filtered_path} ({count} ramek)")
        else:
            print("  Ramki SSID:  BRAK (plik nie został utworzony)")


if __name__ == "__main__":
    main()

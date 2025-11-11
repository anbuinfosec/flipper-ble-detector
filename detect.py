#!/usr/bin/env python3
"""
detect.py

Detect nearby Flipper Zero devices and BLE spam attacks using Bluetooth LE scanning.
Detection patterns based on Bluetooth-LE-Spam repository.

Author: anbuinfosec
GitHub: https://github.com/anbuinfosec

License: MIT
"""
import asyncio
import logging
import argparse
from datetime import datetime, timezone
import platform
import os

from bleak import BleakScanner
from bleak.exc import BleakError
import subprocess
import time
import sys

# ANSI color codes for terminal output
class Colors:
    # Text colors
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    ORANGE = '\033[38;5;208m'
    PURPLE = '\033[38;5;135m'
    
    # Styles
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    
    # Reset
    RESET = '\033[0m'
    
    @staticmethod
    def colorize(text, color):
        return f"{color}{text}{Colors.RESET}"

# Patterns to match against the device name or local name
NAME_PATTERNS = ["flipper", "flipperzero", "flipper zero", "flipper-zero"]

# Flipper Zero UUIDs (from Wall of Flippers / Bluetooth-LE-Spam detection)
FLIPPER_SERVICE_UUIDS = {
    "00003082-0000-1000-8000-00805f9b34fb",  # Flipper Zero White
    "00003081-0000-1000-8000-00805f9b34fb",  # Flipper Zero Black
    "00003083-0000-1000-8000-00805f9b34fb",  # Flipper Zero Transparent
}

# Attack-specific patterns in names/manufacturer data
ATTACK_PATTERNS = {
    "subghz": ["subghz", "sub-ghz", "433", "315", "868", "rolling", "keeloq"],
    "nfc": ["nfc", "rfid", "mifare", "ntag", "iso14443", "iso15693"],
    "infrared": ["infrared", "ir", "remote", "tv", "ac"],
    "ibutton": ["ibutton", "dallas", "1-wire"],
    "badusb": ["badusb", "ducky", "payload", "inject"],
    "uart": ["uart", "serial", "gpio"],
    "bt-spam": ["spam", "ble-spam", "android", "ios-popup"]
}

# Known legitimate manufacturer IDs to help filter false positives
BLE_SPAM_MANUFACTURERS = [0x004C, 0x00E0, 0x0006, 0x0075]  # Apple, Google, Microsoft, Samsung

# Known attack service UUIDs
BLE_SPAM_SERVICE_UUIDS = [
    "0000fe2c-0000-1000-8000-00805f9b34fb",  # Google Fast Pair spam
    "0000fd3d-0000-1000-8000-00805f9b34fb",  # Google Nearby Share
]

# Apple Continuity spam patterns (manufacturer ID 0x004C / 76)
APPLE_SPAM_PATTERNS = {
    "0f05c0": "continuity_action_modal",      # Action modal popup
    "0f0540": "continuity_action_modal_variant",
    "000010": "continuity_ios17_crash",        # iOS 17 crash exploit
    "071905": "continuity_airtag",             # Fake AirTag
    "071907": "continuity_new_device",         # "Setup New Device"
    "071901": "continuity_not_your_device",    # "Not Your Device"
    "07190f": "continuity_apple_tv",
    "071913": "continuity_apple_watch",
}

# Microsoft Swift Pair spam pattern (manufacturer ID 0x0006 / 6)
MICROSOFT_SPAM_PREFIX = "030080"

# Samsung Easy Setup patterns (manufacturer ID 0x0075 / 117)
SAMSUNG_SPAM_PATTERNS = {
    "42098102141503210109": "samsung_buds",    # Galaxy Buds spam
    "010002000101ff000043": "samsung_watch",   # Galaxy Watch spam
}

# Lovespouse spam patterns (manufacturer ID 0x00FF / 255)
LOVESPOUSE_PATTERNS = {
    "ffff006db643ce97fe427c": "lovespouse_lock",
    "6db643ce97fe427c": "lovespouse_lock_variant",
}

# Optional known service UUIDs that Flipper apps sometimes use (example: Nordic UART)
KNOWN_UUIDS = {
    # Nordic UART Service (often used by projects for BLE serial)
    "6e400001-b5a3-f393-e0a9-e50e24dcca9e",
}

# HID service UUID (Human Interface Device over GATT)
HID_UUID = "00001812-0000-1000-8000-00805f9b34fb"

# Common BLE service UUIDs to consider 'known' (add as needed)
COMMON_UUIDS = set(KNOWN_UUIDS) | {HID_UUID} | set(BLE_SPAM_SERVICE_UUIDS) | FLIPPER_SERVICE_UUIDS


def print_banner():
    """Display the tool banner with author info."""
    banner = f"""
{Colors.BOLD}{Colors.CYAN}╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║  {Colors.RED}  ███████╗██╗     ██╗██████╗ ██████╗ ███████╗██████╗        {Colors.CYAN}║
║  {Colors.RED}  ██╔════╝██║     ██║██╔══██╗██╔══██╗██╔════╝██╔══██╗       {Colors.CYAN}║
║  {Colors.RED}  █████╗  ██║     ██║██████╔╝██████╔╝█████╗  ██████╔╝       {Colors.CYAN}║
║  {Colors.RED}  ██╔══╝  ██║     ██║██╔═══╝ ██╔═══╝ ██╔══╝  ██╔══██╗       {Colors.CYAN}║
║  {Colors.RED}  ██║     ███████╗██║██║     ██║     ███████╗██║  ██║       {Colors.CYAN}║
║  {Colors.RED}  ╚═╝     ╚══════╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝       {Colors.CYAN}║
║                                                              ║
║          {Colors.YELLOW}BLE Spam & Flipper Zero Detector v1.0{Colors.CYAN}               ║
║                                                              ║
║    {Colors.GREEN}Author: {Colors.WHITE}anbuinfosec{Colors.CYAN}                                       ║
║    {Colors.GREEN}GitHub: {Colors.WHITE}github.com/anbuinfosec{Colors.CYAN}                           ║
║    {Colors.GREEN}License: {Colors.WHITE}MIT{Colors.CYAN}                                             ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝{Colors.RESET}
"""
    print(banner)


def analyze_advertisement(device, advertisement_data):
    """
    Analyze BLE advertisement for signs of Flipper Zero or BLE spam attacks.
    Uses detection patterns from Bluetooth-LE-Spam repository.
    Returns a list of tags indicating detected attacks.
    """
    tags = []
    name = (advertisement_data.local_name or device.name or "").lower()
    
    # 1. Check for Flipper Zero by name
    for pattern in NAME_PATTERNS:
        if pattern in name:
            tags.append("flipper-name")
            break
    
    # 2. Check for Flipper Zero by service UUIDs (most reliable method)
    if advertisement_data.service_uuids:
        for uuid in advertisement_data.service_uuids:
            uuid_lower = uuid.lower()
            if uuid_lower in FLIPPER_SERVICE_UUIDS:
                tags.append("flipper-uuid")
                break
    
    # 3. Check manufacturer-specific data for BLE spam attacks
    if advertisement_data.manufacturer_data:
        for mfg_id, data in advertisement_data.manufacturer_data.items():
            # Convert manufacturer data to hex string
            data_hex = data.hex().lower() if isinstance(data, bytes) else str(data).lower()
            
            # Apple Continuity spam (mfg ID 76 / 0x004C)
            if mfg_id == 76 or mfg_id == 0x004C:
                for pattern, attack_type in APPLE_SPAM_PATTERNS.items():
                    if data_hex.startswith(pattern):
                        tags.append(f"apple-{attack_type}")
                        tags.append("apple-ble-spam")
                        break
            
            # Microsoft Swift Pair spam (mfg ID 6 / 0x0006)
            elif mfg_id == 6 or mfg_id == 0x0006:
                if data_hex.startswith(MICROSOFT_SPAM_PREFIX):
                    tags.append("microsoft-swift-pair-spam")
                    tags.append("microsoft-ble-spam")
            
            # Samsung Easy Setup spam (mfg ID 117 / 0x0075)
            elif mfg_id == 117 or mfg_id == 0x0075:
                for pattern, attack_type in SAMSUNG_SPAM_PATTERNS.items():
                    if pattern in data_hex:
                        tags.append(f"samsung-{attack_type}")
                        tags.append("samsung-ble-spam")
                        break
            
            # Lovespouse spam (mfg ID 255 / 0x00FF)
            elif mfg_id == 255 or mfg_id == 0x00FF:
                for pattern, attack_type in LOVESPOUSE_PATTERNS.items():
                    if pattern in data_hex:
                        tags.append(f"lovespouse-{attack_type}")
                        tags.append("bt-spam-attack")
                        break
            
            # Check for attack patterns in manufacturer data (fallback heuristic)
            if data:
                try:
                    mfg_text = bytes(data).decode(errors="ignore").lower()
                    for attack_type, patterns in ATTACK_PATTERNS.items():
                        for pattern in patterns:
                            if pattern in mfg_text:
                                tags.append(f"{attack_type}-attack")
                                break
                except Exception:
                    pass
    
    # 4. Check service UUIDs for known spam attacks
    if advertisement_data.service_uuids:
        for uuid in advertisement_data.service_uuids:
            uuid_lower = uuid.lower()
            
            # Google Fast Pair spam
            if uuid_lower == "0000fe2c-0000-1000-8000-00805f9b34fb":
                tags.append("google-fastpair-spam")
                tags.append("google-ble-spam")
            
            # Nordic UART (common for BadUSB/custom payloads)
            elif uuid_lower == "6e400001-b5a3-f393-e0a9-e50e24dcca9e":
                tags.append("flipper-uuid")  # Nordic UART is common Flipper pattern
                tags.append("uart-attack")
            
            # HID Service (BadUSB attacks)
            elif uuid_lower == "00001812-0000-1000-8000-00805f9b34fb":
                tags.append("hid")
                tags.append("badusb-attack")
            
            # Mark unknown UUIDs
            elif uuid_lower not in COMMON_UUIDS:
                tags.append("unknown-uuid")
    
    # 5. Check name patterns for specific attacks (secondary method)
    for attack_type, patterns in ATTACK_PATTERNS.items():
        for pattern in patterns:
            if pattern in name:
                tags.append(f"{attack_type}-attack")
                break
    
    return list(set(tags))  # Remove duplicates



class FlipperDetector:
    def __init__(self, monitor=False, logfile=None):
        self.monitor = monitor
        self.logfile = logfile
        self.seen_devices = {}  # address -> device info dict
        self.addr_history = {}  # addr -> list of timestamps
        self.name_map = {}  # name -> set(addresses)
        self.attack_count = {}  # address -> list of attack types
        self.notify = False
        self.sound = False
        self.honeypot = False

        # configure logging
        logging.basicConfig(level=logging.WARNING, format="%(message)s")
        if logfile:
            fh = logging.FileHandler(logfile)
            fh.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
            logging.getLogger().addHandler(fh)

    def set_options(self, notify=False, sound=False, honeypot=False):
        self.notify = notify
        self.sound = sound
        self.honeypot = honeypot

    def detection_callback(self, device, advertisement_data):
        addr = device.address
        now_ts = time.time()
        tags = analyze_advertisement(device, advertisement_data)

        # update history
        self.addr_history.setdefault(addr, []).append(now_ts)
        # Prioritize local_name from advertisement, then device.name, then mark as unknown
        local_name = advertisement_data.local_name or ""
        device_name = device.name or ""
        name = local_name or device_name or "<unknown>"
        
        # Track by the actual name for rotation detection
        self.name_map.setdefault(name, set()).add(addr)

        # detect rapid bursts (more than 5 adverts in 2 seconds)
        # This needs to be more aggressive - 10+ in 1 second is suspicious
        recent = [t for t in self.addr_history[addr] if now_ts - t <= 1]
        if len(recent) >= 10:
            if "rapid-burst" not in tags:
                tags.append("rapid-burst")

        # detect rotating addresses for same name
        addrs_for_name = self.name_map.get(name, set())
        # Only flag rotating addresses if it's unknown AND has many addresses (5+) - legitimate privacy rotation uses 2-3
        if len(addrs_for_name) >= 5 and name == "<unknown>":
            if "rotating-address" not in tags:
                tags.append("rotating-address")

        # Check if this is a new device
        is_new_device = addr not in self.seen_devices
        
        # Get device details
        rssi = getattr(advertisement_data, "rssi", "N/A")
        service_uuids = advertisement_data.service_uuids or []
        manufacturer_data = advertisement_data.manufacturer_data or {}
        
        # Store device info
        device_info = {
            "name": name,
            "address": addr,
            "rssi": rssi,
            "service_uuids": service_uuids,
            "manufacturer_data": manufacturer_data,
            "first_seen": self.seen_devices.get(addr, {}).get("first_seen", now_ts),
            "last_seen": now_ts,
            "tags": tags
        }
        
        # Detect new attacks (tags not seen before for this device)
        new_attacks = []
        if addr in self.seen_devices:
            old_tags = set(self.seen_devices[addr].get("tags", []))
            new_tags = set(tags) - old_tags
            new_attacks = list(new_tags)
        else:
            new_attacks = tags
        
        self.seen_devices[addr] = device_info

        # Print device discovery or attack detection
        # Only show devices with actual attacks (not behavioral heuristics on first sight)
        # Exclude rapid-burst, rotating-address, and unknown-uuid from triggering initial display
        # But DO show Flipper Zero detections prominently
        is_flipper = any(t in tags for t in ["flipper-name", "flipper-uuid", "flipper-mfg"])
        has_real_attack = any(t for t in tags if t not in ["rotating-address", "unknown-uuid", "rapid-burst"])
        
        should_display = (
            is_flipper or  # Always show Flipper Zero
            (tags and has_real_attack) or
            (name != "<unknown>" and not tags)  # Show named devices even without attacks
        )
        
        if is_new_device and should_display:
            # Special display for Flipper Zero
            if is_flipper:
                print(f"\n{Colors.colorize('🚨 [!!!] FLIPPER ZERO DETECTED !!!', Colors.BOLD + Colors.RED + Colors.UNDERLINE)}")
            else:
                print(f"\n{Colors.colorize('[!]', Colors.BOLD + Colors.GREEN)} {Colors.colorize('New Device found nearby:', Colors.BOLD)}")
            
            # Show both local_name and device.name if they differ
            if local_name and device_name and local_name != device_name:
                print(f"    {Colors.colorize('Local Name:', Colors.CYAN)} {local_name}")
                print(f"    {Colors.colorize('Device Name:', Colors.CYAN)} {device_name}")
            elif name != "<unknown>":
                print(f"    {Colors.colorize('Name:', Colors.CYAN)} {name}")
            else:
                # For unknown devices, show "Anonymous Device" instead
                print(f"    {Colors.colorize('Name:', Colors.CYAN)} {Colors.colorize('Anonymous Device (No BLE name)', Colors.YELLOW)}")
            
            print(f"    {Colors.colorize('MAC:', Colors.CYAN)} {addr}")
            if service_uuids:
                print(f"    {Colors.colorize('UUIDs:', Colors.CYAN)} {', '.join(service_uuids[:3])}")  # Show first 3
            print(f"    {Colors.colorize('RSSI:', Colors.CYAN)} {rssi} dBm")
            
            # Show manufacturer data for unknown devices (helps with debugging)
            if name == "<unknown>" and manufacturer_data:
                mfg_info = []
                for mfg_id, data in manufacturer_data.items():
                    if isinstance(data, bytes):
                        hex_data = data.hex()
                        mfg_info.append(f"ID:{mfg_id}({hex_data[:20]}{'...' if len(hex_data) > 20 else ''})")
                if mfg_info:
                    print(f"    {Colors.colorize('Mfg Data:', Colors.CYAN)} {', '.join(mfg_info)}")
            
            # Show attacks immediately for new devices
            if new_attacks:
                # Filter out behavioral-only tags if we have real attacks
                real_attacks = [a for a in new_attacks if a not in ["rotating-address", "unknown-uuid", "rapid-burst"]]
                attacks_to_show = real_attacks if real_attacks else new_attacks
                
                for i, attack in enumerate(attacks_to_show, 1):
                    attack_desc = self._get_attack_description(attack)
                    attack_color = self._get_attack_color(attack)
                    print(f"    {Colors.colorize(f'[{i}]', Colors.BOLD)} {Colors.colorize('Attack:', attack_color + Colors.BOLD)} {Colors.colorize(attack_desc, attack_color)}")
                    
                # Alert if there are attacks
                if self.notify:
                    try:
                        msg = f"New device {name} ({addr}) - {len(new_attacks)} attack(s) detected"
                        self._notify_cross_platform(msg)
                    except Exception:
                        pass
                if self.sound:
                    try:
                        self._play_sound()
                    except Exception:
                        pass
        
        elif new_attacks and not is_new_device:
            # Existing device with new attacks - only show meaningful ones
            significant_attacks = [a for a in new_attacks if a not in ["rapid-burst", "rotating-address", "unknown-uuid"]]
            
            if significant_attacks:
                # Show significant attacks
                print(f"\n{Colors.colorize('[!]', Colors.BOLD + Colors.RED)} {Colors.colorize('New Attack detected from:', Colors.BOLD + Colors.RED)} {name} ({addr})")
                for i, attack in enumerate(significant_attacks, 1):
                    attack_desc = self._get_attack_description(attack)
                    attack_color = self._get_attack_color(attack)
                    print(f"    {Colors.colorize(f'[{i}]', Colors.BOLD)} {Colors.colorize('Attack:', attack_color + Colors.BOLD)} {Colors.colorize(attack_desc, attack_color)}")
                
                # Alert
                if self.notify:
                    try:
                        msg = f"{name} ({addr}) - New attack: {', '.join(significant_attacks)}"
                        self._notify_cross_platform(msg)
                    except Exception:
                        pass
                if self.sound:
                    try:
                        self._play_sound()
                    except Exception:
                        pass

        # honeypot simulation: harmlessly log and optionally 'advertise' via logs
        if self.honeypot and is_new_device:
            print(f"    {Colors.colorize('[HONEYPOT]', Colors.MAGENTA)} Simulating honeypot response")

    def _get_attack_description(self, tag):
        """Convert tag to human-readable attack description."""
        descriptions = {
            # Flipper Zero detection
            "flipper-name": "Flipper Zero detected by device name",
            "flipper-mfg": "Flipper Zero detected by manufacturer data",
            "flipper-uuid": "Flipper Zero detected by service UUID",
            
            # HID/BadUSB attacks
            "hid": "HID (Human Interface Device) - Potential BadUSB/keyboard injection",
            "badusb-attack": "BadUSB attack detected - USB keystroke injection payload",
            
            # BLE spam attacks - Apple
            "apple-ble-spam": "Apple BLE spam - iOS popup/crash attack (Continuity abuse)",
            "apple-continuity_action_modal": "Apple Continuity Action Modal - iOS popup spam",
            "apple-continuity_action_modal_variant": "Apple Continuity variant - iOS popup attack",
            "apple-continuity_ios17_crash": "Apple iOS 17 crash exploit - Device DoS attack",
            "apple-continuity_airtag": "Fake AirTag spam - 'AirTag Found Moving With You' popup",
            "apple-continuity_new_device": "Apple 'Setup New Device' spam - Fake setup prompt",
            "apple-continuity_not_your_device": "Apple 'Not Your Device' spam - Ownership confusion",
            "apple-continuity_apple_tv": "Fake Apple TV spam - Setup prompt attack",
            "apple-continuity_apple_watch": "Fake Apple Watch spam - Pairing prompt attack",
            
            # BLE spam attacks - Others
            "google-ble-spam": "Google BLE spam - Android Fast Pair popup spam",
            "google-fastpair-spam": "Google Fast Pair spam - Fake device pairing prompts",
            "microsoft-ble-spam": "Microsoft BLE spam - Windows Swift Pair spam",
            "microsoft-swift-pair-spam": "Microsoft Swift Pair spam - Fake Windows device setup",
            "samsung-ble-spam": "Samsung BLE spam - Galaxy device popup spam",
            "samsung-samsung_buds": "Samsung Galaxy Buds spam - Fake earbuds pairing popup",
            "samsung-samsung_watch": "Samsung Galaxy Watch spam - Fake watch pairing popup",
            "lovespouse-lovespouse_lock": "Lovespouse smart lock spam - Device flooding attack",
            "lovespouse-lovespouse_lock_variant": "Lovespouse lock variant - Firmware spam",
            
            # Behavioral detections
            "rapid-burst": "Rapid advertisement burst - Possible scanning/probing",
            "rotating-address": "Address rotation detected - Privacy attack or spoofing",
            "suspicious-mfg": "Suspicious manufacturer data - Possible HID attack",
            "unknown-uuid": "Unknown service UUID - Potential custom attack tool",
            
            # Radio attacks
            "subghz-attack": "Sub-GHz attack detected - Rolling codes/keyfobs (433/315/868 MHz)",
            "nfc-attack": "NFC/RFID attack detected - Card cloning/emulation",
            "infrared-attack": "Infrared attack detected - Remote control replay",
            "ibutton-attack": "iButton/1-Wire attack detected - Physical key emulation",
            "uart-attack": "UART/Serial attack detected - Hardware interface probing",
            "bt-spam-attack": "BLE spam attack detected - Device flooding/popup spam",
        }
        return descriptions.get(tag, tag)

    
    def _get_attack_color(self, tag):
        """Get color code for attack type."""
        color_map = {
            # Critical attacks (RED) - Direct Flipper Zero detection, HID/BadUSB
            "flipper-name": Colors.RED,
            "flipper-mfg": Colors.RED,
            "flipper-uuid": Colors.RED,
            "hid": Colors.RED,
            "badusb-attack": Colors.RED,
            
            # High severity (ORANGE) - BLE spam attacks, Sub-GHz, NFC
            "subghz-attack": Colors.ORANGE,
            "nfc-attack": Colors.ORANGE,
            "bt-spam-attack": Colors.ORANGE,
            "suspicious-mfg": Colors.ORANGE,
            
            # Apple spam attacks (ORANGE)
            "apple-ble-spam": Colors.ORANGE,
            "apple-continuity_action_modal": Colors.ORANGE,
            "apple-continuity_action_modal_variant": Colors.ORANGE,
            "apple-continuity_ios17_crash": Colors.RED,  # Crash exploit is critical
            "apple-continuity_airtag": Colors.ORANGE,
            "apple-continuity_new_device": Colors.ORANGE,
            "apple-continuity_not_your_device": Colors.ORANGE,
            "apple-continuity_apple_tv": Colors.ORANGE,
            "apple-continuity_apple_watch": Colors.ORANGE,
            
            # Other vendor spam attacks (ORANGE)
            "google-ble-spam": Colors.ORANGE,
            "google-fastpair-spam": Colors.ORANGE,
            "microsoft-ble-spam": Colors.ORANGE,
            "microsoft-swift-pair-spam": Colors.ORANGE,
            "samsung-ble-spam": Colors.ORANGE,
            "samsung-samsung_buds": Colors.ORANGE,
            "samsung-samsung_watch": Colors.ORANGE,
            "lovespouse-lovespouse_lock": Colors.ORANGE,
            "lovespouse-lovespouse_lock_variant": Colors.ORANGE,
            
            # Medium severity (YELLOW)
            "infrared-attack": Colors.YELLOW,
            "ibutton-attack": Colors.YELLOW,
            "uart-attack": Colors.YELLOW,
            "rapid-burst": Colors.YELLOW,
            
            # Low severity (CYAN)
            "rotating-address": Colors.CYAN,
            "unknown-uuid": Colors.CYAN,
        }
        return color_map.get(tag, Colors.WHITE)


    def _notify_mac(self, message: str):
        """Show a macOS desktop notification using osascript (no external deps)."""
        try:
            esc = message.replace('"', '\\"')
            script = f'display notification "{esc}" with title "Flipper Detector" sound name "Glass"'
            subprocess.run(["osascript", "-e", script], check=False, capture_output=True)
        except Exception:
            pass

    def _notify_linux(self, message: str):
        """Show a Linux desktop notification using notify-send."""
        try:
            subprocess.run(["notify-send", "-u", "critical", "Flipper Detector", message], check=False, capture_output=True)
        except Exception:
            pass
    
    def _notify_termux(self, message: str):
        """Show a Termux notification using termux-notification."""
        try:
            subprocess.run([
                "termux-notification",
                "--title", "🚨 Flipper Detector",
                "--content", message,
                "--priority", "high",
                "--sound",
                "--vibrate", "200,100,200"
            ], check=False, capture_output=True)
        except Exception:
            pass
    
    def _notify_windows(self, message: str):
        """Show a Windows notification using PowerShell."""
        try:
            ps_script = f'''
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null

$template = @"
<toast>
    <visual>
        <binding template="ToastText02">
            <text id="1">Flipper Detector</text>
            <text id="2">{message}</text>
        </binding>
    </visual>
    <audio src="ms-winsoundevent:Notification.Default" />
</toast>
"@

$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($template)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Flipper Detector").Show($toast)
'''
            subprocess.run(["powershell", "-Command", ps_script], check=False, capture_output=True)
        except Exception:
            pass
    
    def _notify_cross_platform(self, message: str):
        """Cross-platform notification with sound."""
        os_name = platform.system()
        
        # Check if running in Termux (Android)
        is_termux = os.path.exists('/data/data/com.termux')
        
        if is_termux:
            self._notify_termux(message)
        elif os_name == "Darwin":  # macOS
            self._notify_mac(message)
        elif os_name == "Linux":
            self._notify_linux(message)
        elif os_name == "Windows":
            self._notify_windows(message)
        else:
            # Fallback: print to terminal
            print(f"\n🔔 {Colors.colorize('ALERT:', Colors.BOLD + Colors.RED)} {message}")

    def _play_sound(self):
        """Play alert sound cross-platform."""
        os_name = platform.system()
        
        # Check if running in Termux (Android)
        is_termux = os.path.exists('/data/data/com.termux')
        
        try:
            if is_termux:
                # Termux: Play notification sound and vibrate
                subprocess.run(["termux-vibrate", "-d", "500"], check=False, capture_output=True)
                # Try to play a beep sound
                subprocess.run(["termux-toast", "🚨 BLE Spam Detected!"], check=False, capture_output=True)
            elif os_name == "Darwin":  # macOS
                subprocess.run(["afplay", "/System/Library/Sounds/Glass.aiff"], check=False, capture_output=True)
            elif os_name == "Linux":
                # Try different Linux sound players
                for cmd in [["paplay", "/usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga"],
                           ["aplay", "/usr/share/sounds/alsa/Front_Center.wav"],
                           ["canberra-gtk-play", "-i", "dialog-warning"]]:
                    try:
                        result = subprocess.run(cmd, check=False, capture_output=True, timeout=2)
                        if result.returncode == 0:
                            break
                    except:
                        continue
            elif os_name == "Windows":
                # Windows system beep
                subprocess.run(["powershell", "-c", "[console]::beep(800,300)"], check=False, capture_output=True)
            else:
                # Fallback: terminal bell
                print("\a", end="", flush=True)
        except Exception:
            # Final fallback: terminal bell
            print("\a", end="", flush=True) 

    async def run(self):
        scanner = BleakScanner(detection_callback=self.detection_callback)

        print(f"{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Starting BLE spam & Flipper Zero detector...")
        print(f"{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Supported BLE spam attacks:")
        print(f"\n    {Colors.colorize('🍎 Apple Devices (iOS/macOS):', Colors.BOLD + Colors.ORANGE)}")
        print(f"        • Continuity Action Modal - Popup spam")
        print(f"        • Fake AirTag - 'AirTag Found Moving With You'")
        print(f"        • iOS 17 Crash - Device DoS exploit")
        print(f"        • 'Setup New Device' - Fake setup prompts")
        print(f"        • 'Not Your Device' - Ownership confusion")
        print(f"        • Fake Apple TV/Watch - Pairing spam")
        
        print(f"\n    {Colors.colorize('🤖 Google/Android Devices:', Colors.BOLD + Colors.ORANGE)}")
        print(f"        • Fast Pair spam - Fake device pairing popups")
        print(f"        • Nearby Share spam - Connection flooding")
        
        print(f"\n    {Colors.colorize('🪟 Microsoft/Windows Devices:', Colors.BOLD + Colors.ORANGE)}")
        print(f"        • Swift Pair spam - Fake Windows device setup")
        
        print(f"\n    {Colors.colorize('📱 Samsung Galaxy Devices:', Colors.BOLD + Colors.ORANGE)}")
        print(f"        • Galaxy Buds spam - Fake earbuds pairing")
        print(f"        • Galaxy Watch spam - Fake watch pairing")
        
        print(f"\n    {Colors.colorize('🔒 Other Devices:', Colors.BOLD + Colors.ORANGE)}")
        print(f"        • Lovespouse smart locks - Device flooding")
        
        print(f"\n    {Colors.colorize('🚨 Flipper Zero Detection:', Colors.BOLD + Colors.RED)}")
        print(f"        • White/Black/Transparent models (UUID fingerprinting)")
        print(f"        • BadUSB/HID keyboard attacks")
        
        print(f"\n{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Press Ctrl-C to stop\n")
        async with scanner:
            # Run continuously until user interrupts
            try:
                while True:
                    await asyncio.sleep(1)
            except asyncio.CancelledError:
                pass


def parse_args():
    p = argparse.ArgumentParser(
        description="Flipper Zero & BLE Spam Detector - by anbuinfosec",
        epilog="GitHub: https://github.com/anbuinfosec"
    )
    p.add_argument("--monitor", "-m", action="store_true", help="Continuously monitor (until Ctrl-C)")
    p.add_argument("--log", "-l", help="Append detections to this log file")
    p.add_argument("--scan-seconds", "-s", type=int, help="How many seconds to scan then exit (default: continuous until Ctrl-C)")
    p.add_argument("--notify", action="store_true", help="Show desktop notifications for alerts (cross-platform)")
    p.add_argument("--sound", action="store_true", help="Play alert sound for attacks (cross-platform)")
    p.add_argument("--honeypot", action="store_true", help="Enable harmless honeypot simulation (no real radio actions)")
    return p.parse_args()


def main():
    # Print banner
    print_banner()
    
    args = parse_args()
    detector = FlipperDetector(monitor=args.monitor, logfile=args.log)
    detector.set_options(notify=args.notify, sound=args.sound, honeypot=args.honeypot)
    
    # Determine scan mode
    if args.scan_seconds:
        # Fixed duration scan
        async def run_timed():
            scanner = BleakScanner(detection_callback=detector.detection_callback)
            print(f"{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Scanning for {args.scan_seconds} seconds...")
            print(f"{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Detecting: Flipper Zero + BLE spam (Apple/Google/Microsoft/Samsung/Lovespouse)")
            print(f"{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Press Ctrl-C to stop early\n")
            async with scanner:
                await asyncio.sleep(args.scan_seconds)
            print(f"\n{Colors.colorize('[*]', Colors.BOLD + Colors.GREEN)} Scan complete. Total devices seen: {len(detector.seen_devices)}")
        
        try:
            asyncio.run(run_timed())
        except FileNotFoundError as e:
            # Termux D-Bus error
            if os.path.exists('/data/data/com.termux'):
                print(f"\n{Colors.colorize('❌', Colors.RED)} Termux BLE Error: D-Bus not available")
                print(f"{Colors.colorize('[!]', Colors.YELLOW)} Termux Limitations:")
                print(f"    • BLE scanning requires root access on Android")
                print(f"    • Termux cannot access Android Bluetooth without root")
                print(f"    • This tool works on: macOS, Linux, Windows")
                print(f"\n{Colors.colorize('[*]', Colors.CYAN)} Alternative for Android:")
                print(f"    • Use a rooted Android device with Kali NetHunter")
                print(f"    • Or run this tool on a laptop/desktop")
                print(f"    • Or use nRF Connect app to view BLE advertisements")
                sys.exit(1)
            else:
                raise
        except BleakError as e:
            if "turned off" in str(e).lower():
                print(f"\n{Colors.colorize('❌', Colors.RED)} Bluetooth is turned off. Please enable Bluetooth and try again.")
                sys.exit(1)
            else:
                print(f"\n{Colors.colorize('❌', Colors.RED)} Bluetooth error: {e}")
                sys.exit(1)
        except KeyboardInterrupt:
            print(f"\n{Colors.colorize('[*]', Colors.BOLD + Colors.BLUE)} Scan stopped by user. Total devices seen: {len(detector.seen_devices)}")
    else:
        # Continuous monitoring (default behavior)
        try:
            asyncio.run(detector.run())
        except FileNotFoundError as e:
            # Termux D-Bus error
            if os.path.exists('/data/data/com.termux'):
                print(f"\n{Colors.colorize('❌', Colors.RED)} Termux BLE Error: D-Bus not available")
                print(f"{Colors.colorize('[!]', Colors.YELLOW)} Termux Limitations:")
                print(f"    • BLE scanning requires root access on Android")
                print(f"    • Termux cannot access Android Bluetooth without root")
                print(f"    • This tool works on: macOS, Linux, Windows")
                print(f"\n{Colors.colorize('[*]', Colors.CYAN)} Alternative for Android:")
                print(f"    • Use a rooted Android device with Kali NetHunter")
                print(f"    • Or run this tool on a laptop/desktop")
                print(f"    • Or use nRF Connect app to view BLE advertisements")
                sys.exit(1)
            else:
                raise
        except BleakError as e:
            if "turned off" in str(e).lower():
                print(f"\n{Colors.colorize('❌', Colors.RED)} Bluetooth is turned off. Please enable Bluetooth and try again.")
                sys.exit(1)
            else:
                print(f"\n{Colors.colorize('❌', Colors.RED)} Bluetooth error: {e}")
                sys.exit(1)
        except KeyboardInterrupt:
            print(f"\n{Colors.colorize('[*]', Colors.BOLD + Colors.GREEN)} Monitoring stopped. Total devices seen: {len(detector.seen_devices)}")


if __name__ == "__main__":
    main()

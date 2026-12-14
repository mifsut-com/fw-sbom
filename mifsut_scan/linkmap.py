"""Evidence from the linker map: which ESP-IDF parts really end up in the firmware.

A CVE in the Bluetooth stack does not apply if not one byte of the Bluetooth libraries is linked.
mifsut-scan only SUGGESTS 'not_affected / code_not_present' with the byte count as evidence;
a person confirms it in the VEX file.
"""
import re
from collections import Counter
from pathlib import Path

# feature -> (words that identify it in a CVE/advisory text, archives that implement it)
FEATURES = {
    "Bluetooth": (r"bluetooth|\bble\b|bluedroid|nimble|l2cap|a2dp|gatt|btdm|\bbt\b|ble mesh",
                  ("libbt.a", "libbtdm_app.a", "libnimble.a", "libbtbb.a")),
    "ESP-NOW": (r"esp-now|espnow", ("libespnow.a",)),
    "Wi-Fi provisioning / SmartConfig / ESPTouch": (r"provisioning|smartconfig|esptouch|protocomm",
                                                    ("libwifi_provisioning.a", "libprotocomm.a", "libsmartconfig.a")),
    "Wi-Fi mesh": (r"esp-mesh|wi-fi mesh|wifi mesh", ("libmesh.a",)),
    "HTTP server / WebSocket server": (r"http server|httpd|websocket server|esp_http_server",
                                       ("libesp_http_server.a", "libesp_https_server.a")),
    "Thread / OpenThread": (r"openthread|thread border router|thread network", ("libopenthread.a",)),
    "ESP-TEE": (r"esp-tee|esp_tee", ("libesp_tee.a",)),
    "JPEG decoder": (r"jpeg", ("libesp_jpeg.a", "libjpeg.a", "libesp_driver_jpeg.a")),
    "mDNS": (r"\bmdns\b", ("libmdns.a",)),
    "TLS protocol (mbedTLS SSL layer)": (r"\btls\b|\bssl\b|handshake|dtls", ("libmbedtls.a", "libmbedtls_2.a")),
    "X.509 / certificates": (r"x\.?509|certificate|\bcrl\b|asn\.?1", ("libmbedx509.a",)),
    "Ethernet": (r"ethernet", ("libesp_eth.a",)),
    "USB": (r"\busb\b|tinyusb", ("libusb.a", "libarduino_tinyusb.a")),
}
SMALL = 2048  # bytes: below this a library is usually init stubs, not the feature itself


def find_maps(root):
    return sorted(Path(root).glob(".pio/build/*/firmware.map")) + sorted(Path(root).glob("build/*.map"))


NOT_LOADED = (".debug", ".comment", ".xtensa.info", ".xt.", ".stab", ".note", ".gnu.attributes", ".riscv.attributes")
ENTRY = re.compile(r"^\s+(?:[.\w*][^\s]*\s+)?0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\S*?([\w.+-]+\.a)\(")


def linked_bytes(map_path):
    """Bytes each archive contributes to the loaded image (GNU ld map); debug sections are left out."""
    text = Path(map_path).read_text(encoding="utf-8", errors="replace")
    i = text.find("Linker script and memory map")
    size, out_sec = Counter(), ""
    for line in (text[i:] if i >= 0 else text).splitlines():
        if line[:1] not in ("", " ", "\t", "*"):
            out_sec = line.split()[0] if line.split() else ""  # output section header at column 0
            continue
        m = ENTRY.match(line)
        if m and not out_sec.startswith(NOT_LOADED) and int(m[1], 16):
            size[m[3]] += int(m[2], 16)
    return size


def suggest(finding, sizes):
    """None, or {'feature', 'bytes', 'archives', 'strength'} when the CVE is about an absent feature."""
    text = f"{finding.get('description', '')}".lower()
    text = re.sub(r"mbed[ -]?tls|trusted ?firmware", "", text)  # product names, not the TLS feature
    if not sizes:
        return None
    best = None
    for feature, (words, archives) in FEATURES.items():
        if not re.search(words, text):
            continue
        n = sum(sizes.get(a, 0) for a in archives)
        if n == 0:
            strength = "absent"
        elif n < SMALL:
            strength = "stubs only"
        else:
            continue  # the feature is linked: no suggestion
        cand = {"feature": feature, "bytes": n, "archives": [a for a in archives], "strength": strength}
        if best is None or (strength == "absent" and best["strength"] != "absent"):
            best = cand
    return best

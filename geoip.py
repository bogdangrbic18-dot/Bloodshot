"""Offline IP -> country lookup using the free DB-IP "IP to Country Lite" database.

The database (CC BY 4.0, "IP Geolocation by DB-IP", https://db-ip.com) is downloaded once and
then refreshed monthly in the background. It's stored as a compact numpy file so lookups are a
binary search (microseconds).

    python geoip.py --update     download / refresh it now
    python geoip.py 8.8.8.8      look an address up
"""
from __future__ import annotations

import bisect
import gzip
import io
import ipaddress
import os
import sys
import threading
import time
import urllib.request

import numpy as np

from appdata import data_dir, resource

FILE = "dbip-country-ipv4.npz"
URL = "https://download.db-ip.com/free/dbip-country-lite-{ym}.csv.gz"
CREDIT = "IP geolocation by DB-IP (db-ip.com)"
MAX_AGE_DAYS = 40

_lock = threading.Lock()
_starts = _ends = _codes = None
_cache: dict[str, str] = {}
_overrides: dict[str, str] = {}      # demo traffic registers made-up countries here
status = "not loaded"

COUNTRY_NAMES = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan", "AG": "Antigua and Barbuda",
    "AI": "Anguilla", "AL": "Albania", "AM": "Armenia", "AO": "Angola", "AQ": "Antarctica", "AR": "Argentina",
    "AS": "American Samoa", "AT": "Austria", "AU": "Australia", "AW": "Aruba", "AX": "Åland Islands",
    "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina", "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium",
    "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi", "BJ": "Benin",
    "BL": "Saint Barthélemy", "BM": "Bermuda", "BN": "Brunei", "BO": "Bolivia",
    "BQ": "Bonaire, Sint Eustatius and Saba", "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan",
    "BV": "Bouvet Island", "BW": "Botswana", "BY": "Belarus", "BZ": "Belize", "CA": "Canada",
    "CC": "Cocos (Keeling) Islands", "CD": "DR Congo", "CF": "Central African Republic", "CG": "Congo",
    "CH": "Switzerland", "CI": "Côte d'Ivoire", "CK": "Cook Islands", "CL": "Chile", "CM": "Cameroon",
    "CN": "China", "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba", "CV": "Cabo Verde", "CW": "Curaçao",
    "CX": "Christmas Island", "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti",
    "DK": "Denmark", "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria", "EC": "Ecuador",
    "EE": "Estonia", "EG": "Egypt", "EH": "Western Sahara", "ER": "Eritrea", "ES": "Spain", "ET": "Ethiopia",
    "FI": "Finland", "FJ": "Fiji", "FK": "Falkland Islands (Malvinas)", "FM": "Micronesia",
    "FO": "Faroe Islands", "FR": "France", "GA": "Gabon", "GB": "United Kingdom", "GD": "Grenada",
    "GE": "Georgia", "GF": "French Guiana", "GG": "Guernsey", "GH": "Ghana", "GI": "Gibraltar",
    "GL": "Greenland", "GM": "Gambia", "GN": "Guinea", "GP": "Guadeloupe", "GQ": "Equatorial Guinea",
    "GR": "Greece", "GS": "South Georgia and the South Sandwich Islands", "GT": "Guatemala", "GU": "Guam",
    "GW": "Guinea-Bissau", "GY": "Guyana", "HK": "Hong Kong", "HM": "Heard Island and McDonald Islands",
    "HN": "Honduras", "HR": "Croatia", "HT": "Haiti", "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland",
    "IL": "Israel", "IM": "Isle of Man", "IN": "India", "IO": "British Indian Ocean Territory", "IQ": "Iraq",
    "IR": "Iran", "IS": "Iceland", "IT": "Italy", "JE": "Jersey", "JM": "Jamaica", "JO": "Jordan", "JP": "Japan",
    "KE": "Kenya", "KG": "Kyrgyzstan", "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros",
    "KN": "Saint Kitts and Nevis", "KP": "North Korea", "KR": "South Korea", "KW": "Kuwait",
    "KY": "Cayman Islands", "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon", "LC": "Saint Lucia",
    "LI": "Liechtenstein", "LK": "Sri Lanka", "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania",
    "LU": "Luxembourg", "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco", "MD": "Moldova",
    "ME": "Montenegro", "MF": "Saint Martin (French part)", "MG": "Madagascar", "MH": "Marshall Islands",
    "MK": "North Macedonia", "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao",
    "MP": "Northern Mariana Islands", "MQ": "Martinique", "MR": "Mauritania", "MS": "Montserrat", "MT": "Malta",
    "MU": "Mauritius", "MV": "Maldives", "MW": "Malawi", "MX": "Mexico", "MY": "Malaysia", "MZ": "Mozambique",
    "NA": "Namibia", "NC": "New Caledonia", "NE": "Niger", "NF": "Norfolk Island", "NG": "Nigeria",
    "NI": "Nicaragua", "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NR": "Nauru", "NU": "Niue",
    "NZ": "New Zealand", "OM": "Oman", "PA": "Panama", "PE": "Peru", "PF": "French Polynesia",
    "PG": "Papua New Guinea", "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PM": "Saint Pierre and Miquelon", "PN": "Pitcairn", "PR": "Puerto Rico", "PS": "Palestine",
    "PT": "Portugal", "PW": "Palau", "PY": "Paraguay", "QA": "Qatar", "RE": "Réunion", "RO": "Romania",
    "RS": "Serbia", "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands",
    "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden", "SG": "Singapore",
    "SH": "Saint Helena, Ascension and Tristan da Cunha", "SI": "Slovenia", "SJ": "Svalbard and Jan Mayen",
    "SK": "Slovakia", "SL": "Sierra Leone", "SM": "San Marino", "SN": "Senegal", "SO": "Somalia",
    "SR": "Suriname", "SS": "South Sudan", "ST": "Sao Tome and Principe", "SV": "El Salvador",
    "SX": "Sint Maarten (Dutch part)", "SY": "Syria", "SZ": "Eswatini", "TC": "Turks and Caicos Islands",
    "TD": "Chad", "TF": "French Southern Territories", "TG": "Togo", "TH": "Thailand", "TJ": "Tajikistan",
    "TK": "Tokelau", "TL": "Timor-Leste", "TM": "Turkmenistan", "TN": "Tunisia", "TO": "Tonga", "TR": "Türkiye",
    "TT": "Trinidad and Tobago", "TV": "Tuvalu", "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine",
    "UG": "Uganda", "UM": "United States Minor Outlying Islands", "US": "United States", "UY": "Uruguay",
    "UZ": "Uzbekistan", "VA": "Holy See (Vatican City State)", "VC": "Saint Vincent and the Grenadines",
    "VE": "Venezuela", "VG": "Virgin Islands, British", "VI": "Virgin Islands, U.S.", "VN": "Vietnam",
    "VU": "Vanuatu", "WF": "Wallis and Futuna", "WS": "Samoa", "YE": "Yemen", "YT": "Mayotte",
    "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}


def _paths():
    return [os.path.join(data_dir(), FILE), resource(FILE)]


def _load():
    global _starts, _ends, _codes, status
    for p in _paths():
        if os.path.exists(p):
            try:
                z = np.load(p)
                with _lock:
                    _starts, _ends, _codes = z["starts"], z["ends"], z["codes"]
                    _cache.clear()
                status = f"{len(_starts):,} ranges"
                return True
            except Exception:  # noqa: BLE001
                continue
    return False


def _download(log=print) -> bool:
    global status
    for months_back in (0, 1, 2):
        t = time.localtime(time.time() - months_back * 28 * 86400)
        url = URL.format(ym=time.strftime("%Y-%m", t))
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Bloodshot/1.0"})
            raw = urllib.request.urlopen(req, timeout=60).read()
        except Exception as e:  # noqa: BLE001
            log(f"geoip: {url}: {e}")
            continue
        starts, ends, codes = [], [], []
        with gzip.open(io.BytesIO(raw), "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                a, b, cc = line.strip().split(",")[:3]
                if ":" in a:
                    continue
                starts.append(int(ipaddress.IPv4Address(a)))
                ends.append(int(ipaddress.IPv4Address(b)))
                cc = (cc.strip('"') + "  ")[:2].upper()
                codes.append((ord(cc[0]) << 8) | ord(cc[1]))
        order = np.argsort(np.array(starts, dtype=np.uint32), kind="stable")
        out = os.path.join(data_dir(), FILE)
        np.savez_compressed(out + ".tmp.npz", starts=np.array(starts, dtype=np.uint32)[order],
                            ends=np.array(ends, dtype=np.uint32)[order], codes=np.array(codes, dtype=np.uint16)[order])
        os.replace(out + ".tmp.npz", out)
        log(f"geoip: saved {len(starts):,} ranges from {url}")
        return True
    status = "download failed (countries unavailable)"
    return False


def _stale() -> bool:
    p = os.path.join(data_dir(), FILE)
    if os.path.exists(p):
        return time.time() - os.path.getmtime(p) > MAX_AGE_DAYS * 86400
    return not os.path.exists(resource(FILE))       # a bundled copy is fine until the user's own copy exists


def start(update=True):
    """Load whatever we have now; fetch/refresh in the background if needed."""
    _load()
    if update and _stale():
        def bg():
            if _download(log=lambda *_: None):
                _load()
        threading.Thread(target=bg, daemon=True).start()


def override(ip: str, cc: str):
    _overrides[ip] = cc


def country(ip: str) -> str:
    """Two-letter code, 'LAN' for private/local addresses, '' if unknown."""
    if not ip:
        return ""
    cc = _overrides.get(ip) or _cache.get(ip)
    if cc is not None:
        return cc
    try:
        a = ipaddress.ip_address(ip.replace("::ffff:", ""))
    except ValueError:
        return ""
    if a.is_private or a.is_multicast or a.is_loopback or a.is_link_local or a.is_reserved:
        cc = "LAN"
    elif a.version == 6 or _starts is None:      # the lite database we keep is IPv4 only
        cc = ""
    else:
        n = int(a)
        with _lock:
            i = bisect.bisect_right(_starts, n) - 1
            cc = ""
            if i >= 0 and _ends[i] >= n:
                v = int(_codes[i])
                cc = chr(v >> 8) + chr(v & 0xFF)
                if cc == "ZZ":
                    cc = ""
    if len(_cache) > 200000:
        _cache.clear()
    _cache[ip] = cc
    return cc


def name(cc: str) -> str:
    if cc == "LAN":
        return "Local network"
    return COUNTRY_NAMES.get(cc, cc or "Unknown")


if __name__ == "__main__":
    if "--update" in sys.argv:
        ok = _download()
        if ok and "--bundle" in sys.argv:            # build step: also leave a copy next to the sources
            import shutil
            shutil.copy(os.path.join(data_dir(), FILE), os.path.join(os.path.dirname(os.path.abspath(__file__)), FILE))
        sys.exit(0 if ok else 1)
    _load()
    for ip in sys.argv[1:]:
        cc = country(ip)
        print(ip, cc, name(cc))

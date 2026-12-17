"""Extract attributed triage highlights from the available lookup evidence."""

from ipaddress import ip_address
from itertools import combinations
import re


def value_after(lines, label):
    return next((value for key, value in zip(lines, lines[1:]) if key == label), "")


def highlights(rows, indicator):
    """Return geographic estimates and reputation indicators without merging verdicts."""
    address = ip_address(indicator)
    locations, signals = [], []
    countries, positive = {}, []
    for item in rows:
        if not item["ok"]:
            continue
        source = item.get("source")
        fields = item["report"]["fields"]
        web = item.get("web") or {}
        lines = web.get("lines", []) if web.get("status") == "captured" else []
        if source == "ipinfo" and "IP Geolocation" in lines:
            section = lines[lines.index("IP Geolocation") + 1:]
            location = [value_after(section, key) for key in ("City", "State", "Country")]
            code = re.search(r", ([A-Z]{2})$", value_after(lines, "Location"))
            if code and location[2]:
                countries["IPinfo"] = (location[2], code[1])
            if any(location):
                locations.append(("IPinfo", ", ".join(dict.fromkeys(filter(None, location)))))
        elif source == "shodan":
            location = [value_after(lines, key) for key in ("City", "Country")]
            if location[1]:
                countries["Shodan"] = (location[1], "")
            if any(location):
                locations.append(("Shodan", ", ".join(filter(None, location))))
        elif source == "ripestat" and "Maxmind GeoLite" in lines:
            section = lines[lines.index("Maxmind GeoLite") + 1:]
            for prefix, family, share, country in zip(section, section[1:], section[2:], section[3:]):
                if (prefix == f"{address}/{address.max_prefixlen}" and family == f"IPv{address.version}"
                        and re.fullmatch(r"[0-9.]+%", share) and re.fullmatch(r"[A-Z]{2}", country)):
                    locations.append(("RIPEstat / MaxMind", country))
                    countries["RIPEstat / MaxMind"] = (country, country)
        elif source == "virustotal" and "Malicioso" in fields:
            if fields["Malicioso"] > 0 or fields.get("Suspeito", 0) > 0:
                positive.append("VirusTotal")
            signals.append(("VirusTotal", f"{fields['Malicioso']} maliciosos · {fields.get('Suspeito', '—')} suspeitos"))
        elif source == "abuseipdb" and "Confiança de abuso" in fields:
            if fields.get("Denúncias em 90 dias", 0) > 0:
                positive.append("AbuseIPDB")
            signals.append(("AbuseIPDB", f"{fields['Confiança de abuso']} de confiança · "
                            f"{fields.get('Denúncias em 90 dias', '—')} denúncias em 90 dias"))
        elif source == "mxtoolbox":
            match = next((line for line in lines if re.fullmatch(r"Listed \d+ times? with \d+ timeouts?", line)), "")
            if match:
                listed, timeouts = re.findall(r"\d+", match)
                if int(listed) > 0:
                    positive.append("MXToolbox")
                signals.append(("MXToolbox", f"{listed} listas com ocorrência · {timeouts} sem resposta"))
    pairs = []
    for (left, (name_a, code_a)), (right, (name_b, code_b)) in combinations(countries.items(), 2):
        if code_a and code_b:
            pairs.append((left, right, code_a == code_b))
        elif len(name_a) > 2 and len(name_b) > 2:
            pairs.append((left, right, name_a.casefold() == name_b.casefold()))
    return locations, signals, pairs, positive

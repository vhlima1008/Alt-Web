"""Read public IP reports through an isolated Chromium session."""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
import re
from threading import Lock
import unicodedata
from urllib.parse import quote, unquote, urlsplit


@dataclass(frozen=True)
class WebSource:
    name: str
    url: str
    evidence: str
    region: str = "main"
    ipv6: bool = True
    api_only: bool = False


SOURCES = {
    "virustotal": WebSource("VirusTotal", "https://www.virustotal.com/gui/ip-address/{ip}",
                            r"flagged this IP|Community Score|security vendors", "main"),
    "abuseipdb": WebSource("AbuseIPDB", "https://www.abuseipdb.com/check/{ip}",
                           "", api_only=True),
    "shodan": WebSource("Shodan", "https://www.shodan.io/host/{ip}",
                        r"General\s*Information|Open\s*Ports|Last Seen:"),
    "greynoise": WebSource("GreyNoise", "https://viz.greynoise.io/ip/{ip}",
                           r"Classification|Noise Intelligence|No results found", "body", ipv6=False),
    "threatfox": WebSource("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}",
                           r"IOC ID|Malware family|No IOCs found|No results", "main"),
    "pulsedive": WebSource("Pulsedive", "https://pulsedive.com/indicator/?ioc={ip}",
                           r"Risk factors|Last seen|Indicator not found", "body"),
    "mxtoolbox": WebSource("MXToolbox", "https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3A{ip}&run=toolpage",
                           r"Checking .+ against \d+ known blacklists", "body", ipv6=False),
    "ipinfo": WebSource("IPinfo", "https://ipinfo.io/{ip}",
                        r"IP address summary information|Geolocation|ASN\s"),
    "ripestat": WebSource("RIPEstat", "https://stat.ripe.net/resource/{ip}",
                          r"Announced by|Routing Status|Network Info|Prefix Overview|Resource Overview", "main"),
    "rdap": WebSource("RDAP", "https://client.rdap.org/?type=ip&object={ip}&follow-referral=1",
                      r"IP Network\s+\S+", "main"),
}

SETTING = "ALT_IP_WEB_ENABLED"
MAX_LINES = 500
MAX_LINE_CHARS = 1000
BROWSER_LOCK = Lock()
CHALLENGE = re.compile(r"checking your browser|confirm that you are not a robot|verify you are human|just a moment", re.I)

# Walk open shadow trees and slots as well as regular DOM. Text from hidden
# elements, styles, and scripts is never treated as provider evidence.
VISIBLE_TEXT = r"""region => {
    const root = document.querySelector(region);
    if (!root) return "";
    if (!root.querySelector('*') && !root.shadowRoot) return root.innerText;
    const lines = [];
    function walk(node) {
        if (node.nodeType === Node.TEXT_NODE) {
            lines.push(node.textContent.replace(/\s+/g, ' '));
            return;
        }
        if (node.nodeType !== Node.ELEMENT_NODE ||
            node.matches('script, style, template, noscript, svg, header, footer, nav, [hidden]')) return;
        const style = getComputedStyle(node);
        if (style.display === 'none' || style.visibility !== 'visible') return;
        const block = !style.display.startsWith('inline') || node.matches('br, td, th');
        if (block) lines.push('\n');
        const children = node.localName === 'slot' ? node.assignedNodes({flatten: true}) : [];
        for (const child of children.length ? children : (node.shadowRoot || node).childNodes) walk(child);
        if (block) lines.push('\n');
    }
    walk(root);
    return lines.join('').slice(0, 300000);
}"""


def is_public_ip(value):
    address = ip_address(value)
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_global and not address.is_multicast and not address.is_reserved


def observation(url, status, message, *, lines=(), truncated=False):
    return {"url": url, "status": status, "message": message, "lines": list(lines),
            "truncated": truncated, "observedAt": datetime.now(UTC).isoformat()}


def capture_text(source_id, value, url, page_text, *, evidence=None):
    """Require report-specific markers and corroborate the queried address."""
    source = SOURCES[source_id]
    if not re.search(evidence or source.evidence, page_text, re.I):
        return None
    canonical = str(ip_address(value))
    address_pattern = rf"(?<![\w.:]){re.escape(canonical)}(?![\w.]|:[0-9a-f]*:)"
    # RDAP displays the covering allocation, which may omit the exact address.
    identity = unquote(url) if source_id in {"rdap", "shodan"} else page_text
    if not re.search(address_pattern, identity, re.I):
        return None
    if source_id == "rdap":
        page_text = page_text[re.search(source.evidence, page_text, re.I).start():]
    if source_id == "mxtoolbox":
        start = re.search(source.evidence, page_text, re.I)
        page_text = re.split(r"(?im)^\s*About (?:the )?(?:SuperTool|Blacklist)", page_text[start.start():], maxsplit=1)[0]
    lines = []
    for raw_line in page_text.splitlines():
        safe = "".join(" " if unicodedata.category(char) in {"Cc", "Cf"} else char for char in raw_line)
        line = " ".join(safe.split())
        if line and (not lines or line != lines[-1]):
            lines.append(line)
    truncated = len(lines) > MAX_LINES or any(len(line) > MAX_LINE_CHARS for line in lines)
    return observation(url, "captured", "Conteúdo visível da página consultada.",
                       lines=(line[:MAX_LINE_CHARS] for line in lines[:MAX_LINES]), truncated=truncated)


async def read_source(browser, source_id, value, url, playwright_error, *, evidence=None):
    source = SOURCES[source_id]
    try:
        async with await browser.new_context(accept_downloads=False, service_workers="block") as context:
            page = await context.new_page()
            response = await page.goto(url, wait_until="domcontentloaded", timeout=12000)
            final = urlsplit(page.url)
            original = urlsplit(url)
            if final.scheme != "https" or final.hostname != original.hostname:
                return observation(url, "restricted", "A consulta redirecionou para outro serviço.")
            if response and response.status >= 400:
                code = response.status
                status = "restricted" if code in (401, 403, 429) else "unavailable"
                return observation(url, status, f"Página pública retornou HTTP {code}.")
            if source_id == "ripestat":
                essential = page.get_by_role("button", name="Required Only", exact=True)
                try:
                    await essential.click(timeout=2500)
                except playwright_error:
                    pass
            best = None
            for _ in range(12):
                path = urlsplit(page.url).path.rstrip("/")
                if path in {"/login", "/register", "/sign-in", "/verify-ua"}:
                    return observation(url, "restricted", "A página exige autenticação ou verificação.")
                body = await page.evaluate(VISIBLE_TEXT, source.region)
                if source.region != "body" and not body.strip():
                    body = await page.evaluate(VISIBLE_TEXT, "body")
                if CHALLENGE.search(body[:3500]):
                    return observation(url, "restricted", "A página exige verificação de navegador.")
                current = urlsplit(page.url)
                if current.scheme != "https" or current.hostname != original.hostname:
                    return observation(url, "restricted", "A consulta redirecionou para outro serviço.")
                result = capture_text(source_id, value, page.url, body, evidence=evidence)
                if result:
                    if best and best["lines"] == result["lines"] and not re.search(r"\bLoading\b", body):
                        return result
                    best = result
                await asyncio.sleep(0.5)
            if best:
                return best
    except playwright_error:
        return observation(url, "unavailable", "Falha ou tempo esgotado ao carregar a página pública.")
    return observation(url, "unavailable", "O navegador não encontrou um relatório verificável para o IP.")


async def read_batch(pending, value):
    try:
        from playwright.async_api import Error, async_playwright
    except ImportError:
        return {key: observation(url, "unavailable", "Instale o extra web da Alt.") for key, url in pending.items()}
    try:
        async with async_playwright() as playwright:
            async with await playwright.chromium.launch(timeout=10000, chromium_sandbox=True) as browser:
                slots = asyncio.Semaphore(4)

                async def read(key, url, evidence=None):
                    async with slots:
                        try:
                            return await asyncio.wait_for(
                                read_source(browser, key, value, url, Error, evidence=evidence), 21,
                            )
                        except TimeoutError:
                            return observation(url, "unavailable", "Tempo de coleta esgotado.")

                async def collect(key, url):
                    primary = await read(key, url)
                    if key != "virustotal" or primary["status"] != "captured":
                        return primary
                    views = (
                        ("Detalhes", "details", r"Whois|Regional Internet Registry|Network|ASN"),
                        ("Relações", "relations", r"Passive DNS|Resolutions|Communicating Files|Related URLs"),
                    )
                    snapshots = await asyncio.gather(*(
                        read(key, f"{url}/{path}", marker) for _, path, marker in views
                    ))
                    lines = primary["lines"]
                    for (label, _, _), snapshot in zip(views, snapshots):
                        lines.extend(["", f"{label} · {snapshot['url']}", snapshot["message"], *snapshot["lines"]])
                    primary["truncated"] = (
                        primary["truncated"] or len(lines) > MAX_LINES or any(item["truncated"] for item in snapshots)
                    )
                    primary["lines"] = lines[:MAX_LINES]
                    return primary

                results = await asyncio.gather(*(collect(key, url) for key, url in pending.items()))
                return dict(zip(pending, results))
    except Error:
        return {key: observation(url, "unavailable", "Chromium indisponível. Instale o navegador do Playwright.")
                for key, url in pending.items()}


def lookup(value, source_ids):
    value = str(ip_address(value))
    results, pending = {}, {}
    for key in source_ids:
        source = SOURCES[key]
        url = source.url.format(ip=quote(value, safe=":"))
        if source.api_only:
            results[key] = observation(url, "api_only", "A fonte solicita consultas automatizadas pela API.")
        else:
            pending[key] = url
    if pending:
        if not BROWSER_LOCK.acquire(blocking=False):
            results.update({key: observation(url, "unavailable", "Navegador ocupado com outra consulta.")
                            for key, url in pending.items()})
        else:
            try:
                results.update(asyncio.run(read_batch(pending, value)))
            finally:
                BROWSER_LOCK.release()
    return results

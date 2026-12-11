#!/usr/bin/env python3
"""Priorisation des vulnérabilités : score de risque, priorité P0-P4 et SLA.

Score = Contexte de l'actif (1-3) x Sévérité CVSS (1-3) x Exploitabilité (0-3)

Entrées acceptées :
  - un rapport JSON de Trivy   (trivy fs --format json --output report.json .)
  - une liste mockée en JSON   (voir --help pour le format)
  - rien : un jeu de démonstration intégré est utilisé

Enrichissement en ligne (désactivable avec --offline) :
  - CISA KEV : catalogue des vulnérabilités activement exploitées
  - FIRST EPSS : probabilité d'exploitation dans les 30 prochains jours
  - NVD : score CVSS, uniquement quand l'entrée n'en fournit pas

Uniquement la bibliothèque standard Python (3.11+).
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatch
from pathlib import Path

# --------------------------------------------------------------------------
# Paramètres de la politique (à adapter à ta politique de sécurité)
# --------------------------------------------------------------------------

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DIR = Path.home() / ".cache" / "vuln-prioritize"
KEV_CACHE_TTL = dt.timedelta(hours=24)
NVD_CACHE_TTL = dt.timedelta(days=7)
HTTP_TIMEOUT = 20
USER_AGENT = "vuln-prioritize/1.0 (DevSecOps lab)"

# Priorité -> (score minimal, SLA en jours ou None, libellé du SLA)
PRIORITIES = [
    ("P0", 18, 1, "< 24 h : arrêt, WAF ou patch d'extrême urgence"),
    ("P1", 12, 7, "7 jours : sprint en cours"),
    ("P2", 6, 30, "30 jours : prochaine release"),
    ("P3", 2, 90, "90 jours : backlog technique"),
    ("P4", 0, None, "Fermé : faux positif ou non atteignable"),
]

# Score CVSS de repli quand seule la sévérité textuelle est connue
SEVERITY_FALLBACK_CVSS = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}


def severity_points(cvss: float | None) -> int:
    """Sévérité CVSS ramenée sur 1 à 3 : CRITICAL = 3, HIGH = 2, MEDIUM/LOW = 1."""
    if cvss is None:
        return 1
    if cvss >= 9.0:
        return 3
    if cvss >= 7.0:
        return 2
    return 1


def exploitability_points(vuln: Vuln, epss_threshold: float) -> tuple[int, str]:
    """Exploitabilité de 0 à 3, avec la raison retenue.

    0 : non atteignable (analyse d'atteignabilité documentée)
    1 : aucune exploitation connue
    2 : exploitation probable (EPSS >= seuil)
    3 : exploitation active confirmée (présente dans CISA KEV)
    """
    if vuln.unreachable:
        return 0, "non atteignable"
    if vuln.in_kev:
        return 3, "CISA KEV"
    if vuln.epss is not None and vuln.epss >= epss_threshold:
        return 2, f"EPSS >= {epss_threshold:g}"
    return 1, "pas d'exploit connu"


def classify(score: int) -> tuple[str, int | None, str]:
    for name, minimum, sla_days, sla_label in PRIORITIES:
        if score >= minimum:
            return name, sla_days, sla_label
    raise ValueError(score)  # inatteignable : P4 commence à 0


# --------------------------------------------------------------------------
# Modèle
# --------------------------------------------------------------------------


@dataclass
class Vuln:
    id: str
    package: str = "-"
    version: str = "-"
    fixed: str = "-"
    target: str = "-"
    title: str = ""
    cvss: float | None = None
    cvss_source: str = "-"
    context: int = 2
    unreachable: bool = False
    aliases: list[str] = field(default_factory=list)
    in_kev: bool = False
    epss: float | None = None
    # calculés
    sev_pts: int = 0
    exp_pts: int = 0
    exp_reason: str = ""
    score: int = 0
    priority: str = ""
    sla_days: int | None = None
    sla_label: str = ""
    due: str = "-"

    @property
    def cve_ids(self) -> list[str]:
        """Identifiants CVE utilisables par KEV, EPSS et NVD.

        Un identifiant GHSA n'en fait pas partie.
        """
        ids = [self.id, *self.aliases]
        return [i for i in ids if i.upper().startswith("CVE-")]


# --------------------------------------------------------------------------
# Lecture des entrées
# --------------------------------------------------------------------------

DEMO_VULNS = [
    # Log4Shell : exposé Internet, critique, dans KEV -> P0
    {
        "id": "CVE-2021-44228",
        "package": "log4j-core",
        "version": "2.14.1",
        "fixed": "2.17.1",
        "cvss": 10.0,
        "context": 3,
        "title": "Log4Shell",
    },
    # urllib3 ReDoS : HIGH, appli interne
    {
        "id": "CVE-2021-33503",
        "package": "urllib3",
        "version": "1.26.4",
        "fixed": "1.26.5",
        "cvss": 7.5,
        "context": 2,
    },
    # Jinja2 : MEDIUM, appli exposée
    {
        "id": "CVE-2024-22195",
        "package": "jinja2",
        "version": "3.0.3",
        "fixed": "3.1.3",
        "cvss": 5.4,
        "context": 3,
    },
    # Starlette StaticFiles non utilisé par l'appli -> non atteignable -> P4
    {
        "id": "CVE-2026-48818",
        "package": "starlette",
        "version": "0.41.3",
        "fixed": "1.1.0",
        "cvss": 7.5,
        "context": 3,
        "unreachable": True,
    },
    # Outil de dev uniquement
    {
        "id": "CVE-2024-35195",
        "package": "requests",
        "version": "2.31.0",
        "fixed": "2.32.0",
        "cvss": 5.6,
        "context": 1,
    },
]


def pick_cvss(record: dict) -> tuple[float | None, str]:
    """Meilleur score CVSS d'une vulnérabilité Trivy.

    Ordre de préférence : NVD, puis GHSA, puis toute autre source.
    """
    sources = record.get("CVSS") or {}
    for name in ("nvd", "ghsa", *[s for s in sources if s not in ("nvd", "ghsa")]):
        data = sources.get(name) or {}
        for key in ("V40Score", "V3Score", "V2Score"):
            if data.get(key):
                return float(data[key]), f"{name}:{key[:3]}"
    severity = (record.get("Severity") or "").upper()
    if severity in SEVERITY_FALLBACK_CVSS:
        return SEVERITY_FALLBACK_CVSS[severity], f"sévérité {severity.lower()}"
    return None, "-"


def context_for(target: str, default: int, rules: dict[str, int]) -> int:
    for pattern, value in rules.items():
        if fnmatch(target, pattern):
            return value
    return default


def load_trivy(data: dict, default_ctx: int, ctx_rules: dict[str, int]) -> list[Vuln]:
    vulns: list[Vuln] = []
    for result in data.get("Results") or []:
        target = result.get("Target", "-")
        for rec in result.get("Vulnerabilities") or []:
            cvss, source = pick_cvss(rec)
            vulns.append(
                Vuln(
                    id=rec.get("VulnerabilityID", "?"),
                    package=rec.get("PkgName", "-"),
                    version=rec.get("InstalledVersion", "-"),
                    fixed=rec.get("FixedVersion") or "-",
                    target=target,
                    title=rec.get("Title", ""),
                    cvss=cvss,
                    cvss_source=source,
                    context=context_for(target, default_ctx, ctx_rules),
                    aliases=[r.split("/")[-1] for r in rec.get("VendorIDs") or []],
                )
            )
    return vulns


def load_mock(items: list, default_ctx: int) -> list[Vuln]:
    vulns = []
    for item in items:
        cvss = item.get("cvss")
        vulns.append(
            Vuln(
                id=item["id"],
                package=item.get("package", "-"),
                version=item.get("version", "-"),
                fixed=item.get("fixed", "-"),
                target=item.get("target", "-"),
                title=item.get("title", ""),
                cvss=float(cvss) if cvss is not None else None,
                cvss_source="entrée" if cvss is not None else "-",
                context=int(item.get("context", default_ctx)),
                unreachable=bool(item.get("unreachable", False)),
                aliases=list(item.get("aliases", [])),
            )
        )
    return vulns


def deduplicate(vulns: list[Vuln]) -> list[Vuln]:
    """Fusionne les doublons.

    Un même paquet vulnérable peut apparaître dans plusieurs fichiers
    (base.txt et common.txt) :
    on garde une seule ligne, avec le contexte le plus élevé."""
    seen: dict[tuple[str, str, str], Vuln] = {}
    for v in vulns:
        key = (v.id, v.package, v.version)
        if key not in seen:
            seen[key] = v
            continue
        kept = seen[key]
        if v.context > kept.context:
            kept.context = v.context
        if v.target not in kept.target.split(", "):
            kept.target = f"{kept.target}, {v.target}"
    return list(seen.values())


def read_id_list(path: Path) -> set[str]:
    ids = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        token = line.split("#", 1)[0].strip().split()
        if token:
            ids.add(token[0].upper())
    return ids


# --------------------------------------------------------------------------
# Enrichissement par API
# --------------------------------------------------------------------------


def use_system_certificates() -> bool:
    """Utilise le magasin de certificats du système si truststore est installé.

    Utile derrière un proxy ou un antivirus qui inspecte le TLS : sans cela, Python
    échoue avec CERTIFICATE_VERIFY_FAILED alors que le navigateur fonctionne.
    """
    try:
        import truststore
    except ImportError:
        return False
    truststore.inject_into_ssl()
    return True


def https_only_opener() -> urllib.request.OpenerDirector:
    """Client HTTP limité au protocole HTTPS.

    urlopen() accepte aussi file://, ftp:// et http:// : une URL manipulée
    pourrait lui faire lire un fichier local. Cet opener n'enregistre que le
    gestionnaire HTTPS : tout autre schéma est refusé (URLError), y compris
    lors d'une redirection.
    """
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),  # respecte HTTPS_PROXY
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.UnknownHandler(),  # schéma non géré -> URLError
    ):
        opener.add_handler(handler)
    return opener


def http_get_json(url: str, headers: dict | None = None) -> dict:
    if urllib.parse.urlparse(url).scheme != "https":
        raise ValueError(f"URL non HTTPS refusée : {url}")
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})}
    )
    with https_only_opener().open(req, timeout=HTTP_TIMEOUT) as resp:
        return json.load(resp)


def warn(msg: str) -> None:
    print(f"[!] {msg}", file=sys.stderr)


def load_kev_catalog(refresh: bool) -> dict[str, dict] | None:
    """Catalogue CISA KEV (CVE -> entrée), mis en cache 24 h."""
    cache = CACHE_DIR / "kev.json"
    fresh = cache.exists() and (
        dt.datetime.now() - dt.datetime.fromtimestamp(cache.stat().st_mtime)
        < KEV_CACHE_TTL
    )
    if not fresh or refresh:
        try:
            data = http_get_json(KEV_URL)
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(data), encoding="utf-8")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            if not cache.exists():
                warn(f"CISA KEV indisponible ({exc}) : exploitabilité KEV non évaluée")
                return None
            warn(f"CISA KEV injoignable ({exc}) : utilisation du cache existant")
    data = json.loads(cache.read_text(encoding="utf-8"))
    return {v["cveID"].upper(): v for v in data.get("vulnerabilities", [])}


def load_epss(cves: list[str]) -> dict[str, float]:
    """Scores EPSS par lots de 50 CVE."""
    scores: dict[str, float] = {}
    for i in range(0, len(cves), 50):
        batch = cves[i : i + 50]
        url = f"{EPSS_URL}?{urllib.parse.urlencode({'cve': ','.join(batch)})}"
        try:
            for row in http_get_json(url).get("data", []):
                scores[row["cve"].upper()] = float(row["epss"])
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            warn(
                f"FIRST EPSS indisponible ({exc}) : "
                f"EPSS non évalué pour {len(batch)} CVE"
            )
    return scores


def nvd_cvss(cve: str) -> float | None:
    """Score de base CVSS depuis le NVD (v4.0, puis v3.1, v3.0, v2)."""
    headers = (
        {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    )
    url = f"{NVD_URL}?{urllib.parse.urlencode({'cveId': cve})}"
    try:
        items = http_get_json(url, headers).get("vulnerabilities", [])
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        warn(f"NVD indisponible pour {cve} ({exc})")
        return None
    if not items:
        return None
    metrics = items[0]["cve"].get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return float(metrics[key][0]["cvssData"]["baseScore"])
    return None


def enrich(vulns: list[Vuln], refresh_kev: bool, use_nvd: bool = True) -> None:
    all_cves = sorted({c.upper() for v in vulns for c in v.cve_ids})

    kev = load_kev_catalog(refresh_kev)
    if kev is not None:
        for v in vulns:
            hits = [kev[c.upper()] for c in v.cve_ids if c.upper() in kev]
            v.in_kev = bool(hits)
            if hits and v.package == "-":
                v.package = f"{hits[0]['vendorProject']} {hits[0]['product']}"

    epss = load_epss(all_cves) if all_cves else {}
    for v in vulns:
        values = [epss[c.upper()] for c in v.cve_ids if c.upper() in epss]
        v.epss = max(values) if values else None

    if use_nvd:
        fill_cvss_from_nvd([v for v in vulns if v.cvss is None and v.cve_ids])


def load_nvd_cache() -> dict[str, dict]:
    cache = CACHE_DIR / "nvd-cvss.json"
    if not cache.exists():
        return {}
    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    limit = (dt.datetime.now() - NVD_CACHE_TTL).isoformat()
    return {cve: e for cve, e in data.items() if e.get("at", "") >= limit}


def save_nvd_cache(cache: dict[str, dict]) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / "nvd-cvss.json").write_text(json.dumps(cache), encoding="utf-8")


def fill_cvss_from_nvd(missing: list[Vuln]) -> None:
    """Complète le CVSS manquant depuis le NVD, avec cache local de 7 jours.

    Le NVD limite à 5 requêtes / 30 s sans clé d'API (50 avec) : on attend
    entre deux appels réseau. Ctrl+C arrête la collecte et garde le résultat
    partiel.
    """
    cache = load_nvd_cache()
    todo = [v for v in missing if v.cve_ids[0].upper() not in cache]
    has_key = bool(os.environ.get("NVD_API_KEY"))
    delay = 0.7 if has_key else 6.5
    if todo:
        minutes = len(todo) * delay / 60
        hint = "" if has_key else " (plus rapide avec la variable NVD_API_KEY)"
        warn(
            f"NVD : {len(todo)} CVE sans CVSS, environ {minutes:.1f} min{hint}. "
            "Ctrl+C pour arrêter et afficher le résultat partiel."
        )
    try:
        for n, v in enumerate(todo, start=1):
            if n > 1:
                time.sleep(delay)
            cve = v.cve_ids[0].upper()
            print(f"\r[NVD] {n}/{len(todo)} {cve:<20}", end="", file=sys.stderr)
            cache[cve] = {"score": nvd_cvss(cve), "at": dt.datetime.now().isoformat()}
    except KeyboardInterrupt:
        warn("\ncollecte NVD interrompue : CVSS inconnu (?) pour les CVE restantes")
    finally:
        if todo:
            print(file=sys.stderr)
            save_nvd_cache(cache)
    for v in missing:
        entry = cache.get(v.cve_ids[0].upper())
        if entry and entry.get("score") is not None:
            v.cvss, v.cvss_source = float(entry["score"]), "nvd:api"


# --------------------------------------------------------------------------
# Calcul et sortie
# --------------------------------------------------------------------------


def score_all(vulns: list[Vuln], epss_threshold: float, today: dt.date) -> None:
    for v in vulns:
        v.sev_pts = severity_points(v.cvss)
        v.exp_pts, v.exp_reason = exploitability_points(v, epss_threshold)
        v.score = v.context * v.sev_pts * v.exp_pts
        v.priority, v.sla_days, v.sla_label = classify(v.score)
        v.due = (
            (today + dt.timedelta(days=v.sla_days)).isoformat() if v.sla_days else "-"
        )
    vulns.sort(key=lambda v: (-v.score, -(v.cvss or 0), -(v.epss or 0), v.id))


COLORS = {
    "P0": "\033[1;97;41m",
    "P1": "\033[1;31m",
    "P2": "\033[33m",
    "P3": "\033[36m",
    "P4": "\033[2m",
}
RESET = "\033[0m"


def rows_for(vulns: list[Vuln]) -> tuple[list[str], list[list[str]]]:
    header = [
        "Prio",
        "Score",
        "C x S x E",
        "Vulnérabilité",
        "Paquet",
        "Installée",
        "Corrigée",
        "CVSS",
        "KEV",
        "EPSS",
        "Exploitabilité",
        "Échéance SLA",
    ]
    rows = []
    for v in vulns:
        rows.append(
            [
                v.priority,
                str(v.score),
                f"{v.context} x {v.sev_pts} x {v.exp_pts}",
                v.id,
                v.package,
                v.version,
                v.fixed,
                f"{v.cvss:.1f}" if v.cvss is not None else "?",
                "oui" if v.in_kev else "non",
                f"{v.epss:.2%}" if v.epss is not None else "-",
                v.exp_reason,
                v.due if v.sla_days else "fermé",
            ]
        )
    return header, rows


def print_table(vulns: list[Vuln], color: bool) -> None:
    header, rows = rows_for(vulns)
    widths = [
        max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
        for i, h in enumerate(header)
    ]

    def line(cells: list[str], prio: str | None = None) -> str:
        out = []
        for i, cell in enumerate(cells):
            text = cell.ljust(widths[i])
            if i == 0 and prio and color:
                text = f"{COLORS[prio]}{text}{RESET}"
            out.append(text)
        return "| " + " | ".join(out) + " |"

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    print(sep)
    print(line(header))
    print(sep.replace("-", "="))
    for r in rows:
        print(line(r, r[0]))
    print(sep)


def print_summary(vulns: list[Vuln]) -> None:
    print()
    for name, _minimum, _days, label in PRIORITIES:
        count = sum(1 for v in vulns if v.priority == name)
        print(f"  {name} : {count:>3}  -  SLA {label}")
    print(
        f"\n  Total : {len(vulns)} vulnérabilité(s). "
        "Score = Contexte x Sévérité x Exploitabilité."
    )


def print_markdown(vulns: list[Vuln]) -> None:
    header, rows = rows_for(vulns)
    print("| " + " | ".join(header) + " |")
    print("|" + "|".join("---" for _ in header) + "|")
    for r in rows:
        print("| " + " | ".join(r) + " |")


def print_csv(vulns: list[Vuln]) -> None:
    header, rows = rows_for(vulns)
    writer = csv.writer(sys.stdout)
    writer.writerow(header)
    writer.writerows(rows)


def print_json(vulns: list[Vuln]) -> None:
    print(json.dumps([asdict(v) for v in vulns], ensure_ascii=False, indent=2))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

MOCK_HELP = """Format d'une liste mockée (--input mock.json) :
  [
    {"id": "CVE-2021-44228", "package": "log4j-core", "version": "2.14.1",
     "fixed": "2.17.1", "cvss": 10.0, "context": 3},
    {"id": "CVE-2021-33503", "package": "urllib3", "context": 2},
    {"id": "CVE-2026-48818", "package": "starlette", "cvss": 7.5, "unreachable": true}
  ]
Seul "id" est obligatoire. Sans "cvss", le score est demandé au NVD (en ligne).

Contexte de l'actif (1-3) :
  1 : interne, non critique (poste de dev, outil de build)
  2 : interne de production
  3 : exposé à Internet ou données sensibles
"""


def load_kev_recent(count: int, refresh: bool, context: int) -> list[Vuln]:
    """Les `count` CVE ajoutées le plus récemment au catalogue CISA KEV."""
    catalog = load_kev_catalog(refresh)
    if not catalog:
        return []
    recent = sorted(catalog.values(), key=lambda e: e["dateAdded"], reverse=True)
    return [
        Vuln(
            id=e["cveID"],
            package=f"{e['vendorProject']} {e['product']}",
            title=e.get("vulnerabilityName", ""),
            target=f"KEV {e['dateAdded']}",
            context=context,
        )
        for e in recent[:count]
    ]


def load_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> list[Vuln]:
    ctx_rules: dict[str, int] = {}
    if args.context_map:
        raw = json.loads(args.context_map.read_text(encoding="utf-8"))
        ctx_rules = {k: int(v) for k, v in raw.items()}

    if args.cve:
        return [Vuln(id=c.upper(), context=args.context) for c in args.cve]
    if args.kev_recent:
        if args.offline:
            parser.error(
                "--kev-recent interroge CISA KEV : incompatible avec --offline"
            )
        return load_kev_recent(args.kev_recent, args.refresh_kev, args.context)
    if not args.input:
        warn("aucune entrée fournie : jeu de démonstration utilisé")
        return load_mock(DEMO_VULNS, args.context)

    data = json.loads(args.input.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict) and "Results" in data:
        return load_trivy(data, args.context, ctx_rules)
    if isinstance(data, list):
        return load_mock(data, args.context)
    parser.error("format d'entrée non reconnu : ni rapport Trivy, ni liste")


def mark_unreachable(vulns: list[Vuln], ids: set[str]) -> None:
    for v in vulns:
        if v.id.upper() in ids or any(c.upper() in ids for c in v.cve_ids):
            v.unreachable = True


def enable_windows_ansi() -> None:
    """Active les séquences ANSI dans une console Windows (conhost)."""
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
    mode = ctypes.c_uint32()
    if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # VT processing


def wants_color(args: argparse.Namespace) -> bool:
    if args.format != "table" or args.no_color or os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        enable_windows_ansi()
    return True


def render(vulns: list[Vuln], fmt: str, use_color: bool) -> None:
    if fmt == "table":
        print_table(vulns, use_color)
        print_summary(vulns)
    elif fmt == "markdown":
        print_markdown(vulns)
    elif fmt == "csv":
        print_csv(vulns)
    else:
        print_json(vulns)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        epilog=MOCK_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "-i",
        "--input",
        type=Path,
        help="rapport JSON de Trivy ou liste mockée (défaut : jeu de démonstration)",
    )
    source.add_argument(
        "--cve",
        nargs="+",
        metavar="CVE-ID",
        help="CVE à analyser, récupérées en ligne (CVSS : NVD, KEV, EPSS)",
    )
    source.add_argument(
        "--kev-recent",
        type=int,
        metavar="N",
        help="analyser les N dernières CVE ajoutées au catalogue CISA KEV",
    )
    parser.add_argument(
        "-c",
        "--context",
        type=int,
        choices=(1, 2, 3),
        default=2,
        help="contexte par défaut de l'actif (défaut : 2)",
    )
    parser.add_argument(
        "--context-map",
        type=Path,
        help='JSON {"motif de Target": contexte}, ex. {"requirements/dev*": 1}',
    )
    parser.add_argument(
        "--unreachable",
        type=Path,
        help="fichier listant les CVE non atteignables, une par ligne (# commentaire)",
    )
    parser.add_argument(
        "--epss-threshold",
        type=float,
        default=0.10,
        help="EPSS à partir duquel l'exploitation est jugée probable (défaut : 0.10)",
    )
    parser.add_argument(
        "--offline", action="store_true", help="ne contacter aucune API"
    )
    parser.add_argument(
        "--refresh-kev", action="store_true", help="ignorer le cache CISA KEV"
    )
    parser.add_argument(
        "--no-nvd",
        action="store_true",
        help="ne pas interroger le NVD (CVSS inconnu : sévérité comptée à 1)",
    )
    parser.add_argument(
        "-f", "--format", choices=("table", "markdown", "csv", "json"), default="table"
    )
    parser.add_argument(
        "--no-color", action="store_true", help="désactiver les couleurs"
    )
    parser.add_argument(
        "--fail-on",
        choices=[p[0] for p in PRIORITIES[:-1]],
        help="code de sortie 1 si au moins une vulnérabilité atteint cette priorité",
    )
    args = parser.parse_args(argv)

    vulns = load_input(args, parser)
    vulns = deduplicate(vulns)
    if args.unreachable:
        mark_unreachable(vulns, read_id_list(args.unreachable))
    if not args.offline:
        if not use_system_certificates():
            warn(
                "truststore absent : certificats de Python utilisés "
                "(en cas d'erreur CERTIFICATE_VERIFY_FAILED : pip install truststore)"
            )
        enrich(vulns, args.refresh_kev, use_nvd=not args.no_nvd)
    score_all(vulns, args.epss_threshold, dt.date.today())
    render(vulns, args.format, use_color=wants_color(args))

    if args.fail_on:
        threshold = next(p[1] for p in PRIORITIES if p[0] == args.fail_on)
        if any(v.score >= threshold for v in vulns):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

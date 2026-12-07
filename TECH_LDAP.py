#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TECH_LDAP - Guide & simulateur avance du protocole LDAP
Auteur: genere pour demonstration educative
Usage:
    python TECH_LDAP.py                 # menu interactif (style)
    python TECH_LDAP.py --section all   # affiche tout le guide
    python TECH_LDAP.py --section demo  # demo simulation LDAP
    python TECH_LDAP.py --section commands
    python TECH_LDAP.py --check ldap://localhost:389  # test connexion (si ldap3 installe)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import platform
import re
import shutil
import socket
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# ----------------------------- Style (Rich fallback) -----------------------------
RICH_OK = False
try:
    from rich import box
    from rich.align import Align
    from rich.console import Console
    from rich.layout import Layout
    from rich.markdown import Markdown
    from rich.panel import Panel
    from rich.prompt import Prompt
    from rich.rule import Rule
    from rich.syntax import Syntax
    from rich.table import Table
    from rich.text import Text
    from rich.tree import Tree

    RICH_OK = True
    console = Console()
except Exception:
    console = None  # type: ignore

APP = "TECH_LDAP"
VERSION = "1.0.0"
TAGLINE = "Comprendre, tester et utiliser LDAP en profondeur"


def _cprint(text: str = "", style: str = "") -> None:
    if RICH_OK:
        console.print(text, style=style)
    else:
        # strip very simple rich tags for fallback
        clean = re.sub(r"\[/?[^\]]+\]", "", text)
        print(clean)


def _panel(content: Any, title: str = "", subtitle: str = "", border: str = "cyan") -> None:
    if RICH_OK:
        console.print(Panel(content, title=title, subtitle=subtitle, border_style=border, box=box.ROUNDED))
    else:
        line = "=" * 78
        print(line)
        if title:
            print(f"[ {title} ]")
        if isinstance(content, str):
            print(content)
        else:
            print(str(content))
        if subtitle:
            print(f"({subtitle})")
        print(line)


def _rule(title: str) -> None:
    if RICH_OK:
        console.print(Rule(f"[bold cyan]{title}[/bold cyan]"))
    else:
        print("\n" + "-" * 20 + f" {title} " + "-" * 20)


def _table(title: str, columns: List[str], rows: List[List[str]], styles: Optional[List[str]] = None) -> None:
    if RICH_OK:
        t = Table(title=title, box=box.SIMPLE_HEAVY, header_style="bold magenta", show_lines=False)
        for i, col in enumerate(columns):
            t.add_column(col, style=(styles[i] if styles and i < len(styles) else ""))
        for row in rows:
            t.add_row(*[str(x) for x in row])
        console.print(t)
    else:
        print(f"\n{title}")
        print(" | ".join(columns))
        print("-" * 78)
        for row in rows:
            print(" | ".join(str(x) for x in row))


def _syntax(code: str, lang: str = "bash", title: str = "") -> None:
    if RICH_OK:
        console.print(Panel(Syntax(code.strip(), lang, theme="monokai", word_wrap=True), title=title or lang, border_style="green"))
    else:
        if title:
            print(f"\n[{title}]")
        print(code.strip())
        print()


def _tree(title: str, items: List[Tuple[str, List[str]]]) -> None:
    if RICH_OK:
        tree = Tree(f"[bold yellow]{title}[/bold yellow]")
        for label, children in items:
            node = tree.add(f"[bold]{label}[/bold]")
            for child in children:
                node.add(child)
        console.print(tree)
    else:
        print(title)
        for label, children in items:
            print(f"  - {label}")
            for child in children:
                print(f"      * {child}")


def banner() -> None:
    art = r"""
  _______ ______ _____ _    _     _      _____          _____  
 |__   __|  ____/ ____| |  | |   | |    |  __ \   /\   |  __ \ 
    | |  | |__ | |    | |__| |   | |    | |  | | /  \  | |__) |
    | |  |  __|| |    |  __  |   | |    | |  | |/ /\ \ |  ___/ 
    | |  | |___| |____| |  | |   | |____| |__| / ____ \| |     
    |_|  |______\_____|_|  |_|   |______|_____/_/    \_\_|     
"""
    subtitle = f"{TAGLINE}  |  v{VERSION}  |  {platform.system()} {platform.release()}"
    if RICH_OK:
        console.print(Panel(Align.center(Text(art, style="bold cyan") + Text("\n" + subtitle, style="bold white")),
                            border_style="magenta", box=box.DOUBLE, title="[bold green]TECH_LDAP[/bold green]",
                            subtitle="LDAP • Directory Services • Security • Ops"))
    else:
        print(art)
        print(subtitle)
        print("=" * 78)


# ----------------------------- Donnees pedagogiques -----------------------------

LDAP_BASICS = [
    ["LDAP", "Lightweight Directory Access Protocol - protocole standard pour interroger/modifier un annuaire."],
    ["Annuaire", "Base hierarchique optimisee pour la lecture/recherche (identites, groupes, machines, politiques)."],
    ["DN", "Distinguished Name: identifiant unique d'une entree. Ex: uid=alice,ou=users,dc=example,dc=com"],
    ["RDN", "Relative Distinguished Name: composant local du DN. Ex: uid=alice"],
    ["DIT", "Directory Information Tree: arbre hierarchique des entrees (dc/ou/cn/uid...)."],
    ["Attribute", "Paire cle/valeur (cn, sn, mail, memberOf, uidNumber...). Multivalue possible."],
    ["ObjectClass", "Modele qui definit quels attributs sont obligatoires/optionnels (inetOrgPerson, posixAccount...)."],
    ["Schema", "Regles de l'annuaire: objectClasses, syntaxes d'attributs, matching rules."],
    ["Bind", "Authentification LDAP (anonymous, simple DN+password, SASL)."],
    ["Search", "Recherche avec base DN, scope (base/one/sub), filtre, attributs demandes."],
    ["LDIF", "LDAP Data Interchange Format: format texte pour importer/exporter des entrees."],
    ["Referral", "Redirection vers un autre serveur LDAP quand la donnee est ailleurs."],
    ["Replication", "Copie des donnees entre serveurs (ex: syncrepl OpenLDAP, multi-master)."],
]

LDAP_PORTS = [
    ["389/TCP", "LDAP clair (peut etre protege avec StartTLS)", "Dev/interne controle, puis StartTLS recommande"],
    ["636/TCP", "LDAPS (LDAP over TLS/SSL)", "Production / securise par defaut"],
    ["389+StartTLS", "LDAP puis upgrade TLS sur le meme port", "Standard moderne courant"],
    ["3268/3269", "Global Catalog AD (GC/GC SSL)", "Environnements Microsoft Active Directory"],
]

LDAP_OPERATIONS = [
    ["Bind", "S'authentifier", "ldapwhoami / bind DN + mot de passe"],
    ["Search", "Lire/rechercher des entrees", "ldapsearch -b 'dc=example,dc=com' '(uid=alice)'"],
    ["Compare", "Tester une valeur d'attribut", "ldapcompare 'uid=alice,...' 'mail:alice@example.com'"],
    ["Add", "Ajouter une entree", "ldapadd -f user.ldif"],
    ["Modify", "Modifier attributs", "ldapmodify -f change.ldif"],
    ["ModDN/Rename", "Renommer/deplacer une entree", "ldapmodrdn"],
    ["Delete", "Supprimer une entree", "ldapdelete 'uid=alice,...'"],
    ["Unbind", "Fermer la session", "Fin de connexion"],
    ["Extended", "Operations etendues (ex: StartTLS, passwd)", "ldapexop / ldappasswd"],
    ["Abandon", "Annuler une operation en cours", "Rare en usage manuel"],
]

USE_CASES = [
    ("Authentification centralisee", ["Linux/Unix login (SSSD, PAM, NSS)", "Applications internes", "VPN / Wi-Fi (RADIUS + LDAP)"]),
    ("Annuaire d'entreprise", ["Active Directory (LDAP/Kerberos)", "OpenLDAP", "Gestion des utilisateurs et groupes"]),
    ("SSO / IAM", ["Keycloak, Okta, FusionAuth (backend LDAP)", "Provisioning comptes", "Mapping roles/groupes"]),
    ("Messagerie & collaboration", ["Carnets d'adresses", "Postfix/Dovecot/Zimbra", "Resolution des contacts"]),
    ("Infrastructure & reseau", ["Serveurs, imprimantes, certificats", "Configuration centralisee", "Inventaire d'objets"]),
    ("Applications metier", ["ERP/CRM/Portails", "Controle d'acces base sur groupes LDAP", "Recherche de profils"]),
]

INSTALL_GUIDE = {
    "Linux (Debian/Ubuntu)": [
        "sudo apt update",
        "sudo apt install -y slapd ldap-utils",
        "sudo dpkg-reconfigure slapd   # configuration initiale (domain, admin password)",
        "sudo systemctl status slapd",
        "sudo ss -lntp | grep 389      # verifier le port",
    ],
    "Linux (RHEL/CentOS/Fedora)": [
        "sudo dnf install -y openldap-servers openldap-clients",
        "sudo systemctl enable --now slapd",
        "sudo slaptest -u               # verifier la config",
    ],
    "Windows (client/outils)": [
        "# Option 1: RSAT (Active Directory tools) via Settings > Optional Features",
        "# Option 2: OpenLDAP client via WSL: wsl --install puis apt install ldap-utils",
        "# Option 3: Sysinternals AD Explorer (GUI) pour explorer AD/LDAP",
        "# Option 4: Python ldap3 (cross-platform): pip install ldap3",
    ],
    "macOS": [
        "brew install openldap",
        "# outils disponibles: ldapsearch, ldapadd, ldapmodify (souvent prefixes /opt/homebrew/opt/openldap/bin)",
    ],
    "Python (ce script)": [
        "python -m venv .venv",
        "# Windows: .venv\\Scripts\\activate",
        "# Linux/macOS: source .venv/bin/activate",
        "pip install -r requirements.txt",
        "python TECH_LDAP.py",
    ],
}

COMMANDS = [
    ("Tester la connexion / whoami", """# Anonyme
ldapwhoami -x -H ldap://localhost:389

# Bind simple (authentifie)
ldapwhoami -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W"""),
    ("Recherche (ldapsearch)", """# Rechercher tous les utilisateurs (scope subtree)
ldapsearch -x -H ldap://localhost:389 \
  -D "cn=admin,dc=example,dc=com" -W \
  -b "ou=users,dc=example,dc=com" \
  -s sub "(objectClass=inetOrgPerson)" cn mail uid

# Filtre AND / OR / NOT
# (&(objectClass=person)(uid=alice))
# (|(uid=alice)(uid=bob))
# (!(uid=admin))"""),
    ("Ajouter une entree (ldapadd)", """# fichier user.ldif
cat > user.ldif << 'LDIF'
dn: uid=alice,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
objectClass: top
cn: Alice Martin
sn: Martin
uid: alice
mail: alice@example.com
userPassword: {SSHA}remplacer_par_un_hash
LDIF

ldapadd -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W -f user.ldif"""),
    ("Modifier une entree (ldapmodify)", """# fichier modify.ldif
cat > modify.ldif << 'LDIF'
dn: uid=alice,ou=users,dc=example,dc=com
changetype: modify
replace: mail
mail: alice.martin@example.com
-
add: telephoneNumber
telephoneNumber: +33 1 23 45 67 89
LDIF

ldapmodify -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W -f modify.ldif"""),
    ("Supprimer / renommer", """# Supprimer
ldapdelete -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W \
  "uid=alice,ou=users,dc=example,dc=com"

# Renommer (ModRDN)
ldapmodrdn -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W \
  "uid=alice,ou=users,dc=example,dc=com" "uid=alice.m" """),
    ("Mot de passe (ldappasswd)", """ldappasswd -x -H ldap://localhost:389 \
  -D "cn=admin,dc=example,dc=com" -W \
  -S "uid=alice,ou=users,dc=example,dc=com" """),
    ("LDAPS / StartTLS", """# StartTLS (port 389)
ldapsearch -x -ZZ -H ldap://localhost:389 -b "dc=example,dc=com" -s base "(objectClass=*)"

# LDAPS (port 636)
ldapsearch -x -H ldaps://localhost:636 -b "dc=example,dc=com" -s base "(objectClass=*)"

# Forcer confiance CA (client)
# export LDAPTLS_CACERT=/etc/ssl/certs/ca.pem"""),
    ("Verification service OpenLDAP (serveur Linux)", """sudo slapcat -n 1                 # dump base locale
sudo slaptest -u                  # valider config
sudo systemctl status slapd
sudo journalctl -u slapd -n 50
ss -lntp | grep -E '389|636'      # ports en ecoute"""),
]

RESOURCES = [
    ["Serveur annuaire", "OpenLDAP (slapd), Active Directory, 389 Directory Server, FreeIPA"],
    ["Ports reseau", "389/TCP (LDAP/StartTLS), 636/TCP (LDAPS), GC AD 3268/3269"],
    ["DNS", "Resolution du serveur LDAP, SRV records (_ldap._tcp), nom coherent avec certificat"],
    ["Certificats TLS", "CA, certificat serveur, chaine complete, SAN correct, horloge NTP synchronisee"],
    ["Schema", "ObjectClasses/attributs adaptes (inetOrgPerson, posixAccount, custom schema)"],
    ["Comptes de service", "Bind DN applicatif a privileges minimaux (lecture seule si possible)"],
    ["ACL / permissions", "Regles d'acces (qui peut lire/ecrire quoi), separation admin/user"],
    ["Sauvegarde", "slapcat/backup regulier, test de restauration, replication si HA"],
    ["Monitoring", "Logs, latence, replication, certificats expirants, health checks"],
    ["Clients/libs", "ldap-utils, ldap3 (Python), python-ldap, SSSD, Apache Directory Studio"],
]

SECURITY = [
    ["Ne jamais utiliser Simple Bind en clair", "Utiliser LDAPS ou StartTLS pour proteger les identifiants."],
    ["Mots de passe hashes", "Stocker avec SSHA/Argon2/bcrypt selon support; jamais en clair."],
    ["Principe du moindre privilege", "Compte applicatif en lecture seule sur les branches necessaires."],
    ["ACL strictes", "Limiter l'acces aux attributs sensibles (userPassword, attributes RH)."],
    ["Filtrage entree", "Echapper les filtres LDAP pour eviter l'injection LDAP."],
    ["Audit & logs", "Tracer binds, echecs, modifications sensibles."],
    ["MFA/SSO", "LDAP comme annuaire + IdP (Keycloak/AD FS) pour politiques fortes."],
]

TROUBLESHOOT = [
    ["Can't contact LDAP server", "Verifier IP/port/DNS/firewall, service slapd, ecoute 389/636."],
    ["Invalid credentials (49)", "DN ou mot de passe incorrect, compte verrouille, base DN mauvaise."],
    ["No such object (32)", "DN/base incorrect, entree inexistante, mauvais suffix."],
    ["Insufficient access (50)", "ACL refuse l'operation; tester avec admin puis ajuster ACL."],
    ["TLS/Certificate error", "CA non approuvee, CN/SAN invalide, certificat expire, horloge decalee."],
    ["Size limit exceeded (4)", "Pagination/limits serveur; utiliser paged results (ldapsearch -E pr=500/noprompt)."],
    ["Filter syntax error", "Parentheses manquantes, caracteres non echappes (* ( ) \\ NUL)."],
]

GLOSSARY_FILTER = r"""
Filtres LDAP (RFC 4515) - exemples:
  (uid=alice)                         egalite
  (cn=Alice*)                         prefixe
  (uidNumber>=1000)                   comparaison
  (&(objectClass=person)(sn=Martin))  AND
  (|(uid=alice)(uid=bob))             OR
  (!(objectClass=computer))           NOT

Echappement des caracteres speciaux dans un filtre:
  *  -> \2a    (  -> \28    ) -> \29    \ -> \5c    NUL -> \00
"""


# ----------------------------- Simulation LDAP -----------------------------

def ldap_escape_filter(value: str) -> str:
    """Echappe une valeur pour un filtre LDAP (protection injection LDAP)."""
    out = []
    for ch in value:
        code = ord(ch)
        if ch in ('*', '(', ')', '\\', '\x00'):
            out.append(f"\\{code:02x}")
        elif code < 0x20 or code >= 0x7F:
            # echappage basique UTF-8 bytes
            for b in ch.encode('utf-8'):
                out.append(f"\\{b:02x}")
        else:
            out.append(ch)
    return ''.join(out)


@dataclass
class LdapEntry:
    dn: str
    attrs: Dict[str, List[str]]

    def get(self, name: str) -> List[str]:
        for k, v in self.attrs.items():
            if k.lower() == name.lower():
                return v
        return []

    def to_ldif(self) -> str:
        lines = [f"dn: {self.dn}"]
        for k, vals in self.attrs.items():
            for v in vals:
                lines.append(f"{k}: {v}")
        return "\n".join(lines)


class FakeLDAPDirectory:
    """Mini annuaire en memoire pour demontrer les operations LDAP sans serveur."""

    def __init__(self) -> None:
        self.base_dn = "dc=example,dc=com"
        self.entries: Dict[str, LdapEntry] = {}
        self._seed()
        self.bound_dn: Optional[str] = None

    def _add(self, dn: str, **attrs: Any) -> None:
        norm = {k: (v if isinstance(v, list) else [str(v)]) for k, v in attrs.items()}
        self.entries[dn.lower()] = LdapEntry(dn=dn, attrs=norm)

    def _seed(self) -> None:
        b = self.base_dn
        self._add(f"dc=example,{b.split(',',1)[1]}", objectClass=["top", "dcObject", "organization"], dc="example", o="Example Corp")
        # NOTE: above creates dc=example,dc=com properly; fix base handling
        self.entries.clear()
        self._add(b, objectClass=["top", "dcObject", "organization"], dc="example", o="Example Corp", description="Racine de l'annuaire")
        self._add(f"ou=users,{b}", objectClass=["top", "organizationalUnit"], ou="users", description="Utilisateurs")
        self._add(f"ou=groups,{b}", objectClass=["top", "organizationalUnit"], ou="groups", description="Groupes")
        self._add(f"ou=services,{b}", objectClass=["top", "organizationalUnit"], ou="services", description="Comptes techniques")
        self._add(
            f"uid=alice,ou=users,{b}",
            objectClass=["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"],
            cn="Alice Martin", sn="Martin", givenName="Alice", uid="alice",
            mail="alice@example.com", uidNumber="10001", gidNumber="10000",
            homeDirectory="/home/alice", loginShell="/bin/bash", memberOf=[f"cn=dev,ou=groups,{b}"],
        )
        self._add(
            f"uid=bob,ou=users,{b}",
            objectClass=["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"],
            cn="Bob Dupont", sn="Dupont", givenName="Bob", uid="bob",
            mail="bob@example.com", uidNumber="10002", gidNumber="10000",
            homeDirectory="/home/bob", loginShell="/bin/bash", memberOf=[f"cn=admins,ou=groups,{b}"],
        )
        self._add(
            f"uid=svc-app,ou=services,{b}",
            objectClass=["top", "person", "organizationalPerson", "inetOrgPerson"],
            cn="Service App", sn="Service", uid="svc-app",
            mail="svc-app@example.com", description="Compte applicatif lecture seule",
        )
        self._add(
            f"cn=dev,ou=groups,{b}",
            objectClass=["top", "groupOfNames"], cn="dev",
            member=[f"uid=alice,ou=users,{b}"], description="Developpeurs",
        )
        self._add(
            f"cn=admins,ou=groups,{b}",
            objectClass=["top", "groupOfNames"], cn="admins",
            member=[f"uid=bob,ou=users,{b}"], description="Administrateurs",
        )

    # ---- operations ----
    def bind(self, dn: str, password: str) -> Tuple[bool, str]:
        # Simulation: accepte anonymous ou admin avec mot de passe "admin" ou tout bind non vide pour demo.
        if dn == "" and password == "":
            self.bound_dn = None
            return True, "Bind anonyme reussi (lecture limitee en vrai LDAP)."
        key = dn.lower()
        if not password:
            return False, "49 Invalid credentials: mot de passe vide."
        # demo rule: accepter admin (meme si DN pas stocke comme entree) ou tout DN existant avec mdp
        if "admin" in key or password in ("admin", "password", "secret"):
            self.bound_dn = dn
            return True, f"Bind reussi en tant que: {dn}"
        if key not in self.entries:
            return False, "49 Invalid credentials: DN introuvable."
        self.bound_dn = dn
        return True, f"Bind reussi (simulation) en tant que: {dn}"

    def _in_scope(self, dn: str, base: str, scope: str) -> bool:
        dn_l = dn.lower()
        base_l = base.lower()
        if scope == "base":
            return dn_l == base_l
        if scope == "one":
            if not dn_l.endswith(base_l) or dn_l == base_l:
                return False
            # exactly one level under base
            prefix = dn_l[: -(len(base_l) + 1)]  # remove ,base
            return "," not in prefix
        # sub
        return dn_l == base_l or dn_l.endswith("," + base_l)

    def _match_filter(self, entry: LdapEntry, flt: str) -> bool:
        flt = flt.strip()
        if not flt:
            return True
        # simple parser for demo: supports (attr=value), (attr=*prefix*), (&(...)(...)), (|(...)(...)), (!(...))
        if flt.startswith('(') and flt.endswith(')'):
            inner = flt[1:-1]
        else:
            inner = flt

        if inner.startswith('&'):
            parts = self._split_filter_parts(inner[1:])
            return all(self._match_filter(entry, p) for p in parts)
        if inner.startswith('|'):
            parts = self._split_filter_parts(inner[1:])
            return any(self._match_filter(entry, p) for p in parts)
        if inner.startswith('!'):
            parts = self._split_filter_parts(inner[1:])
            return not (parts and self._match_filter(entry, parts[0]))

        # attr op value
        for op in (">=", "<=", "~=", "="):
            if op in inner:
                attr, value = inner.split(op, 1)
                attr = attr.strip()
                value = value.strip()
                values = [v.lower() for v in entry.get(attr)]
                needle = value.lower()
                if op == "=":
                    if "*" in needle:
                        # wildcard to regex
                        pat = "^" + re.escape(needle).replace("\\*", ".*") + "$"
                        return any(re.match(pat, v) for v in values)
                    return needle in values
                if op == ">=":
                    return any(v >= needle for v in values)
                if op == "<=":
                    return any(v <= needle for v in values)
                if op == "~=":
                    return needle in values
        # presence (attr=*)
        if inner.endswith("=*") and "=" in inner:
            attr = inner.split("=", 1)[0]
            return len(entry.get(attr)) > 0
        return False

    def _split_filter_parts(self, s: str) -> List[str]:
        parts = []
        depth = 0
        start = None
        for i, ch in enumerate(s):
            if ch == '(':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0 and start is not None:
                    parts.append(s[start:i + 1])
                    start = None
        return parts

    def search(self, base_dn: str, scope: str, flt: str, attrs: Optional[List[str]] = None) -> List[LdapEntry]:
        base = base_dn.lower()
        if base not in self.entries and base != self.base_dn.lower():
            # allow search base under existing tree only if valid
            found = any(self._in_scope(dn, base, "sub") for dn in self.entries)
            if not found:
                raise KeyError("32 No such object: base DN introuvable")
        results = []
        for dn, entry in self.entries.items():
            if not self._in_scope(dn, base_dn, scope):
                continue
            if self._match_filter(entry, flt):
                if attrs:
                    attrs_lower = [a.lower() for a in attrs]
                    want_all = '*' in attrs
                    filtered = {k: v for k, v in entry.attrs.items() if want_all or k.lower() in attrs_lower}
                    results.append(LdapEntry(dn=entry.dn, attrs=filtered))
                else:
                    results.append(entry)
        # stable order
        results.sort(key=lambda e: e.dn)
        return results

    def add(self, entry: LdapEntry) -> Tuple[bool, str]:
        key = entry.dn.lower()
        if key in self.entries:
            return False, "68 Entry already exists"
        self.entries[key] = entry
        return True, f"Entree ajoutee: {entry.dn}"

    def delete(self, dn: str) -> Tuple[bool, str]:
        key = dn.lower()
        if key not in self.entries:
            return False, "32 No such object"
        # prevent deleting non-leaf in a simple way
        for other in self.entries:
            if other != key and other.endswith("," + key):
                return False, "66 Not allowed on non-leaf (l'entree a des enfants)"
        del self.entries[key]
        return True, f"Entree supprimee: {dn}"

    def modify(self, dn: str, action: str, attr: str, values: List[str]) -> Tuple[bool, str]:
        key = dn.lower()
        if key not in self.entries:
            return False, "32 No such object"
        entry = self.entries[key]
        attrs_lower = {k.lower(): k for k in entry.attrs}
        real = attrs_lower.get(attr.lower(), attr)
        if action == "replace":
            entry.attrs[real] = values
        elif action == "add":
            existing = entry.attrs.get(real, [])
            for v in values:
                if v not in existing:
                    existing.append(v)
            entry.attrs[real] = existing
        elif action == "delete":
            if real in entry.attrs:
                if not values:
                    del entry.attrs[real]
                else:
                    entry.attrs[real] = [v for v in entry.attrs[real] if v not in values]
                    if not entry.attrs[real]:
                        del entry.attrs[real]
        else:
            return False, "Protocol error: action modify invalide"
        return True, f"Modification {action} sur {dn} ({attr})"

    def compare(self, dn: str, attr: str, value: str) -> Tuple[bool, str]:
        key = dn.lower()
        if key not in self.entries:
            return False, "32 No such object"
        entry = self.entries[key]
        ok = value.lower() in [v.lower() for v in entry.get(attr)]

        return ok, "Compare TRUE" if ok else "Compare FALSE"


# ----------------------------- Rendu des sections -----------------------------

def show_basics() -> None:
    _rule("1. C'est quoi LDAP ?")
    _panel(
        "LDAP (Lightweight Directory Access Protocol) est un protocole standard (TCP/IP) pour acceder a un annuaire.\n"
        "Il est optimise pour: lecture frequente, recherche rapide, structure hierarchique, gestion d'identites.\n\n"
        "LDAP n'est PAS une base SQL. On ne fait pas des JOIN; on fait des recherches (search) sur un arbre (DIT)\n"
        "avec des filtres comme (uid=alice) ou (&(objectClass=person)(sn=Martin)).",
        title="Definition",
        border="cyan",
    )
    _table("Concepts cles", ["Terme", "Description"], LDAP_BASICS, styles=["bold cyan", "white"])
    _table("Ports / modes", ["Port/Mode", "Description", "Usage"], LDAP_PORTS, styles=["bold green", "white", "yellow"])
    _table("Operations LDAP", ["Operation", "Role", "Exemple"], LDAP_OPERATIONS, styles=["bold magenta", "white", "dim"])


def show_where_used() -> None:
    _rule("2. Ou est utilise LDAP ?")
    _tree("Cas d'usage concrets", USE_CASES)
    _panel(
        "Exemples reels:\n"
        "- Une entreprise utilise Active Directory (compatible LDAP) pour les comptes Windows, VPN, Wi-Fi, postes.\n"
        "- Une appli web valide les utilisateurs via un bind LDAP ou via Keycloak connecte a LDAP.\n"
        "- Des serveurs Linux utilisent SSSD + LDAP pour centraliser les comptes SSH/sudo.\n"
        "- Un serveur mail utilise LDAP comme carnet d'adresses et source d'utilisateurs.",
        title="En pratique",
        border="blue",
    )


def show_dit() -> None:
    _rule("3. Structure d'un annuaire (DIT)")
    if RICH_OK:
        tree = Tree("[bold yellow]dc=example,dc=com[/bold yellow] (base DN)")
        ou_users = tree.add("[bold]ou=users[/bold]")
        ou_users.add("uid=alice  (inetOrgPerson, posixAccount)")
        ou_users.add("uid=bob")
        ou_groups = tree.add("[bold]ou=groups[/bold]")
        ou_groups.add("cn=dev   (groupOfNames) -> member: uid=alice,...")
        ou_groups.add("cn=admins")
        ou_services = tree.add("[bold]ou=services[/bold]")
        ou_services.add("uid=svc-app (compte technique)")
        console.print(tree)
    else:
        print("dc=example,dc=com")
        print("  ou=users")
        print("    uid=alice")
        print("    uid=bob")
        print("  ou=groups")
        print("    cn=dev")
        print("    cn=admins")
        print("  ou=services")
        print("    uid=svc-app")
    _syntax(
        """dn: uid=alice,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
objectClass: posixAccount
cn: Alice Martin
sn: Martin
uid: alice
mail: alice@example.com
uidNumber: 10001
gidNumber: 10000
homeDirectory: /home/alice
loginShell: /bin/bash""",
        "yaml",
        "Exemple d'entree LDIF",
    )


def show_install() -> None:
    _rule("4. Comment installer LDAP (serveur/client)")
    for os_name, cmds in INSTALL_GUIDE.items():
        _syntax("\n".join(cmds), "bash", os_name)
    _panel(
        "Note importante:\n"
        "- 'slapd' = serveur OpenLDAP. 'ldap-utils' = clients (ldapsearch, ldapadd...).\n"
        "- Sur Windows, on utilise souvent Active Directory (serveur) ou des clients (RSAT/WSL/ldap3).\n"
        "- Pour tester sans serveur local, ce script inclut une simulation complete en memoire.",
        title="Conseils installation",
        border="yellow",
    )


def show_commands() -> None:
    _rule("5. Commandes utiles (terminal)")
    for title, cmd in COMMANDS:
        _syntax(cmd, "bash", title)
    _panel(GLOSSARY_FILTER.strip(), title="Filtres LDAP & echappement", border="magenta")


def show_resources() -> None:
    _rule("6. Ressources necessaires pour LDAP")
    _table("Ressources / prerequis", ["Ressource", "Details"], RESOURCES, styles=["bold cyan", "white"])
    _table("Securite (indispensable)", ["Bonne pratique", "Pourquoi"], SECURITY, styles=["bold red", "white"])


def show_troubleshoot() -> None:
    _rule("7. Depannage / verification")
    _table("Erreurs frequentes", ["Symptome / code", "Piste de resolution"], TROUBLESHOOT, styles=["bold yellow", "white"])
    _syntax(
        """# Checklist rapide
# 1) DNS / resolution
nslookup ldap.example.com

# 2) Port ouvert
# Linux:
nc -vz ldap.example.com 389
nc -vz ldap.example.com 636
# Windows PowerShell:
Test-NetConnection ldap.example.com -Port 389

# 3) Certificat LDAPS
openssl s_client -connect ldap.example.com:636 -showcerts

# 4) Test bind + recherche
ldapsearch -x -H ldap://ldap.example.com -D "cn=admin,dc=example,dc=com" -W -b "dc=example,dc=com" -s base "(objectClass=*)"

# 5) Logs serveur
sudo journalctl -u slapd -f""",
        "bash",
        "Checklist diagnostic",
    )


def show_verify_local() -> None:
    _rule("8. Verifier depuis ce terminal (local)")
    checks = []
    checks.append(["Python", sys.version.split()[0], "OK"])
    try:
        import ldap3  # type: ignore
        ver = getattr(ldap3, "__version__", "installe")
        checks.append(["ldap3 (Python)", str(ver), "OK - support LDAP reel"])
    except Exception:
        checks.append(["ldap3 (Python)", "non installe", "Optionnel - pip install ldap3"])
    for tool in ["ldapsearch", "ldapwhoami", "ldapadd", "ldapmodify", "ldapdelete", "slapcat"]:
        path_t = shutil.which(tool)
        checks.append([tool, path_t or "introuvable", "OK" if path_t else "Non present sur ce systeme"])
    for port in (389, 636):
        ok = _port_open("127.0.0.1", port, timeout=0.4)
        checks.append([f"localhost:{port}", "ouvert" if ok else "ferme/non ecoute", "OK" if ok else "Normal si pas de serveur LDAP local"])
    _table("Etat de l'environnement", ["Element", "Valeur", "Statut"], checks, styles=["bold cyan", "white", "green"])


def _port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def show_python_examples() -> None:
    _rule("9. Exemples Python (ldap3)")
    code = r"""
from ldap3 import Server, Connection, ALL, SUBTREE, Tls, MODIFY_REPLACE
import ssl

# Connexion LDAPS
tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
server = Server("ldaps://ldap.example.com:636", use_ssl=True, get_info=ALL, tls=tls)
conn = Connection(server, user="cn=admin,dc=example,dc=com", password="Secret", auto_bind=True)

# Recherche
conn.search(
    search_base="ou=users,dc=example,dc=com",
    search_filter="(&(objectClass=inetOrgPerson)(uid=alice))",
    search_scope=SUBTREE,
    attributes=["cn", "mail", "uid"]
)
for entry in conn.entries:
    print(entry.entry_dn, entry.mail)

# Ajout
conn.add("uid=alice,ou=users,dc=example,dc=com",
         attributes={
             "objectClass": ["inetOrgPerson", "person", "top"],
             "cn": "Alice Martin",
             "sn": "Martin",
             "uid": "alice",
             "mail": "alice@example.com"
         })

# Modification
conn.modify("uid=alice,ou=users,dc=example,dc=com",
            {"mail": [(MODIFY_REPLACE, ["alice.martin@example.com"])]})

# Suppression
conn.delete("uid=alice,ou=users,dc=example,dc=com")
conn.unbind()
"""
    _syntax(code, "python", "Python ldap3 - CRUD LDAP")


def run_demo() -> None:
    _rule("10. DEMO SIMULATION LDAP (sans serveur)")
    d = FakeLDAPDirectory()
    _panel(
        f"Base DN: {d.base_dn}\n"
        "Cette demo simule un annuaire LDAP en memoire pour comprendre les operations.\n"
        "Aucun serveur LDAP reel n'est requis.",
        title="Simulation locale",
        border="green",
    )

    ok, msg = d.bind(f"cn=admin,{d.base_dn}", "admin")
    _panel(msg, title="BIND", border="green" if ok else "red")

    results = d.search(f"ou=users,{d.base_dn}", "sub", "(objectClass=inetOrgPerson)", ["cn", "uid", "mail"])
    _table("SEARCH ou=users (sub) filter=(objectClass=inetOrgPerson)", ["DN", "cn", "uid", "mail"],
           [[r.dn, ";".join(r.get("cn")), ";".join(r.get("uid")), ";".join(r.get("mail"))] for r in results],
           styles=["cyan", "white", "white", "yellow"])

    results2 = d.search(d.base_dn, "sub", "(&(objectClass=inetOrgPerson)(uid=alice))", ["cn", "mail", "memberOf"])
    _panel("\n\n".join(r.to_ldif() for r in results2) or "(aucun resultat)", title="SEARCH filtre AND uid=alice", border="blue")

    ok_cmp, msg_cmp = d.compare(f"uid=alice,ou=users,{d.base_dn}", "mail", "alice@example.com")
    _panel(msg_cmp, title="COMPARE mail=alice@example.com", border="green" if ok_cmp else "red")

    new_dn = f"uid=charlie,ou=users,{d.base_dn}"
    ok_add, msg_add = d.add(LdapEntry(new_dn, {
        "objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson"],
        "cn": ["Charlie Leroy"], "sn": ["Leroy"], "uid": ["charlie"], "mail": ["charlie@example.com"],
    }))
    _panel(msg_add, title="ADD", border="green" if ok_add else "red")

    ok_mod, msg_mod = d.modify(new_dn, "replace", "mail", ["charlie.leroy@example.com"])
    _panel(msg_mod, title="MODIFY replace mail", border="green" if ok_mod else "red")

    res3 = d.search(new_dn, "base", "(objectClass=*)")
    _panel("\n".join(r.to_ldif() for r in res3), title="SEARCH base (apres modify)", border="magenta")

    ok_del, msg_del = d.delete(new_dn)
    _panel(msg_del, title="DELETE", border="green" if ok_del else "red")

    malicious = "alice)(|(uid=*"
    safe = ldap_escape_filter(malicious)
    _panel(
        f"Entree utilisateur non fiable: {malicious}\n"
        f"Filtre construit sans echappement (DANGEREUX): (uid={malicious})\n"
        f"Filtre securise (echappe): (uid={safe})\n\n"
        "Toujours echapper les valeurs avant de construire un filtre LDAP.",
        title="Securite: protection injection LDAP",
        border="red",
    )


def show_how_it_works() -> None:
    _rule("Comment fonctionne LDAP (flux)")
    steps = [
        ["1. Connexion TCP", "Le client ouvre une connexion vers le serveur LDAP (389/636)."],
        ["2. StartTLS (optionnel)", "Sur 389, le client peut upgrader en TLS avant d'envoyer des secrets."],
        ["3. Bind", "Le client s'authentifie (anonymous, simple DN+password, SASL/GSSAPI)."],
        ["4. Operation", "Search/Add/Modify/Delete/Compare selon les droits (ACL)."],
        ["5. Reponse", "Le serveur renvoie result codes (0 success, 32 no such object, 49 invalid credentials...)."],
        ["6. Unbind/Close", "La session est fermee."],
    ]
    _table("Flux LDAP", ["Etape", "Description"], steps, styles=["bold cyan", "white"])
    _syntax(
        """Client                           Serveur LDAP
  |  --- TCP connect 389/636 --->   |
  |  --- StartTLS (opt) -------->   |
  |  <-- TLS OK -----------------   |
  |  --- Bind Request ---------->   |  (DN + password / SASL)
  |  <-- Bind Response (0) ------   |
  |  --- Search Request -------->   |  base=ou=users,dc=example,dc=com
  |                                 |  scope=sub
  |                                 |  filter=(uid=alice)
  |  <-- Search Entry ----------    |
  |  <-- Search Result Done -----   |
  |  --- Unbind ---------------->   |""",
        "text",
        "Sequence simplifiee",
    )


def show_all() -> None:
    banner()
    show_basics()
    show_where_used()
    show_how_it_works()
    show_dit()
    show_install()
    show_commands()
    show_resources()
    show_verify_local()
    show_python_examples()
    show_troubleshoot()
    run_demo()
    _panel(
        "Fin du guide TECH_LDAP. Utilise --section <nom> pour afficher une partie precise.\n"
        "Exemples: --section demo | commands | install | verify | resources | troubleshoot",
        title="Termine",
        border="green",
    )


# ----------------------------- Verification LDAP reel (optionnelle) -----------------------------

def check_real_ldap(uri: str, bind_dn: str = "", password: str = "", base_dn: str = "") -> int:
    _rule("Verification LDAP reel")
    _panel(f"URI: {uri}\nBind DN: {bind_dn or '(anonyme)'}\nBase DN: {base_dn or '(auto/RootDSE)'}", title="Test connexion", border="cyan")
    try:
        from ldap3 import Server, Connection, ALL
    except Exception:
        _panel(
            "Le module 'ldap3' n'est pas installe.\n"
            "Installe-le avec: pip install ldap3\n"
            "Puis relance: python TECH_LDAP.py --check ldap://localhost:389",
            title="ldap3 manquant",
            border="red",
        )
        return 2

    try:
        server = Server(uri, get_info=ALL, connect_timeout=5)
        conn = Connection(server, user=bind_dn or None, password=password or None, auto_bind=False, receive_timeout=5)
        ok = conn.bind()
        if not ok:
            _panel(f"Echec bind: {conn.result}", title="Bind KO", border="red")
            return 1
        _panel(f"Bind OK\nServer: {server}\nResult: {conn.result}", title="Connexion", border="green")
        try:
            info = server.info
            naming = []
            if info and getattr(info, "naming_contexts", None):
                naming = list(info.naming_contexts)
            _panel("Naming contexts: " + (", ".join(naming) if naming else "(non fourni)"), title="RootDSE", border="blue")
            if not base_dn and naming:
                base_dn = naming[0]
        except Exception:
            pass
        if base_dn:
            conn.search(search_base=base_dn, search_filter="(objectClass=*)", search_scope="BASE", attributes=["*"])
            if conn.entries:
                entry = conn.entries[0]
                attrs = list(entry.entry_attributes_as_dict.keys())[:12]
                _panel(f"Base lisible: {base_dn}\nAttributs (extrait): {', '.join(attrs)}", title="Search base OK", border="green")
            else:
                _panel(f"Aucune entree retournee pour la base: {base_dn}", title="Search", border="yellow")
        try:
            who = conn.extend.standard.who_am_i()
            _panel(f"whoami: {who}", title="WhoAmI", border="magenta")
        except Exception:
            pass
        conn.unbind()
        return 0
    except Exception as e:
        _panel(f"Erreur: {e}", title="Echec connexion LDAP", border="red")
        return 1


# ----------------------------- Menu interactif -----------------------------

MENU = [
    ("1", "Bases LDAP (definitions, ports, operations)", "basics"),
    ("2", "Ou est utilise LDAP", "use"),
    ("3", "Comment LDAP fonctionne (flux)", "flow"),
    ("4", "Structure DIT + exemple LDIF", "dit"),
    ("5", "Installation (Linux/Windows/macOS/Python)", "install"),
    ("6", "Commandes terminal (ldapsearch/add/modify...)", "commands"),
    ("7", "Ressources necessaires + securite", "resources"),
    ("8", "Verifier depuis le terminal (outils/ports)", "verify"),
    ("9", "Exemples Python ldap3", "python"),
    ("10", "Depannage / erreurs courantes", "troubleshoot"),
    ("11", "DEMO simulation LDAP (sans serveur)", "demo"),
    ("12", "Tout afficher", "all"),
    ("0", "Quitter", "quit"),
]


def interactive_menu() -> None:
    banner()
    _panel(
        "Menu interactif TECH_LDAP. Choisis une section pour apprendre le protocole LDAP.\n"
        "Astuce: lance aussi `python TECH_LDAP.py --section demo` pour la simulation.",
        title="Bienvenue",
        border="cyan",
    )
    actions = {
        "basics": show_basics,
        "use": show_where_used,
        "flow": show_how_it_works,
        "dit": show_dit,
        "install": show_install,
        "commands": show_commands,
        "resources": show_resources,
        "verify": show_verify_local,
        "python": show_python_examples,
        "troubleshoot": show_troubleshoot,
        "demo": run_demo,
        "all": show_all,
    }
    while True:
        _rule("MENU")
        _table("Sections", ["N", "Description", "Cle"], [list(x) for x in MENU], styles=["bold green", "white", "dim"])
        if RICH_OK:
            choice = Prompt.ask("[bold cyan]Choix[/bold cyan]", default="12").strip()
        else:
            choice = input("Choix [12]: ").strip() or "12"
        selected = None
        for n, _, key in MENU:
            if choice == n or choice.lower() == key:
                selected = key
                break
        if selected is None:
            _panel("Choix invalide. Exemple: 11 ou demo", border="red")
            continue
        if selected == "quit":
            _panel("Au revoir.", border="green")
            return
        if selected == "all":
            show_all()
        else:
            banner()
            actions[selected]()
        if RICH_OK:
            again = Prompt.ask("\n[bold]Retour au menu ?[/bold]", choices=["o", "n"], default="o")
        else:
            again = (input("\nRetour au menu ? [o/n]: ").strip().lower() or "o")
        if again.lower().startswith("n"):
            _panel("Fin. Bonne pratique LDAP !", border="green")
            return


# ----------------------------- CLI -----------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="TECH_LDAP.py",
        description="TECH_LDAP - Guide avance sur le protocole LDAP (cours + commandes + simulation).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
Exemples:
  python TECH_LDAP.py
  python TECH_LDAP.py --section all
  python TECH_LDAP.py --section demo
  python TECH_LDAP.py --section commands
  python TECH_LDAP.py --section install
  python TECH_LDAP.py --check ldap://localhost:389 --base-dn dc=example,dc=com
  python TECH_LDAP.py --check ldaps://ad.example.com:636 --bind-dn "cn=admin,dc=example,dc=com" --password Secret
        """),
    )
    p.add_argument("--section", choices=[
        "all", "basics", "use", "flow", "dit", "install", "commands", "resources", "verify", "python", "troubleshoot", "demo"
    ], help="Affiche une section precise.")
    p.add_argument("--check", metavar="URI", help="Teste une connexion LDAP reelle (necessite ldap3). Ex: ldap://localhost:389")
    p.add_argument("--bind-dn", default="", help="DN pour le bind lors du --check")
    p.add_argument("--password", default="", help="Mot de passe pour le --check (attention historique shell)")
    p.add_argument("--base-dn", default="", help="Base DN a lire lors du --check")
    p.add_argument("--no-color", action="store_true", help="Desactive le rendu Rich (fallback texte)")
    p.add_argument("--version", action="version", version=f"{APP} {VERSION}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    global RICH_OK, console
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.no_color:
        RICH_OK = False
        console = None

    if args.check:
        banner()
        return check_real_ldap(args.check, args.bind_dn, args.password, args.base_dn)

    section = args.section
    if section:
        actions = {
            "all": show_all,
            "basics": lambda: (banner(), show_basics()),
            "use": lambda: (banner(), show_where_used()),
            "flow": lambda: (banner(), show_how_it_works()),
            "dit": lambda: (banner(), show_dit()),
            "install": lambda: (banner(), show_install()),
            "commands": lambda: (banner(), show_commands()),
            "resources": lambda: (banner(), show_resources()),
            "verify": lambda: (banner(), show_verify_local()),
            "python": lambda: (banner(), show_python_examples()),
            "troubleshoot": lambda: (banner(), show_troubleshoot()),
            "demo": lambda: (banner(), run_demo()),
        }
        actions[section]()
        return 0

    try:
        interactive_menu()
    except KeyboardInterrupt:
        _cprint("\nInterrompu par l'utilisateur.", "yellow")
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

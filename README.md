# TECH_LDAP

<img width="1248" height="832" alt="OIG1" src="https://github.com/user-attachments/assets/bfeb4b83-c915-4736-a3ed-4a01514ee0bf" />


**TECH_LDAP** est un script Python pédagogique (en une seule page) qui explique en profondeur le protocole **LDAP** (Lightweight Directory Access Protocol), montre comment l'installer, comment le vérifier depuis le terminal, quelles commandes utiliser, où il est utilisé, et quelles ressources sont nécessaires.

Il inclut aussi une **simulation LDAP intégrée** (annuaire en mémoire) pour voir le fonctionnement des opérations `bind/search/add/modify/delete/compare` sans avoir de serveur LDAP.

## Contenu du projet

- `TECH_LDAP.py` — script principal (guide + démo + vérification)
- `requirements_ldap.txt` — dépendances Python
- `README_TECH_LDAP.md` — ce fichier

## Fonctionnalités

- Explication claire de LDAP : DN, DIT, attributs, objectClass, schema, bind, search, LDIF, réplication
- Ports et modes : `389` (LDAP/StartTLS), `636` (LDAPS), Global Catalog AD
- Cas d’usage réels : Active Directory, SSO/IAM, Linux (SSSD/PAM), VPN/Wi-Fi, messagerie, apps métier
- Flux de fonctionnement LDAP (connexion -> bind -> opération -> réponse)
- Commandes terminal utiles : `ldapsearch`, `ldapwhoami`, `ldapadd`, `ldapmodify`, `ldapdelete`, `ldappasswd`
- Guide d’installation (Debian/Ubuntu, RHEL/Fedora, Windows, macOS, Python)
- Ressources/prérequis nécessaires (DNS, TLS, certificats, ACL, comptes de service, sauvegarde, monitoring)
- Checklist de dépannage (erreurs 32/49/50, TLS, limites, syntaxe de filtres)
- Vérification de l’environnement local (outils présents, ports 389/636, ldap3)
- Simulation LDAP locale (sans serveur) + exemple de protection contre l’injection LDAP
- Exemple de code Python avec `ldap3` (CRUD)
- Mode interactif stylisé (Rich) + mode texte fallback

## Installation

### 1) Prérequis
- Python 3.9+ (testé avec Python 3.x)

### 2) (Optionnel mais recommandé) Environnement virtuel

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux/macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3) Installer les dépendances

```bash
pip install -r requirements_ldap.txt
```

> Le script fonctionne même sans `rich`/`ldap3` (mode fallback + simulation).  
> `rich` améliore l'affichage, `ldap3` permet de tester un vrai serveur LDAP avec `--check`.

## Utilisation

### Menu interactif (recommandé)
```bash
python TECH_LDAP.py
```

### Afficher tout le guide
```bash
python TECH_LDAP.py --section all
```

### Lancer la démonstration (simulation LDAP, sans serveur)
```bash
python TECH_LDAP.py --section demo
```

### Sections disponibles
```bash
python TECH_LDAP.py --section basics
python TECH_LDAP.py --section use
python TECH_LDAP.py --section flow
python TECH_LDAP.py --section dit
python TECH_LDAP.py --section install
python TECH_LDAP.py --section commands
python TECH_LDAP.py --section resources
python TECH_LDAP.py --section verify
python TECH_LDAP.py --section python
python TECH_LDAP.py --section troubleshoot
```

### Vérifier un vrai serveur LDAP (optionnel, nécessite `ldap3`)
```bash
python TECH_LDAP.py --check ldap://localhost:389 --base-dn dc=example,dc=com
python TECH_LDAP.py --check ldaps://ad.example.com:636 --bind-dn "cn=admin,dc=example,dc=com" --password "Secret"
```

### Mode sans couleurs (texte simple)
```bash
python TECH_LDAP.py --section all --no-color
```

## Commandes terminal utiles (LDAP)

### Tester un bind / identité
```bash
ldapwhoami -x -H ldap://localhost:389
ldapwhoami -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W
```

### Rechercher des entrées
```bash
ldapsearch -x -H ldap://localhost:389 \
  -D "cn=admin,dc=example,dc=com" -W \
  -b "ou=users,dc=example,dc=com" \
  -s sub "(objectClass=inetOrgPerson)" cn mail uid
```

### Ajouter / modifier / supprimer
```bash
ldapadd -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W -f user.ldif
ldapmodify -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W -f modify.ldif
ldapdelete -x -H ldap://localhost:389 -D "cn=admin,dc=example,dc=com" -W "uid=alice,ou=users,dc=example,dc=com"
```

### Vérifier ports et service
```bash
# Linux
ss -lntp | grep -E '389|636'
sudo systemctl status slapd

# Windows PowerShell
Test-NetConnection ldap.example.com -Port 389
Test-NetConnection ldap.example.com -Port 636
```

## Où LDAP est utilisé (exemples)

- **Active Directory** (entreprises) : authentification des utilisateurs, groupes, postes, GPO
- **Linux/Unix** : connexion centralisée via SSSD/NSS/PAM
- **SSO/IAM** : Keycloak/Okta connectés à un annuaire LDAP
- **Réseau** : VPN, Wi-Fi (souvent via RADIUS relié à LDAP)
- **Messagerie** : annuaire de contacts/utilisateurs
- **Applications internes** : contrôle d'accès basé sur groupes LDAP

## Ressources nécessaires pour mettre en place LDAP

- **Serveur d’annuaire** : OpenLDAP (slapd), Active Directory, 389 DS, FreeIPA
- **Réseau** : ports 389/636 ouverts, DNS stable, latence faible
- **TLS/Certificats** : CA interne/publique, certificat serveur valide (SAN), StartTLS/LDAPS
- **Schéma & structure DIT** : base DN, OU, conventions de nommage, objectClasses
- **Comptes de service** : bind DN applicatif en lecture seule (moindre privilège)
- **Sécurité** : ACL, hash des mots de passe, logs/audit, politique MFA côté IdP
- **Exploitation** : sauvegarde/restauration, monitoring, réplication/HA

## Bonnes pratiques de sécurité

- Ne jamais envoyer de bind simple en clair (utiliser **StartTLS** ou **LDAPS**)
- Échapper les entrées utilisateur dans les filtres LDAP (anti-injection)
- Utiliser des comptes de service à privilèges minimaux
- Restreindre les ACL sur les attributs sensibles
- Surveiller les certificats, logs et la réplication

## Limitations

- La simulation intégrée est pédagogique (pas un serveur LDAP conforme complet).
- Le test réel (`--check`) nécessite un serveur LDAP accessible et le paquet `ldap3`.

## Licence

Usage éducatif / démonstration interne. Adaptez selon vos besoins.

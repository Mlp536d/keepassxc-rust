# KeePassXC-Rust

Réécriture en Rust de [KeePassXC](https://keepassxc.org), conçue « secure by design »
et distribuée en **version portable** pour Windows, macOS et Linux (Debian, Arch, Red Hat
et dérivées). Projet non officiel, indépendant de l'équipe KeePassXC.

Le code C++ d'origine reste dans le dépôt comme référence ; ses bases de test
(`tests/data`) servent à vérifier la compatibilité de la version Rust.

## Contenu

| Crate | Rôle |
|---|---|
| `crates/kpx-core` | Moteur : format KDBX, cryptographie, fichiers clés, modèle de données, générateur |
| `crates/kpx-cli` | Outil en ligne de commande `kpx` |
| `crates/kpx-gui` | Application de bureau `keepassxc-rust` (Slint) |

## Compatibilité

* **Lecture** : KDBX 4.0 / 4.1, KDBX 3.1 et 2.x (bases KeePassXC, KeePass 2, Strongbox, KeeWeb...).
* **Écriture** : KDBX 4.1. Une base KDBX 3 est convertie en KDBX 4.1 + Argon2id au premier enregistrement.
* Chiffrements : AES-256, ChaCha20, Twofish. Dérivation : Argon2id, Argon2d, AES-KDF.
* Fichiers clés : XML v1 et v2 (avec somme de contrôle), 32 octets bruts, 64 caractères hexadécimaux, tout autre fichier (haché).
* Conservés à l'enregistrement : historique, pièces jointes, icônes personnalisées, auto-type,
  données personnalisées (y compris celles du navigateur KeePassXC), champs XML inconnus.
* **Codes TOTP** : lus dans tous les formats existants (lien `otpauth://` de KeePassXC, KeeOTP,
  ancien format `TOTP Seed`/`TOTP Settings`, champs `TimeOtp-*` de KeePass 2), SHA-1/256/512,
  6 à 10 chiffres, codes Steam Guard. Écrits comme KeePassXC (champ `otp` protégé).
* **Import CSV** : exports KeePassXC, Bitwarden, 1Password, Chrome/Edge/Brave, Firefox, LastPass
  (et la plupart des CSV avec en-tête : Proton Pass, Dashlane, NordPass...). Séparateur `,` `;`
  ou tabulation détecté automatiquement ; les colonnes inconnues deviennent des champs personnalisés.
* **Export CSV** : format identique à KeePassXC (réimportable dans KeePassXC et dans cette version).
* Non pris en charge pour l'instant : YubiKey (challenge-response), anciens fichiers KeePass 1 (`.kdb`).

## Modèle de sécurité

* **Aucun code `unsafe`** : `#![forbid(unsafe_code)]` dans tous les crates.
* **Secrets effacés de la mémoire** : mots de passe, clés et données déchiffrées sont dans des types
  `zeroize` (effacés à la libération) qui ne s'affichent jamais dans les journaux (`Debug` masqué).
* **Intégrité avant tout** : SHA-256 et HMAC de l'en-tête puis HMAC de chaque bloc sont vérifiés
  avant d'interpréter le moindre octet déchiffré. Comparaisons en temps constant.
* **Entrées hostiles bornées** : tailles de champs, paramètres Argon2/AES-KDF (mémoire, itérations),
  taille décompressée, profondeur et nombre d'éléments XML. Un fichier piégé ne peut ni saturer
  la mémoire ni bloquer le programme indéfiniment.
* **XML durci** : DTD refusées, aucune entité externe résolue (pas de XXE).
* **Enregistrement atomique** : fichier temporaire, `fsync`, puis renommage ; une coupure de
  courant ne peut pas corrompre la base. Fichier créé en `0600` (lecture/écriture propriétaire seul) sous Unix.
* **Nouvelles bases** : Argon2id (64 Mio, 10 passes), sel et graine régénérés à chaque enregistrement,
  flux interne ChaCha20.
* **Mot de passe maître** jamais accepté en argument ni en variable d'environnement (visibles dans
  la liste des processus) : saisie sans écho, ou entrée standard pour les scripts.
* **Presse-papiers** effacé après 10 s s'il contient toujours la valeur copiée.
* **Export CSV** : confirmation obligatoire dans l'interface, fichier créé en `0600`, jamais
  d'écrasement silencieux en ligne de commande, corbeille exclue par défaut. Option
  `--spreadsheet-safe` contre l'injection de formules dans Excel/LibreOffice. Le lecteur CSV est
  écrit spécialement pour effacer de la mémoire chaque valeur lue.
* **Verrouillage automatique** après 5 min d'inactivité dans l'interface ; les modifications non
  enregistrées sont sauvegardées d'abord, puis tous les secrets sont libérés.
* **Aucun accès réseau, aucune télémétrie.** Pas de fichier de configuration : l'application est
  réellement portable. Seule exception, l'interface mémorise le chemin de la dernière base ouverte
  dans `keepassxc-rust.recent`, à côté de l'exécutable (à côté du `.app` sous macOS). Ce fichier
  ne contient que ce chemin, jamais de fichier clé ni de secret ; il suffit de le supprimer pour
  l'oublier.
* **Chaîne d'approvisionnement** : `cargo-deny` (vulnérabilités connues, licences, sources),
  `Cargo.lock` versionné, builds `--locked`.

### Limites connues

* L'interface graphique doit transmettre le mot de passe à Slint lorsqu'il est affiché ou modifié ;
  ces copies-là ne sont pas effacées par `zeroize`. Elles ne sont créées qu'à la demande.
* Le verrouillage de la mémoire (`mlock`) et la protection contre les captures d'écran nécessitent
  des appels système `unsafe` : prévus dans un crate isolé et audité, pas encore faits.
* Les binaires macOS sont signés ad hoc mais pas notariés (il faut un compte Apple Developer) :
  au premier lancement, clic droit > Ouvrir.

## Compiler

Rust 1.95 ou plus récent.

```sh
cd rust
cargo test --workspace            # tests, dont ceux sur les bases de test de KeePassXC
cargo build --release             # target/release/kpx et target/release/keepassxc-rust
```

Sous Linux, l'interface demande les en-têtes `fontconfig` et `xkbcommon` :
`apt install libfontconfig1-dev libxkbcommon-dev` (Debian/Ubuntu),
`dnf install fontconfig-devel libxkbcommon-devel` (Fedora/RHEL),
`pacman -S fontconfig libxkbcommon` (Arch).

## Téléchargements et versions

Les versions prêtes à l'emploi sont publiées dans les
[Releases GitHub](https://github.com/Mlp536d/keepassxc-rust/releases) :

| Système | Fichier |
|---|---|
| Windows 10/11 | `KeePassXC-Rust-<v>-windows-x64.exe` (portable, un seul fichier) ou `...-portable.zip` (avec `kpx.exe`) |
| Debian 10+, Ubuntu 20.04+, Mint | `keepassxc-rust_<v>_amd64.deb` |
| Fedora, RHEL/Rocky/Alma 8+, openSUSE | `keepassxc-rust-<v>-1.x86_64.rpm` |
| Linux portable (toutes distributions) | `KeePassXC-Rust-<v>-x86_64.AppImage` ou `...-linux-x86_64.tar.gz` |
| Linux, CLI seule | `kpx-<v>-linux-x86_64-static` (musl, aucune dépendance) |
| macOS (si disponible) | `KeePassXC-Rust-<v>-macos-universal.zip` |

Chaque publication liste les empreintes SHA-256 des fichiers.

### Publier une nouvelle version

1. Changer `version` dans `rust/Cargo.toml` (par exemple `0.2.0`) et commiter.
2. Créer et pousser le tag correspondant :
   ```sh
   git tag rust-v0.2.0
   git push origin rust-v0.2.0
   ```
3. La CI (`.github/workflows/rust.yml`) vérifie le code, compile sur Windows et Linux
   (et macOS si GitHub fournit une machine), fabrique tous les paquets et publie la
   pré-version avec les notes de `packaging/RELEASE_NOTES.md`. Le tag doit
   correspondre à la version, sinon la publication est refusée.

Les paquets Linux se fabriquent aussi à la main :
`cargo build --release -p kpx-gui -p kpx-cli && packaging/linux/build-packages.sh dist`
(nécessite `cargo install cargo-deb cargo-generate-rpm`).

## Utiliser l'interface graphique

Thème sombre unique sur toutes les plateformes. Groupes à gauche, entrées au centre, détails à
droite (sections repliables : identifiants, notes, informations).

* **Menus** : Fichier, Entrées, Groupes, Affichage, Aide, avec sous-menus (Copier, Déplacer
  vers, Importer, Exporter, Corbeille).
* **Clic droit** sur une entrée, un groupe, la corbeille ou le fond de la liste : menu
  contextuel (copier, modifier, déplacer vers un groupe, mettre à la corbeille, restaurer...).
  Le bouton « ⋯ » du panneau de détails ouvre le même menu.
* **Raccourcis** : `Ctrl+N` nouvelle entrée, `Ctrl+E` modifier, `Ctrl+B` copier l'utilisateur,
  `Ctrl+Shift+C` copier le mot de passe, `Ctrl+U` copier l'URL, `Ctrl+T` copier le code TOTP,
  `Ctrl+G` nouveau groupe, `Ctrl+S` enregistrer, `Ctrl+L` verrouiller, `Ctrl+O` ouvrir une
  autre base, `Ctrl+Shift+N` nouvelle base, `Ctrl+Q` quitter.
* Glisser-déposer une entrée sur un groupe pour la déplacer, ou sur la corbeille.

## Utiliser la ligne de commande

```sh
kpx create coffre.kdbx --name "Perso"          # demande le mot de passe deux fois
kpx mkdir coffre.kdbx /Internet
kpx add coffre.kdbx /Internet/Gmail -u moi@example.com --url https://mail.google.com -g -L 24
kpx ls -R coffre.kdbx
kpx show coffre.kdbx /Internet/Gmail            # mot de passe masqué
kpx show coffre.kdbx /Internet/Gmail -a password
kpx clip coffre.kdbx /Internet/Gmail            # copié, effacé après 10 s
kpx search coffre.kdbx gmail
kpx edit coffre.kdbx /Internet/Gmail -g         # l'ancienne version va dans l'historique
kpx rm coffre.kdbx /Internet/Gmail              # vers la corbeille
kpx generate -L 32 --exclude-similar
kpx diceware -W 7
kpx create coffre2.kdbx -k coffre2.keyx --generate-key-file   # mot de passe + fichier clé
echo "$MDP" | kpx ls coffre.kdbx                # script : mot de passe sur l'entrée standard

# Codes TOTP
kpx totp-set coffre.kdbx /Internet/GitHub       # colle le lien otpauth:// ou la clé base32 (saisie masquée)
kpx totp coffre.kdbx /Internet/GitHub           # affiche le code et sa durée de validité
kpx totp -c coffre.kdbx /Internet/GitHub        # copie le code, effacé après 10 s
kpx totp-set coffre.kdbx /Internet/GitHub --remove

# Import / export CSV
kpx import export-bitwarden.csv coffre.kdbx     # crée la base si elle n'existe pas
kpx import export-chrome.csv coffre.kdbx -g /Chrome
kpx export coffre.kdbx sauvegarde.csv           # EN CLAIR, fichier 0600
```

## Feuille de route

1. ✅ Moteur KDBX, CLI, interface de base.
2. ✅ Codes TOTP, import/export CSV. À venir : fusion/synchronisation de bases, import JSON Bitwarden et 1PUX.
   Maintenance : remplacer `chrono` (non maintenu) par `jiff`.
3. Vérification des mots de passe compromis (HIBP hors ligne), rapports de santé.
4. Auto-type, intégration navigateur (protocole KeePassXC-Browser), agent SSH, Secret Service (Linux).
5. YubiKey challenge-response, déverrouillage rapide (Windows Hello / Touch ID).
6. Traductions, accessibilité, `mlock` et protections mémoire.

## Licence

Code issu de KeePassXC : GPL-2.0 ou GPL-3.0. L'application de bureau, qui utilise Slint sous
licence GPL-3.0, est distribuée sous GPL-3.0. Liste de mots EFF (`share/wordlists`) : CC BY 3.0 US.

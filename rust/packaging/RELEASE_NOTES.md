**Version de test (pré-version) de KeePassXC-Rust {{VERSION}}**, réécriture non officielle de KeePassXC en Rust.
Ne l'utilisez pas encore comme gestionnaire principal : gardez toujours une sauvegarde de votre base
et vérifiez qu'elle s'ouvre aussi dans KeePassXC.

## Quel fichier télécharger ?

| Système | Fichier | Installation |
|---|---|---|
| **Windows 10/11** | `KeePassXC-Rust-{{VERSION}}-windows-x64.exe` | Aucune : double-cliquez. Version portable, rien n'est écrit dans le registre. |
| Windows (avec la CLI) | `KeePassXC-Rust-{{VERSION}}-windows-x64-portable.zip` | Décompressez où vous voulez (clé USB comprise). Contient aussi `kpx.exe`. |
| **Debian 10+, Ubuntu 20.04+, Mint** | `keepassxc-rust_{{VERSION}}_amd64.deb` | `sudo apt install ./keepassxc-rust_{{VERSION}}_amd64.deb` |
| **Fedora, RHEL/Rocky/Alma 8+, openSUSE** | `keepassxc-rust-{{VERSION}}-1.x86_64.rpm` | `sudo dnf install ./keepassxc-rust-{{VERSION}}-1.x86_64.rpm` |
| **Linux portable** (toutes distributions) | `KeePassXC-Rust-{{VERSION}}-x86_64.AppImage` | `chmod +x` puis double-clic. Aucune installation. |
| Linux, archive | `keepassxc-rust-{{VERSION}}-linux-x86_64.tar.gz` | Décompressez et lancez `./keepassxc-rust`. |
| Linux, ligne de commande seule | `kpx-{{VERSION}}-linux-x86_64-static` | Binaire 100 % statique, aucune dépendance. |
| macOS (Intel + Apple Silicon) | `KeePassXC-Rust-{{VERSION}}-macos-universal.zip` | Si présent. Non notarié : clic droit > Ouvrir au premier lancement. |

**Windows SmartScreen** : l'exécutable n'est pas signé (un certificat de signature de code est payant).
Windows peut afficher « Windows a protégé votre ordinateur » : cliquez sur *Informations complémentaires*
puis *Exécuter quand même*, après avoir vérifié l'empreinte SHA-256 ci-dessous.

**Vérifier un téléchargement** : `sha256sum <fichier>` (Linux), `Get-FileHash <fichier>` (PowerShell),
`shasum -a 256 <fichier>` (macOS), et comparez avec la liste en bas de page.

## Contenu

* Ouverture des bases KeePassXC / KeePass 2 (KDBX 3.1 et 4), enregistrement en KDBX 4.1.
* AES-256, ChaCha20, Twofish ; Argon2id, Argon2d, AES-KDF ; fichiers clés.
* Interface de bureau en français, verrouillage automatique, presse-papiers effacé après 10 s.
* Codes TOTP (otpauth, KeePass 2, Steam).
* Import CSV (KeePassXC, Bitwarden, 1Password, Chrome, Firefox, LastPass) et export CSV.
* Outil en ligne de commande `kpx`.

Détails, modèle de sécurité et limites connues : [rust/README.md](https://github.com/Mlp536d/keepassxc-rust/blob/rust-rewrite/rust/README.md).

# KeePassXC-Rust

[![Rust rewrite](https://github.com/Mlp536d/keepassxc-rust/actions/workflows/rust.yml/badge.svg?branch=rust-rewrite)](https://github.com/Mlp536d/keepassxc-rust/actions/workflows/rust.yml)
[![Release](https://img.shields.io/github/v/release/Mlp536d/keepassxc-rust?include_prereleases)](https://github.com/Mlp536d/keepassxc-rust/releases)
[![Licence](https://img.shields.io/badge/licence-GPL--2.0%20%2F%20GPL--3.0-blue)](#licence)

Gestionnaire de mots de passe **portable et hors ligne**, réécriture en Rust de
[KeePassXC](https://keepassxc.org). Il lit et écrit les bases **KDBX** de KeePassXC et
KeePass 2 : vous pouvez passer de l'un à l'autre sans conversion.

> **Projet non officiel**, indépendant de l'équipe KeePassXC. Pour KeePassXC lui-même, voir
> [keepassxreboot/keepassxc](https://github.com/keepassxreboot/keepassxc).

## Pourquoi cette version

* **Sûre dès la conception** : Rust sans aucun code `unsafe`, secrets effacés de la mémoire,
  intégrité de la base vérifiée avant tout déchiffrement, fichiers piégés bornés.
* **Portable** : un exécutable, aucune installation, aucun fichier de configuration.
* **Hors ligne** : aucun accès réseau, aucune télémétrie.
* **Compatible** : KDBX 4.1 / 4.0 / 3.1, AES-256, ChaCha20, Twofish, Argon2id, fichiers clés,
  codes TOTP, import et export CSV.

Le détail des fonctionnalités, du modèle de sécurité et des limites connues est dans
**[rust/README.md](rust/README.md)**.

## Télécharger

Les versions prêtes à l'emploi sont dans les
**[Releases](https://github.com/Mlp536d/keepassxc-rust/releases)** :

| Système | Fichier |
|---|---|
| Windows 10/11 | `KeePassXC-Rust-<v>-windows-x64.exe` (portable) ou `...-portable.zip` |
| macOS (Intel et Apple Silicon) | `KeePassXC-Rust-<v>-macos-universal.zip` |
| Debian, Ubuntu, Mint | `keepassxc-rust_<v>_amd64.deb` |
| Fedora, RHEL, openSUSE | `keepassxc-rust-<v>-1.x86_64.rpm` |
| Linux, toutes distributions | `KeePassXC-Rust-<v>-x86_64.AppImage` ou `.tar.gz` |
| Ligne de commande seule | `kpx-<v>-...` |

Vérifiez vos téléchargements avec `SHA256SUMS.txt`, publié avec chaque version.

## Aperçu

```sh
kpx create coffre.kdbx --name "Perso"     # nouvelle base (mot de passe demandé sans écho)
kpx add coffre.kdbx /Mail -u moi@example.com -g -L 24
kpx clip coffre.kdbx /Mail                # copié, effacé du presse-papiers après 10 s
kpx totp coffre.kdbx /GitHub              # code TOTP
```

L'application de bureau `keepassxc-rust` propose les mêmes fonctions avec une interface
graphique (groupes, entrées, détails, menus contextuels, raccourcis clavier).

## Compiler

Rust 1.95 ou plus récent :

```sh
cd rust
cargo test --workspace
cargo build --release      # target/release/kpx et target/release/keepassxc-rust
```

Dépendances système sous Linux, compilation à la main des paquets : voir
[rust/README.md](rust/README.md#compiler).

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| [`rust/`](rust/) | **La réécriture Rust** : moteur `kpx-core`, CLI `kpx`, application `kpx-gui` |
| `src/`, `tests/`, CMake | Code C++ de KeePassXC, gardé comme **référence** ; ses bases de test servent aux tests de compatibilité |

## Contribuer

Les signalements de bugs, idées et pull requests sont bienvenus : lisez
[CONTRIBUTING](.github/CONTRIBUTING.md) et le [Code de conduite](CODE-OF-CONDUCT.md).

**Faille de sécurité** : ne l'ouvrez pas en issue publique. Utilisez
[« Report a vulnerability »](https://github.com/Mlp536d/keepassxc-rust/security/advisories/new).

## Licence

* Code de la réécriture Rust (`kpx-core`, `kpx`) : **GPL-2.0 ou GPL-3.0**, au choix, comme KeePassXC.
* Application de bureau (`kpx-gui`) : **GPL-3.0**, imposée par la licence de Slint.
* Code C++ de KeePassXC et fichiers tiers : voir [COPYING](COPYING).

Textes complets : [LICENSE.GPL-2](LICENSE.GPL-2), [LICENSE.GPL-3](LICENSE.GPL-3).

KeePassXC est un projet de l'équipe KeePassXC ; ce dépôt en reprend le code et le format sous les
termes de la GPL, sans affiliation.

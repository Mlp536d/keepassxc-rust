# Contribuer à KeePassXC-Rust

Merci de prendre le temps de contribuer ! Ce guide explique comment signaler un problème,
proposer une idée ou envoyer du code.

Toute participation implique de respecter le [Code de conduite](../CODE-OF-CONDUCT.md).

## Signaler une faille de sécurité

**Jamais en issue publique.** Utilisez
[« Report a vulnerability »](https://github.com/Mlp536d/keepassxc-rust/security/advisories/new) :
le signalement reste privé jusqu'à la publication d'un correctif. Décrivez la version touchée,
les étapes pour reproduire et l'impact. N'envoyez **jamais** une vraie base de mots de passe :
fabriquez une base de test.

## Signaler un bug

Avant d'ouvrir une [issue](https://github.com/Mlp536d/keepassxc-rust/issues), vérifiez qu'elle
n'existe pas déjà. Indiquez :

* la version (`kpx --version`, ou le nom du fichier téléchargé) et le système ;
* ce que vous avez fait, ce que vous attendiez, ce qui s'est passé ;
* le message d'erreur exact.

Si le problème concerne une base précise, reproduisez-le avec une base de test sans vrais secrets.

## Proposer une fonctionnalité

Ouvrez une issue qui décrit le besoin avant d'écrire beaucoup de code : cela évite de travailler
sur une piste qui ne serait pas retenue. La [feuille de route](../rust/README.md#feuille-de-route)
indique ce qui est déjà prévu.

## Contribuer du code

Le développement se fait dans [`rust/`](../rust/), sur la branche `rust-rewrite`. Le code C++ du
dépôt sert uniquement de référence : ne le modifiez que si la contribution le concerne
explicitement.

### Mettre en place

Rust 1.95 ou plus récent. Sous Linux : `libfontconfig1-dev libxkbcommon-dev` (ou l'équivalent de
votre distribution) pour l'interface graphique.

```sh
cd rust
cargo test --workspace
```

### Avant d'ouvrir une pull request

La CI refuse la pull request si l'une de ces commandes échoue :

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace
cargo deny check            # si vous ajoutez ou mettez à jour une dépendance
```

* **Tests** : toute correction ou fonctionnalité vient avec ses tests. Les tests de compatibilité
  ([`compat.rs`](../rust/crates/kpx-core/tests/compat.rs)) utilisent les bases de `tests/data/`.
* **Dépendances** : chaque nouvelle dépendance doit être justifiée. Commitez `Cargo.lock`.
* **Documentation** : documentez les éléments publics de `kpx-core` et mettez à jour
  [rust/README.md](../rust/README.md) si le comportement visible change.

### Règles de sécurité

Ces règles protègent les données des utilisateurs ; une pull request qui ne les respecte pas ne
sera pas acceptée.

* **Pas de code `unsafe`** (interdit dans tout le workspace).
* **Pas de `unwrap`, `expect`, `panic!` ni d'indexation directe** dans le code hors tests :
  utilisez `Result` et `.get()`.
* **Tout secret** (mot de passe, clé, données déchiffrées) est stocké dans un type qui s'efface de
  la mémoire (`SecretString`, `SecretBytes`) et ne s'affiche pas dans les journaux.
* **Tout ce qui est lu dans un fichier est borné** (tailles, paramètres de dérivation, profondeur
  XML…) et l'intégrité est vérifiée avant d'interpréter les données déchiffrées.
* **Ne jamais perdre de données** : un champ KDBX que le modèle ne comprend pas doit être conservé
  à l'enregistrement.
* **Pas d'accès réseau, pas de télémétrie, pas de fichier de configuration.**
* **Le mot de passe maître** ne passe jamais par un argument ni une variable d'environnement.
* La cryptographie (`crypto.rs`, `kdbx.rs`) ne change pas d'algorithme sans discussion préalable
  dans une issue.

### Commits et pull requests

* Messages de commit en anglais, à l'impératif, préfixés par la zone touchée : `rust: …`,
  `rust(gui): …`, `ci: …`.
* Une pull request = un sujet. Expliquez ce qui change, pourquoi, et comment vous l'avez testé.
* Pas de capture d'écran d'une vraie base.
* **IA générative** : si la majeure partie du code a été écrite par une IA, indiquez-le dans la
  pull request, avec l'outil ou le modèle utilisé. Le code est relu de la même façon dans tous les
  cas.

## Licence des contributions

En contribuant, vous acceptez que votre code soit distribué sous les licences du projet :
GPL-2.0 ou GPL-3.0 au choix, et GPL-3.0 pour l'application de bureau (`kpx-gui`). Vous devez avoir
le droit de soumettre ce code sous ces licences.

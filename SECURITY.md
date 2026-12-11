# Politique de sécurité

KeePassXC-Rust protège des mots de passe : les failles de sécurité sont traitées en priorité.
Merci de les signaler de façon responsable.

> Ce dépôt est une réécriture **non officielle** de KeePassXC. Une faille de **KeePassXC**
> lui-même se signale à son équipe, selon
> [sa politique](https://github.com/keepassxreboot/keepassxc/security/policy), pas ici.

## Versions concernées

Seule la **dernière version** publiée dans les
[Releases](https://github.com/Mlp536d/keepassxc-rust/releases) reçoit des correctifs de sécurité.

## Signaler une faille

Utilisez **[« Report a vulnerability »](https://github.com/Mlp536d/keepassxc-rust/security/advisories/new)** :
le signalement reste privé entre vous et le mainteneur jusqu'à la publication d'un correctif.

**N'utilisez pas** les issues, pull requests ou discussions publiques pour un premier signalement.

Indiquez si possible :

* la version et le système touchés ;
* les étapes pour reproduire, ou une preuve de concept ;
* l'impact : ce qu'un attaquant peut obtenir, et à quelles conditions.

**N'envoyez jamais une vraie base de mots de passe.** Si le problème dépend d'un fichier
particulier, fabriquez une base de test sans vrais secrets.

## Ce qui se passe ensuite

1. Accusé de réception sous **7 jours**.
2. Analyse de la faille ; nous pourrons vous demander des précisions.
3. Correctif, nouvelle version, puis publication d'un avis de sécurité (GitHub Security Advisory)
   qui vous crédite, sauf si vous préférez rester anonyme.

Si nous estimons que le signalement n'est pas une faille, nous vous l'expliquons ; il pourra
devenir une issue ordinaire.

Ce projet est maintenu bénévolement : les délais sont un objectif, pas une garantie.

## Exemples de failles

* Accès aux données d'une base sans la clé (mot de passe, fichier clé).
* Contournement du chiffrement ou des vérifications d'intégrité (HMAC, SHA-256).
* Chiffrement ou dérivation de clé mal implémentés.
* Secret qui fuit : en clair sur le disque, dans les journaux, ou conservé en mémoire après le
  verrouillage.
* Fichier piégé (base, fichier clé, CSV) qui provoque une exécution de code, un blocage ou un
  épuisement de mémoire au-delà des limites prévues.
* Mot de passe maître exposé à d'autres processus (arguments, variables d'environnement).

## Ce qui n'en est pas

* Une attaque qui suppose de contrôler déjà la machine de l'utilisateur (accès administrateur,
  logiciel malveillant, exécutable modifié).
* Un plantage ou un mauvais comportement en utilisation normale : ouvrez une
  [issue](https://github.com/Mlp536d/keepassxc-rust/issues).
* Une faille dans une dépendance tierce : signalez-la à ses mainteneurs. Si elle est exploitable
  dans KeePassXC-Rust, signalez-la aussi ici.
* Les limites déjà documentées dans [rust/README.md](rust/README.md#limites-connues).

## Demandes de CVE

Ne demandez pas de CVE à une autorité (CNA) avant que la faille soit confirmée ici. Sans réponse
de notre part sous 30 jours, cette restriction ne s'applique plus.

# plugin-ssh

Connecteur IA SSH pour Locaryn.

## Accès du modèle (2.3.0)

Une machine enregistrée est **visible** du modèle (nom, description) mais
**fermée** : il n'y entre qu'après votre accord, coché dans le panneau du morph.
Le modèle peut le demander en cours de conversation (`request_access`) ; la
demande, avec son motif, s'affiche sur la machine. Elle n'accorde rien.

Les machines déjà enregistrées avant la 2.3.0 sont fermées : cochez celles que
le modèle peut utiliser. Le panneau permet aussi d'ajouter et de retirer des
machines ; les secrets saisis restent dans le registre du morph.

`ssh_upload` envoie un fichier local (une archive `.zip`, par exemple) vers la
machine, en flux et sans écraser l'existant sauf demande explicite.

Les outils `ui_*` sont réservés au panneau : Locaryn (0.3.87 et suivantes) ne
les montre pas au modèle.

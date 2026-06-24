# Déploiement Docker (recette)

Conteneurise l'app de référence FileKey pour la tester en recette. Le build se fait
en deux étapes :

1. **Bun** installe les dépendances et exécute `bun run build:web` (le build que lance
   Vercel) → site statique dans `web/`.
2. **nginx** sert `web/` avec les en-têtes de sécurité / CSP de production
   (repris depuis [`vercel.json`](vercel.json)).

Tout est dans `reference/` — lancez les commandes depuis ce dossier.

## Démarrage rapide

```bash
docker compose up --build
# puis ouvrir http://localhost:8080
```

Changer le port hôte :

```bash
FILEKEY_PORT=9000 docker compose up --build
```

Sans compose :

```bash
docker build -t filekey-ref:recette .
docker run --rm -p 8080:80 filekey-ref:recette
```

## ⚠️ Passkeys et contexte sécurisé

WebAuthn (les passkeys) **exige un contexte sécurisé** :

- `http://localhost:8080` fonctionne tel quel — le navigateur considère `localhost`
  comme sécurisé et le RP-ID dérivé est `localhost`.
- `http://<ip-ou-hostname>` **ne marchera pas** : pas de contexte sécurisé, donc pas
  de ceremony passkey.

### Recette sur un vrai domaine (HTTPS automatique avec Caddy)

Le compose embarque un service **Caddy** (profil `tls`) qui termine le TLS et fait
reverse-proxy vers nginx. Caddy obtient et renouvelle un certificat **Let's Encrypt**
automatiquement, dès lors que le domaine est public et joignable sur les ports 80/443.

```bash
FILEKEY_DOMAIN=recette.example.com docker compose --profile tls up --build
# → https://recette.example.com
```

Puis épinglez le RP-ID dans [`web/index.html`](web/index.html) :

```html
<meta name="filekey-rp-id" content="recette.example.com">
```

**Recette locale sans certificat public** : pointez `FILEKEY_DOMAIN` vers un nom qui
résout vers la machine (ex. une entrée `/etc/hosts` → `127.0.0.1`) et décommentez
`tls internal` dans [`docker/Caddyfile`](docker/Caddyfile). Caddy génère alors un
certificat auto-signé via sa CA locale (à accepter manuellement dans le navigateur).

Les certificats sont persistés dans le volume `caddy_data` pour éviter les limites de
débit Let's Encrypt entre redémarrages.

Le RP-ID doit être le **domaine enregistrable** (eTLD+1) et **pas** un suffixe public —
voir [`web/rpid.ts`](web/rpid.ts). Les identités/fichiers d'une recette sous un domaine
ne sont donc pas compatibles avec ceux de prod (`filekey.app`), ce qui est voulu :
chaque déploiement est son propre namespace cryptographique.

## Ce que reproduit nginx

- En-têtes de sécurité + CSP identiques à `vercel.json` (le hash SHA-256 du script
  inline doit rester synchronisé — c'est la même valeur que dans `vercel.json`).
- URLs propres : `/blog/<slug>` → `web/blog/<slug>/index.html`.
- `recover.html` téléchargé en pièce jointe (`Content-Disposition`).
- gzip sur les assets texte (le bundle `app.js` fait ~750 Ko).

## Notes

- Les artefacts de build (`web/dist/`, `recover.html`, `blog/`…) sont régénérés dans
  l'image ; ils sont `.dockerignore`'d pour forcer un build propre.
- Si vous modifiez le `<script>` inline de `index.html`, mettez à jour le hash CSP dans
  `vercel.json` **et** `docker/security-headers.conf`, sinon le bootstrap est bloqué.
- Image runtime : `nginx:1.27-alpine`. Build : `oven/bun:1-alpine`.

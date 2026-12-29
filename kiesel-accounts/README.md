# Kiesel Account

Zentrales Konto für Kiesel Studio. Eine Anmeldung, danach derselbe Account auf jeder späteren Kiesel-Website — ähnlich wie ein gemeinsames SpaceX-Konto.

## Lokal starten

```sh
cd kiesel-accounts
npm install
npm start
```

- Konto: [http://127.0.0.1:8787](http://127.0.0.1:8787)
- Beispiel-Website: [http://127.0.0.1:8788](http://127.0.0.1:8788)

Die Beispiel-Website hat kein eigenes Passwort. **Mit Kiesel anmelden** öffnet das zentrale Konto und bringt die Person danach zurück.

## Spätere Website anbinden

1. Für die neue Website einen OAuth-Client mit fester `redirect_uri` anlegen.
2. Die Person mit PKCE (`S256`) zu `/oauth/authorize` schicken.
3. Den Code serverseitig gegen `/oauth/token` tauschen.
4. Mit dem Access Token `/oauth/userinfo` lesen (`sub`, `email`, `name`).

Wichtige Adressen:

- Discovery: `/.well-known/openid-configuration`
- Anmeldung: `/oauth/authorize`
- Token: `/oauth/token`
- Profil: `/oauth/userinfo`

Bestehende Produkt-Logins (zum Beispiel Zuerst oder Glassline) bleiben unverändert, bis sie bewusst auf Kiesel Account umgestellt werden.

## Daten

Lokal liegt die Datenbank in `.pglite/`. Mit `DATABASE_URL` nutzt der Dienst Postgres. Passwörter werden mit scrypt gespeichert, Sitzungen und Tokens nur als Hash.

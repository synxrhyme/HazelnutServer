# AGENTS.md: Hazelnut Server

Node.js-Server des Hazelnut Messengers. Aufbau, Start und Konsolenbefehle stehen in der `README.md`.

## Ablauf: lokal entwickeln, auf dem Pi nur `git pull`

- Entwickelt wird in diesem Repo auf dem PC (`C:\Users\sasch\Desktop\hazelnut\HazelnutServer`).
  Der Live-Server läuft auf dem Raspberry Pi in `~/Desktop/hazelnut` (tmux-Session `hzserver`).
- Code auf dem Pi nicht bearbeiten, sonst scheitert der nächste Pull.

1. Lokal ändern, `npm test`, committen, `git push`.
2. Pi aktualisieren:

   ```sh
   ssh raspi "cd ~/Desktop/hazelnut && git pull --ff-only"
   ```

3. Nur wenn sich `package-lock.json` geändert hat: auf dem Pi `npm ci --omit=dev`.
4. Nur wenn sich Servercode geändert hat: Server neu starten (`ssh -t raspi tmux attach -t hzserver`,
   Strg+C, `sudo npm start`). Das trennt alle verbundenen Apps.

## Nur auf dem Pi, nicht in diesem Repo

`.env`, `serviceAccountKey.json` und `public/` sind ignoriert, ein Pull fasst sie nicht an.
`public/` ist ein Clone des privaten Repos `HazelnutWebsite` (lokal in `../HazelnutWebsite`) und wird dort eigens gepullt.
`release.ps1` im Client-Repo lädt neue APKs direkt nach `public/apk/`. Geheimnisse nie committen, das Repo ist öffentlich.

`npm test` braucht keine dieser Dateien und keine Datenbank. `npm start` braucht `.env`, `serviceAccountKey.json` und MongoDB.

## Schnittstelle zum Client

- Der Client liegt daneben in `../HazelnutClient`. `schemes/StatusCodes.js` und
  `packages/hazelnut_shared/lib/status_codes.dart` von Hand synchron halten, Nummern nie umsortieren.
- `version` in `package.json` ist die Serverversion. Apps mit anderer Hauptversion lehnt der Handshake ab, also die
  erste Zahl nur zusammen mit dem passenden App-Release erhöhen.
- Änderungen an Headern, Feldern, Statuscodes oder Auth auch in `hazelnut-schnittstelle.md` im Vault nachziehen.
- `old/` ist toter Code aus der Zeit vor xstate, nicht als Referenz nutzen.

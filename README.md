# Hazelnut Server

Der Server für [Hazelnut](https://hazelnut.synxrhyme.com), einen quelloffenen Messenger für Android. Er nimmt die verschlüsselten Verbindungen der App an, verwaltet Konten und Chaträume und stellt Nachrichten in Echtzeit zu. Gegen EU-Chatkontrolle.

[Website](https://hazelnut.synxrhyme.com) · [App herunterladen](https://hazelnut.synxrhyme.com/download) · [App-Repository](https://github.com/synxrhyme/HazelnutClient) · [Rechtliches](https://hazelnut.synxrhyme.com/legal)

Geschrieben in TypeScript für Node.js, mit WebSocket (`ws`), XState und MongoDB.

## Sicherheit

- **Schlüsselaustausch:** ML-KEM-768, ein Post-Quanten-Verfahren nach NIST-Standard. Der Server verpackt das gemeinsame Geheimnis mit dem temporären Schlüssel der App.
- **Signaturen:** Beide Seiten signieren den Handshake mit Ed25519. Der Serverschlüssel ist fest, die App akzeptiert keinen anderen. ML-DSA ist als Nachfolger geplant.
- **Nachrichten:** Nach dem Handshake ist jede Nachricht zwischen App und Server mit AES-256-GCM verschlüsselt und auf Veränderungen geprüft.
- **Chaträume:** Jeder Raum hat ein Passwort, öffentliche gibt es nicht. Gespeichert wird nur der bcrypt-Hash.
- **Push:** Benachrichtigungen laufen über Firebase und enthalten Name und ID des Chatraums sowie die Uhrzeit, nicht den Nachrichtentext.

> **Was das heute nicht leistet:** Verschlüsselt ist der Weg zwischen App und Server. Der Server selbst kann Nachrichten lesen und speichert ihren Text in der Datenbank. Ende-zu-Ende-Verschlüsselung ist geplant, aber noch nicht eingebaut.

Wie der Handshake abläuft, erklärt die [Website](https://hazelnut.synxrhyme.com/#security) Schritt für Schritt.

## Für später geplant

- **Ende-zu-Ende-Verschlüsselung:** Dann kann auch der Server Nachrichten nicht mehr lesen.
- **Eigener Server:** Du betreibst Hazelnut auf deiner Hardware und trägst die Adresse in der App ein.
- **Chaträume pro Server:** Die App verbindet sich mit mehreren Servern, jeder mit eigenen Räumen.

Den aktuellen Stand zeigt der [Ausblick auf der Website](https://hazelnut.synxrhyme.com/#planned).

## Zum Entwickeln starten

Die veröffentlichte App verbindet sich nur mit `hazelnut.synxrhyme.com`. Einen eigenen Server kannst du heute nur mit einer [selbst gebauten App](https://github.com/synxrhyme/HazelnutClient#selbst-bauen) nutzen.

Du brauchst Node.js ab Version 20, eine MongoDB und ein Firebase-Projekt für Push.

1. Abhängigkeiten installieren:

   ```sh
   npm install
   ```

2. Den Dienstkonto-Schlüssel deines Firebase-Projekts als `serviceAccountKey.json` in den Projektordner legen.

3. Eine Datei `.env` anlegen:

   | Variable | Inhalt |
   | --- | --- |
   | `ID` | App-ID, muss der `ID` in der App entsprechen |
   | `JWT_SECRET` | Langer Zufallswert, signiert die Sitzungstoken |
   | `MONGO_URI` | Verbindungsadresse der MongoDB |
   | `ED25519_PRIVATE_KEY` | Fester Serverschlüssel (PKCS#8, DER, Base64) |

   Dieser Befehl erzeugt ein Schlüsselpaar. Der öffentliche Teil gehört in die App.

   ```sh
   node -e 'const k = crypto.generateKeyPairSync("ed25519"); console.log("privat:    ", k.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")); console.log("öffentlich:", k.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64"))'
   ```

4. Server starten:

   ```sh
   npm start
   ```

Der Server läuft auf Port 1002. Die App erwartet TLS (`wss://`), davor gehört also ein Reverse Proxy.

`.env` und `serviceAccountKey.json` enthalten Geheimnisse und dürfen nicht ins Repository.

### Tests

```sh
npm test
npm run typecheck
```

`npm test` prüft das Verhalten, `npm run typecheck` die Typen. Einen Build-Schritt gibt es nicht: `npm start` führt die `.ts`-Dateien über `tsx` direkt aus und prüft dabei keine Typen.

Die Tests der Website werden übersprungen, weil ihre Dateien nicht in diesem Repository liegen.

### Befehle in der Serverkonsole

| Befehl | Wirkung |
| --- | --- |
| `status` | Zeigt, wie viele Clients verbunden sind |
| `reload` | Trennt alle Clients |
| `delete_user <Name>` | Löscht ein Konto mit seinen Daten |
| `delete_chat <Name>` | Löscht einen Chatraum |
| `delete_all` | Löscht alle Konten, Räume und Nachrichten ohne Rückfrage |

## Aufbau

| Ordner | Inhalt |
| --- | --- |
| `machines/` | Zustandsautomaten für Handshake, Anmeldung und Chat |
| `schemes/` | Datenbankschemas, Statuscodes und die Nachrichtentypen (`Protocol.ts`) |
| `util/` | Verschlüsselung, Token, Website, Konsole |
| `types.ts` | Typen für Verbindung, Datenbank und Events |
| `test/` | Tests (JavaScript) |

## Lizenz

[MIT](LICENSE)

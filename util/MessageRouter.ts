import { aesGcmDecrypt } from "./CryptUtils";
import { safeLog } from "./ServerControl";
import type { Actor } from "xstate";
import type { RawData } from "ws";
import type { mainMachine } from "../machines/mainMachine";
import type { ClientFrame } from "../schemes/Protocol";
import type { Client } from "../types";

type Service = Actor<typeof mainMachine>;

// Verteilt eingehende WebSocket-Frames an die mainMachine.
// Aus main.ts extrahiert (Verhalten unverändert), damit es einzeln testbar ist.
export async function handleClientMessage(client: Client, service: Service, msg: RawData) {
    const parsedMsg: ClientFrame = JSON.parse(msg.toString());

    switch (parsedMsg.type) {
        case "ping":
            //service.send({ type: "WS_MESSAGE_PING",      parsed: parsedMsg });
            client.send(JSON.stringify({ type: "pong" }));
            break;
        case "key_exchange":
            safeLog("Received mlkem_key message from client");
            service.send({ type: "WS_MESSAGE_MLKEM_KEY", parsed: parsedMsg });
            break;
        case "key_confirmation":
            safeLog("Received key_confirmation message from client");
            service.send({ type: "WS_MESSAGE_CONFIRM",   parsed: parsedMsg });
            break;
        case "enc": {
            const dec = await aesGcmDecrypt(client.sessionKey, parsedMsg.iv, parsedMsg.data, parsedMsg.tag);

            // Jeder echte Frame hat einen eigenen IV: ein bekannter IV ist ein erneut eingespieltes Paket.
            // Über Verbindungen hinweg schützt der jeweils neue Session-Key.
            const iv = Buffer.from(parsedMsg.iv, "base64").toString("base64"); // gleiche Bytes, andere Schreibweise
            client.seenIvs ??= new Set();
            if (client.seenIvs.has(iv)) throw new Error("Frame wiederholt");
            client.seenIvs.add(iv);

            const decParsed = JSON.parse(dec);

            safeLog("Received encrypted message from client:", decParsed?.header); // nie den Inhalt: Texte, Passwörter, Tokens
            service.send({ type: "WS_MESSAGE_ENCRYPTED", parsed: decParsed });
            break;
        }
        default:
            console.warn("Unknown message type:",        (parsedMsg as { type: unknown }).type);
    }
}

// Verbindet einen Socket mit seinem Actor. Fehler einer Verbindung dürfen nur diese Verbindung
// beenden: ohne die Handler hier beendet jeder davon den ganzen Prozess.
export function attachClient(client: Client, service: Service) {
    const drop = (err: unknown) => {
        // Die Meldung von JSON.parse zitiert den entschlüsselten Inhalt
        safeLog("Connection error, closing:", err instanceof SyntaxError ? "ungültiges JSON" : (err as Error | undefined)?.message);
        client.close();
    };

    service.subscribe({
        next:  (state) => safeLog("State:", state.value),
        error: drop,
    });
    service.start();

    client.on("message", (msg) => handleClientMessage(client, service, msg).catch(drop));
    client.on("error", drop); // z. B. Frame größer als maxPayload
    client.on("close", () => safeLog("Connection closed"));
}

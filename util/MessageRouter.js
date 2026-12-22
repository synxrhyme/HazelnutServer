const { aesGcmDecrypt } = require("./CryptUtils");
const { safeLog }       = require("./ServerControl");

// Verteilt eingehende WebSocket-Frames an die mainMachine.
// Aus main.js extrahiert (Verhalten unverändert), damit es einzeln testbar ist.
async function handleClientMessage(client, service, msg) {
    const parsedMsg = JSON.parse(msg.toString());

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
            const decParsed = JSON.parse(dec);

            safeLog("Received encrypted message from client:", dec);
            service.send({ type: "WS_MESSAGE_ENCRYPTED", parsed: decParsed });
            break;
        }
        default:
            console.warn("Unknown message type:",        parsedMsg);
    }
}

// Verbindet einen Socket mit seinem Actor. Fehler einer Verbindung dürfen nur diese Verbindung
// beenden: ohne die Handler hier beendet jeder davon den ganzen Prozess.
function attachClient(client, service) {
    const drop = (err) => {
        safeLog("Connection error, closing:", err?.message);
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

module.exports = { handleClientMessage, attachClient };

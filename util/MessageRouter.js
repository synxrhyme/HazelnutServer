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

module.exports = { handleClientMessage };

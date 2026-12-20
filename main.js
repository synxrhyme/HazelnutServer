require('dotenv').config();

const { createActor }     = require("xstate");
const serviceAccount      = require("./serviceAccountKey.json");
const admin               = require("firebase-admin");
const mongoose            = require("mongoose");
const { WebSocketServer } = require("ws");

const { mainMachine }     = require("./machines/mainMachine");
const { rl, safeLog } = require("./util/ServerControl");
const { createWebApp }        = require("./util/WebApp");
const { handleClientMessage } = require("./util/MessageRouter");
const { createReplHandler }   = require("./util/ReplCommands");

const { ChatScheme }      = require("./schemes/ChatScheme");
const { MessageScheme }   = require("./schemes/MessageScheme");
const { UserScheme }      = require("./schemes/UserScheme");

admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
const JWT_SECRET_KEY = process.env.JWT_SECRET;

const app = createWebApp();
app.listen(1001, () => safeLog("HTTPS Server listening on port 1001"));

const dbConnection = mongoose.createConnection("mongodb://server:supersecuremongodbpassword@127.0.0.1:27017/hazelnut_db?authSource=admin");
const wss = new WebSocketServer({ port: 1002, maxPayload: 10 * 1024 });

const User    = dbConnection.model("User", UserScheme, "hazelnut_userdb");
const Message = dbConnection.model("Message", MessageScheme, "hazelnut_msgdb");
const Chat    = dbConnection.model("Chat", ChatScheme, "hazelnut_chatdb");

rl.prompt();

const handleReplLine = createReplHandler({ wss, User, Chat, Message });

rl.on("line", async (line) => {
    await handleReplLine(line);
    rl.prompt();
});

rl.on("close", () => {
    console.log("CLI beendet");
    process.exit(0);
});

wss.on("connection", (client) => {
    safeLog("New client connected");

    const service = createActor(mainMachine, {
        input: {
            wss:          wss,
            client:       client,
            dbConnection: dbConnection,
            jwtSecretKey: JWT_SECRET_KEY,

            userModel:    User,
            messageModel: Message,
            chatModel:    Chat
        }
    });

    service.start();

    service.subscribe((state) => {
        safeLog("State:", state.value);
    });

    client.on("message", (msg) => handleClientMessage(client, service, msg));

    client.on("close", () => {
        safeLog("Connection closed");
    });
});

module.exports = { wss, User, Message, Chat };
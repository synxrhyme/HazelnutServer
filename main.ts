import 'dotenv/config';

import { createActor } from "xstate";
import admin from "firebase-admin";
import mongoose from "mongoose";
import { WebSocketServer } from "ws";

import { mainMachine } from "./machines/mainMachine";
import { rl, safeLog } from "./util/ServerControl";
import { createWebApp, hasWebsite } from "./util/WebApp";
import { attachClient } from "./util/MessageRouter";
import { createReplHandler } from "./util/ReplCommands";

import { ChatScheme } from "./schemes/ChatScheme";
import { MessageScheme } from "./schemes/MessageScheme";
import { UserScheme } from "./schemes/UserScheme";
import type * as Types from "./types";

// Nicht im Repo, deshalb require statt import: sonst scheitert die Typprüfung ohne die Datei
const serviceAccount = require("./serviceAccountKey.json");

admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
const JWT_SECRET_KEY = process.env.JWT_SECRET!;

// public/ liegt nicht im Repo: Wer nur den Chat-Server betreibt, hat keine Website
if (hasWebsite()) createWebApp().listen(1001, () => safeLog("Website listening on port 1001"));

const dbConnection = mongoose.createConnection(process.env.MONGO_URI!);
const wss = new WebSocketServer({ port: 1002, maxPayload: 10 * 1024 });
const clientList = wss as unknown as Types.ClientList; // dieselben Sockets, nur mit unseren Zusatzfeldern

const User    = dbConnection.model<Types.User>("User", UserScheme, "hazelnut_userdb");
const Message = dbConnection.model<Types.Message>("Message", MessageScheme, "hazelnut_msgdb");
const Chat    = dbConnection.model<Types.Chat>("Chat", ChatScheme, "hazelnut_chatdb");

rl.prompt();

const handleReplLine = createReplHandler({ wss: clientList, User, Chat, Message });

rl.on("line", async (line) => {
    await handleReplLine(line);
    rl.prompt();
});

rl.on("close", () => {
    console.log("CLI beendet");
    process.exit(0);
});

wss.on("connection", (client: Types.Client) => {
    safeLog("New client connected");

    const service = createActor(mainMachine, {
        input: {
            wss:          clientList,
            client:       client,
            dbConnection: dbConnection,
            jwtSecretKey: JWT_SECRET_KEY,

            userModel:    User,
            messageModel: Message,
            chatModel:    Chat
        }
    });

    attachClient(client, service);
});

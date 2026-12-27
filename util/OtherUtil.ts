import { aesGcmEncrypt } from "./CryptUtils";
import { safeLog } from "./ServerControl";
import { StatusCodes, type StatusCode } from "../schemes/StatusCodes";
import jwt from "jsonwebtoken";
import admin from "firebase-admin";
import type { Broadcast, ChatMessage } from "../schemes/Protocol";
import type { Chat, ChatModel, ClientList, MessageModel, User, UserDocument, UserModel } from "../types";

const JWT_SECRET_KEY = process.env.JWT_SECRET!;

export async function auth(userModel: UserModel, userId: string, token: string): Promise<StatusCode> {
    try {
        const user = await userModel.findOne({ userId: userId });
        if (user == null) return StatusCodes.AUTH_USER_NOT_FOUND;

        const payload = jwt.verify(token, JWT_SECRET_KEY) as jwt.JwtPayload;
        if (payload.userId !== userId) return StatusCodes.AUTH_TOKEN_INVALID;

        return StatusCodes.SUCCESS;
    }

    catch (error) {
        const err = error as Error;
        if (err.name === "TokenExpiredError") return StatusCodes.AUTH_TOKEN_EXPIRED;
        if (err.name === "JsonWebTokenError") return StatusCodes.AUTH_TOKEN_INVALID;
        console.error("auth() Fehler:", err);
        return StatusCodes.UNKNOWN_ERROR;
    }
}

export function isEmptyObject(obj: object) {
    for (var key in obj) {
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
            return false;
        }
    }
    return true;
}

// FCM erlaubt 4096 Bytes Daten; verschlüsselt und als base64 wird der Inhalt um ein Drittel länger
const MAX_PUSH_CONTENT_BYTES = 2800;
const PUSH_PREVIEW_CHARS = 200;

export const validPushKey = (key: unknown) =>
    typeof key === "string" && Buffer.from(key, "base64").length === 32 ? key : null;

// Google sieht vom Inhalt nur den Geheimtext. Der Server verschlüsselt, bis das mit Ende-zu-Ende der Absender tut.
async function pushData(user: User, chat: Pick<Chat, "chatId" | "chatName">, message: ChatMessage): Promise<Record<string, string>> {
    // Alte Apps haben keinen Schlüssel und kennen nur dieses Format
    if (!user.pushKey) return {
        type: "new_message",
        chatName: chat.chatName.toString(),
        chatId: chat.chatId.toString(),
        sentTimestamp: message.sentTimestamp,
    };

    let content = JSON.stringify({ ...message, chatName: chat.chatName });
    if (Buffer.byteLength(content) > MAX_PUSH_CONTENT_BYTES) {
        // Nur Vorschau: truncated sagt der App, dass sie den Text nicht speichern darf
        const text = Array.from(message.text).slice(0, PUSH_PREVIEW_CHARS).join("") + "…";
        content = JSON.stringify({ ...message, text, chatName: chat.chatName, truncated: true });
    }
    return { type: "new_message", ...await aesGcmEncrypt(Buffer.from(user.pushKey, "base64"), content) };
}

export async function sendPushNotification(user: User, chat: Pick<Chat, "chatId" | "chatName">, message: ChatMessage) {
    try {
        const started = Date.now();
        const response = await admin.messaging().send({
            token: user.fcmToken!, // wird nur mit Token aufgerufen
            data: await pushData(user, chat, message),
            android: {
                priority: "HIGH" as "high", // so erwartet es FCM, die Typen kennen nur Kleinschreibung
            },
            apns: {
                headers: {
                    "apns-priority": "10"
                },
                payload: {
                    aps: {
                        sound: "default"
                    }
                }
            }
        });
        safeLog(`Successfully sent message in ${Date.now() - started} ms:`, response);
    } catch (error) {
        safeLog("Error sending message:", error);
    }
}

// Löscht einen User samt Chat-Mitgliedschaften und eigenen Nachrichten (REPL delete_user + delete_account).
export async function deleteUserData(User: UserModel, Chat: ChatModel, Message: MessageModel, user: UserDocument) {
    await Promise.all([
        User.deleteOne({ _id: user._id }),
        Chat.updateMany({ users: user._id }, { $pull: { users: user._id } }),
        Message.deleteMany({ senderId: user.userId }),
        // Sonst könnten Nachrichten an ihn nie als von allen gelesen gelten
        Message.updateMany({ "receivers.userId": user.userId }, { $pull: { receivers: { userId: user.userId } } }),
    ]);
}

export async function broadcast(wss: ClientList, payload: Broadcast) {
    const receiversList = payload.body.receiversList;

    wss.clients.forEach(async (client) => {
        if (client.ready == true && receiversList.some(r => r.userId === client.userId)) {
            safeLog("broadcasting to:", client.userId);

            const _enc = await aesGcmEncrypt(client.sessionKey, JSON.stringify(payload));
            const response = JSON.stringify({ type: "enc", iv: _enc.iv, data: _enc.data, tag: _enc.tag });
            safeLog("response", response);
            
            client.send(response);
        }
    });
};

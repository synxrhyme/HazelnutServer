const { aesGcmEncrypt } = require("./CryptUtils");
const { safeLog } = require("./ServerControl");
const { StatusCodes } = require("../schemes/StatusCodes");
const jwt = require("jsonwebtoken");
const admin = require("firebase-admin");
const JWT_SECRET_KEY = process.env.JWT_SECRET;

async function auth(userModel, userId, token) {
    try {
        const user = await userModel.findOne({ userId: userId });
        if (user == null) return StatusCodes.AUTH_USER_NOT_FOUND;

        const payload = jwt.verify(token, JWT_SECRET_KEY);
        if (payload.userId !== userId) return StatusCodes.AUTH_TOKEN_INVALID;

        return StatusCodes.SUCCESS;
    }

    catch (err) {
        if (err.name === "TokenExpiredError") return StatusCodes.AUTH_TOKEN_EXPIRED;
        if (err.name === "JsonWebTokenError") return StatusCodes.AUTH_TOKEN_INVALID;
        console.error("auth() Fehler:", err);
        return StatusCodes.UNKNOWN_ERROR;
    }
}

function isEmptyObject(obj) {
    for (var key in obj) {
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
            return false;
        }
    }
    return true;
}

async function sendPushNotification(fcmToken, chat, sentTimestamp) {
    const message = {
        token: fcmToken,
        data: {
            type: "new_message",
            chatName: chat.chatName.toString(),
            chatId: chat.chatId.toString(),
            sentTimestamp: sentTimestamp,
        },
        android: {
            priority: "HIGH",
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
    };

    try {
        const response = await admin.messaging().send(message);
        safeLog("Successfully sent message:", response);
    } catch (error) {
        safeLog("Error sending message:", error);
    }
}

// Löscht einen User samt Chat-Mitgliedschaften und eigenen Nachrichten (REPL delete_user + delete_account).
async function deleteUserData(User, Chat, Message, user) {
    await Promise.all([
        User.deleteOne({ _id: user._id }),
        Chat.updateMany({ users: user._id }, { $pull: { users: user._id } }),
        Message.deleteMany({ senderId: user.userId }),
        // Sonst könnten Nachrichten an ihn nie als von allen gelesen gelten
        Message.updateMany({ "receivers.userId": user.userId }, { $pull: { receivers: { userId: user.userId } } }),
    ]);
}

async function broadcast(wss, payload) {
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

module.exports = {
    deleteUserData,
    auth,
    isEmptyObject,
    sendPushNotification,
    broadcast
}
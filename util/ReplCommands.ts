import { safeLog } from "./ServerControl";
import { deleteUserData } from "./OtherUtil";
import type { ChatModel, ClientList, MessageModel, UserModel } from "../types";

type ReplInput = {
    wss: ClientList;
    User: UserModel;
    Chat: ChatModel;
    Message: MessageModel;
    log?: typeof safeLog;
};

// REPL-Befehle der Server-Konsole. Aus main.ts extrahiert (Verhalten unverändert),
// damit sie mit Fake-Models testbar sind.
export function createReplHandler({ wss, User, Chat, Message, log = safeLog }: ReplInput) {
    return async function handleReplLine(line: string) {
        const input = line.trim();
        const parts = input.split(" ");

        switch (parts[0]) {
            case "status":
                log(`[cmd] Server läuft, ${wss.clients.size} Clients verbunden`);
                break;

            case "delete_user": {
                const username = parts[1];

                const user = await User.findOne({ username });
                if (!user) {
                    log(`[cmd] User ${username} nicht gefunden`);
                    break;
                }

                try {
                    await deleteUserData(User, Chat, Message, user);
                    log(`[cmd] User ${username} vollständig gelöscht`);
                } catch (err) {
                    log(`[cmd] Fehler beim Löschen von User ${username}:`, err);
                }

                break;
            }

            case "delete_chat": {
                const chatName = parts[1];

                const chat = await Chat.findOne({ chatName: chatName });
                if (!chat) {
                    log(`[cmd] Chat ${chatName} nicht gefunden`);
                    break;
                }

                try {
                    await Promise.all([
                        Chat.deleteOne({ chatId: chat.chatId }),
                        Message.deleteMany({ chatId: chat.chatId }),
                    ]);
                    log(`[cmd] Chat ${chatName} vollständig gelöscht`);
                } catch (err) {
                    log(`[cmd] Fehler beim Löschen von Chat ${chatName}:`, err);
                }

                break;
            }

            case "delete_all": {
                try {
                    await Promise.all([
                        User.deleteMany({}),
                        Chat.deleteMany({}),
                        Message.deleteMany({}),
                    ]);
                    log(`[cmd] Alle Daten vollständig gelöscht`);
                } catch (err) {
                    log(`[cmd] Fehler beim Löschen der Daten:`, err);
                }

                break;
            }

            case "reload": {
                wss.clients.forEach((client) => {
                    client.close(1000, "Server reload");
                });

                log(`[cmd] Alle Clients getrennt`);
            }

            default:
                log(`[cmd] Unbekannter Befehl: ${input}`);
        }
    };
}

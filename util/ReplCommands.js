const { safeLog } = require("./ServerControl");

// REPL-Befehle der Server-Konsole. Aus main.js extrahiert (Verhalten unverändert),
// damit sie mit Fake-Models testbar sind.
function createReplHandler({ wss, User, Chat, Message, log = safeLog }) {
    return async function handleReplLine(line) {
        const input = line.trim();
        const parts = input.split(" ");

        switch (parts[0]) {
            case "status":
                log(`[cmd] Server läuft, ${wss.clients.length} Clients verbunden`);
                break;

            case "delete_user": {
                const username = parts[1];

                const user = await User.findOne({ username });
                if (!user) {
                    log(`[cmd] User ${username} nicht gefunden`);
                    break;
                }

                try {
                    await Promise.all([
                        User.deleteOne({ _id: user._id }),
                        Chat.updateMany(
                            { users: user._id },
                            { $pull: { users: user._id } }
                        ),
                        Message.deleteMany({ senderId: user.userId }), // oder user._id, je nach Schema
                    ]);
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
                        Message.deleteMany({ chatId: chat._id }),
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

module.exports = { createReplHandler };

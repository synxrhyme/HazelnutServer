import readline from "readline";

export const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    prompt: "> ",
});

export function safeLog(...args: unknown[]) {
    readline.cursorTo(process.stdout, 0);
    readline.clearLine(process.stdout, 0);
    console.log(...args);
    rl.prompt(true); // true = force redraw inkl. bereits getippter Eingabe
}

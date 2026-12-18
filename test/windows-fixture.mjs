// Windows CreateProcess cannot run the fake CLI's Unix shebang. Translate only
// that exact fixture to Node in the test server, without adding a shell or a
// test-specific executable exception to the production server.
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { fileURLToPath } from "node:url";

const fixture = fileURLToPath(new URL("./fake-bws.mjs", import.meta.url));
const spawn = childProcess.spawn;
childProcess.spawn = (command, args, options) =>
  command === fixture
    ? spawn(process.execPath, [fixture, ...args], options)
    : spawn(command, args, options);
syncBuiltinESMExports();

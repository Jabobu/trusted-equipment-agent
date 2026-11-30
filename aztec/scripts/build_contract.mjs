// Run only the pinned CLI's compiler and TypeScript binding commands. Loading
// the full server CLI would also initialize unused networking/crypto modules.
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const imageRequire = createRequire('/usr/src/yarn-project/aztec/package.json');
const { Command } = imageRequire('commander');
const { injectCompileCommand } = await import('/usr/src/yarn-project/aztec/dest/cli/cmds/compile.js');
const { injectCommands } = await import(pathToFileURL(imageRequire.resolve('@aztec-labs/builder')).href);
const program = new Command().enablePositionalOptions();
injectCompileCommand(program, console.log);
injectCommands(program);
await program.parseAsync(process.argv);

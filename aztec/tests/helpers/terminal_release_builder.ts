// Compatibility shim: the shared B4f terminal-release builder is production-owned
// under aztec/scripts/lib. Tests keep this path while imports are migrated.

export * from '../../scripts/lib/terminal_release_builder.js';

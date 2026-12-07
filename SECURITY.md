# Security

This testnet prototype uses development hardware and test funds. The Durable Object grants exclusive booking, the sponsor pays the fee, and the workstation relay holds the ephemeral lease co-signing key. The operator endorses the hardware profile. Production escrow, dispute resolution and independent enrollment are described in the [go-live plan](docs/CONCORDIUM_GO_LIVE_PLAN.md).

Keep wallet exports, signer and tunnel credentials, relay tokens, the shared hold key, controller evidence keys and private site configuration in operator-controlled storage. The relay SQLite database contains signing and recovery state. Its WAL and journal files, buyer session secrets, opening anchors, raw controller output and preview frames also belong in private storage.

## Reporting a vulnerability

To share a report privately with the repository owner, create a private GitHub repository under your account. Invite only `Jabobu` as a collaborator and verify the account against the owner of this project. Include the affected revision, component, impact and redacted evidence. Keep wallet exports, journal contents, live credentials and device identifiers out of the report. [Repository owner](https://github.com/Jabobu/trusted-equipment-agent) · [Inviting a collaborator to a personal repository](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/inviting-collaborators-to-a-personal-repository)

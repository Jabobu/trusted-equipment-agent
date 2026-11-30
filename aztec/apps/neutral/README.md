# Neutral Actor Apps

These entrypoints cover operations that are not owned exclusively by one
protocol party. Settlement actions (under `apps/client/` and `apps/cell/`)
accept `--actor-role cell|client`; the selected wallet must resolve to that
party's address in the funded deal. Possession of the required private Channel
note remains the contract-level authority check.

The same app must run on the platform that owns the selected party's PXE state.
Private wallet state must not be copied between the Client workstation and the
Cell platform merely to change actor placement.

# Client Actor Apps

This directory contains client-actor Aztec actions. These files are
operator entrypoints, but protocol and verification logic should live in shared
helpers where practical.

Do not copy customer wallet/PXE state, client authorization keys, or client private
state to the Jetson.

## Distributed Actions

| Capability | Preferred alias | Canonical app |
|---|---|---|
| Prepare customer wallet, token, and client state | `yarn client:prepare:distributed` | `apps/client/distributed_client_prepare.ts` |
| Authorize open | `yarn client:authorize:distributed` | `apps/client/distributed_client_authorize_open.ts` |
| Deploy channel and init/deposit | `yarn client:init:distributed` | `apps/client/distributed_client_init_deposit.ts` |
| Confirm public OPEN before motion | `yarn client:confirm-open:distributed` | `apps/client/distributed_client_confirm_open.ts` |
| Generate live co-signature settlement proof | `yarn client:cosig-proof:distributed` | `apps/client/generate_live_cosig_proof.ts` |
| Close and finalize | `yarn client:close-finalize:distributed` | `apps/client/distributed_client_close_finalize.ts` |
| Zero-work close opened channel | `yarn client:zero-work-close:distributed` | `apps/client/distributed_client_zero_work_close.ts` |
| Finalize zero-work close | `yarn client:zero-work-finalize:distributed` | `apps/client/distributed_client_zero_work_finalize.ts` |
| Cancel unopened channel | `yarn client:cancel-unopened:distributed` | `apps/client/distributed_client_unopened_recovery.ts --action cancel` |
| Refund unopened channel | `yarn client:refund-unopened:distributed` | `apps/client/distributed_client_unopened_recovery.ts --action refund` |

## Orchestration Boundary

The customer runtime (`runtime/client/customer/`) drives live lifecycles. It
keeps one authenticated coordinator session alive from receipt 0 through
execution; do not resume a job with an ad hoc coordinator client process.

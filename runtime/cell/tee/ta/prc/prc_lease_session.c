/* SPDX-License-Identifier: BSD-2-Clause */
/* Protected lease state. No chain-state claim is made by these commands. */
#include <string.h>
#include <tee_internal_api.h>
#include <crypto.h>
#include <receipt.h>
#include <lease_execution_ta.h>
#include <prc_crypto.h>
#include <prc_policy.h>
#include <prc_lease_auth.h>
#include <prc_lease_session.h>

#define PARAMS(a, b, c, d) TEE_PARAM_TYPES(a, b, c, d)

/* Deliberately volatile: an instance restart loses continuity and bounded
 * authorizations fail closed. The original TA also kept job time in memory. */
static struct { int valid; uint64_t start, last; uint8_t job[32], agreement[32]; } lease_clock;
void prc_lease_time_reset(void) { memset(&lease_clock, 0, sizeof(lease_clock)); }
static int clock_now(uint64_t *out)
{
    TEE_Time t;
    TEE_GetSystemTime(&t);
    if(t.millis >= 1000) return 0;
    *out=(uint64_t)t.seconds*1000u+t.millis;
    return 1;
}
static int elapsed_for(const struct prc_state *s, uint64_t *elapsed)
{
    uint64_t now;
    *elapsed=0;
    if(!lease_clock.valid || memcmp(s->job,lease_clock.job,32) ||
       memcmp(s->agreement_hash,lease_clock.agreement,32) || !clock_now(&now) ||
       now<lease_clock.start || now<lease_clock.last) {
        lease_clock.valid=0;
        return 0;
    }
    lease_clock.last=now; *elapsed=now-lease_clock.start;
    return 1;
}

TEE_Result prc_lease_sign_receipt(mfg_receipt_t *receipt,
                                  const struct prc_state *state)
{
    uint8_t wire[MFG_RECEIPT_SIZE];
    uint8_t digest[MFG_HASH_SIZE];
    TEE_Result result;

    memcpy(receipt->receipt_domain, MFG_RECEIPT_V2_DOMAIN, MFG_HASH_SIZE);
    if (receipt->sequence)
        memcpy(receipt->origin_hash, state->receipt0_hash, MFG_HASH_SIZE);
    else
        memset(receipt->origin_hash, 0, MFG_HASH_SIZE);

    receipt_serialize(receipt, wire);
    result = crypto_sha256(wire, RECEIPT_SIGNABLE_SIZE, digest);
    if (result != TEE_SUCCESS)
        return result;
    return crypto_sign(digest, receipt->jetson_sig);
}

TEE_Result prc_lease_open(uint32_t pt, TEE_Param p[4])
{
    uint8_t input[PRC_LEASE_AGREEMENT_SIZE + PRC_LEASE_SIGNATURE_SIZE];
    uint8_t agreement_hash[MFG_HASH_SIZE];
    uint8_t initial[MFG_JOB_ID_SIZE + MFG_PUBKEY_SIZE];
    uint8_t scope;
    struct prc_state state;
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    mfg_receipt_t receipt;
    TEE_Result result;
    uint64_t start_time = 0;
    int start_valid;

    if (pt != PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT, 0, 0) ||
        p[0].memref.size != sizeof(input) || !p[0].memref.buffer || !p[1].memref.buffer)
        return TEE_ERROR_BAD_PARAMETERS;
    if (p[1].memref.size < MFG_RECEIPT_SIZE) {
        p[1].memref.size = MFG_RECEIPT_SIZE;
        return TEE_ERROR_SHORT_BUFFER;
    }

    result = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_READ | TEE_MEMORY_ACCESS_ANY_OWNER,
                                         p[0].memref.buffer, sizeof(input));
    if (result != TEE_SUCCESS)
        return result;
    result = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE | TEE_MEMORY_ACCESS_ANY_OWNER,
                                         p[1].memref.buffer, MFG_RECEIPT_SIZE);
    if (result != TEE_SUCCESS)
        return result;
    TEE_MemMove(input, p[0].memref.buffer, sizeof(input));

    result = prc_state_load(&state);
    if (result != TEE_SUCCESS)
        return result;
    if ((state.lease_phase != PRC_LEASE_NONE && state.lease_phase != PRC_LEASE_CLOSED) || state.status != PRC_STATE_IDLE)
        return TEE_ERROR_BAD_STATE;

    /* The original opening binds job and customer to Receipt0. The customer
     * must compare the committed agreement before co-signing Receipt0. */
    result = prc_lease_check_agreement(input, PRC_LEASE_AGREEMENT_SIZE,
        input + PRC_LEASE_AGREEMENT_SIZE, PRC_LEASE_SIGNATURE_SIZE,
        input + PRC_AGREEMENT_JOB_OFFSET, input + PRC_AGREEMENT_CUSTOMER_OFFSET,
        PRC_POLICY_FINGERPRINT, &scope, agreement_hash);
    if (result != TEE_SUCCESS)
        return result;

    result = prc_key_open(&key);
    if (result != TEE_SUCCESS)
        return result;
    TEE_CloseObject(key);

    /* Start a fresh receipt chain after a closed lease. Keep controller boot,
     * freshness, last execution and must_new_boot across lease boundaries. */
    state.receipt_sequence = 0;
    memset(state.receipt0_hash, 0, sizeof(state.receipt0_hash));
    memset(state.previous_receipt_hash, 0, sizeof(state.previous_receipt_hash));
    memset(state.current_receipt, 0, sizeof(state.current_receipt));
    memset(state.operation_id, 0, sizeof(state.operation_id));
    memset(state.report_result, 0, sizeof(state.report_result));
    memset(state.abort_ack, 0, sizeof(state.abort_ack));
    memset(state.abort_auth_hash, 0, sizeof(state.abort_auth_hash));
    memcpy(state.job, input + PRC_AGREEMENT_JOB_OFFSET, MFG_JOB_ID_SIZE);
    memcpy(state.customer_xy, input + PRC_AGREEMENT_CUSTOMER_OFFSET, MFG_PUBKEY_SIZE);
    memcpy(state.agreement_hash, agreement_hash, MFG_HASH_SIZE);
    state.scope_mask = scope;
    state.lease_phase = PRC_LEASE_RECEIPT0_PENDING;

    memset(&receipt, 0, sizeof(receipt));
    memcpy(receipt.job_id, state.job, MFG_JOB_ID_SIZE);
    memcpy(initial, state.job, MFG_JOB_ID_SIZE);
    memcpy(initial + MFG_JOB_ID_SIZE, state.customer_xy, MFG_PUBKEY_SIZE);
    result = crypto_sha256(initial, sizeof(initial), receipt.command_digest);
    if (result != TEE_SUCCESS)
        return result;
    memcpy(receipt.sensor_digest, state.agreement_hash, MFG_HASH_SIZE);
    receipt.policy_verdict = MFG_VERDICT_ACCEPT;
    result = prc_lease_sign_receipt(&receipt, &state);
    if (result != TEE_SUCCESS)
        return result;

    start_valid = clock_now(&start_time);
    receipt_serialize(&receipt, state.current_receipt);
    result = prc_state_store(&state);
    if (result != TEE_SUCCESS)
        return result;
    prc_lease_time_reset();
    if(start_valid) {
        lease_clock.valid=1; lease_clock.start=lease_clock.last=start_time;
        memcpy(lease_clock.job,state.job,32); memcpy(lease_clock.agreement,state.agreement_hash,32);
    }
    TEE_MemMove(p[1].memref.buffer, state.current_receipt, MFG_RECEIPT_SIZE);
    p[1].memref.size = MFG_RECEIPT_SIZE;
    return TEE_SUCCESS;
}

TEE_Result prc_lease_confirm(uint32_t pt, TEE_Param p[4])
{
    struct prc_state state;
    mfg_receipt_t receipt;
    uint8_t signature[MFG_SIG_SIZE];
    uint8_t hash[MFG_HASH_SIZE];
    TEE_Result result;

    if (pt != PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_VALUE_OUTPUT, 0, 0) ||
        p[0].memref.size != sizeof(signature) || !p[0].memref.buffer)
        return TEE_ERROR_BAD_PARAMETERS;
    result = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_READ | TEE_MEMORY_ACCESS_ANY_OWNER,
                                         p[0].memref.buffer, sizeof(signature));
    if (result != TEE_SUCCESS)
        return result;
    TEE_MemMove(signature, p[0].memref.buffer, sizeof(signature));

    result = prc_state_load(&state);
    if (result != TEE_SUCCESS)
        return result;
    /* A repeated exact customer signature is an idempotent acknowledgement. */
    if (state.lease_phase == PRC_LEASE_ACTIVE && state.status != PRC_STATE_AWAITING_CUSTOMER &&
        !memcmp(state.current_receipt + 270, signature, MFG_SIG_SIZE)) {
        p[1].value.a = 0;
        return TEE_SUCCESS;
    }
    if (state.lease_phase != PRC_LEASE_RECEIPT0_PENDING &&
        !(state.lease_phase == PRC_LEASE_ACTIVE && state.status == PRC_STATE_AWAITING_CUSTOMER))
        return TEE_ERROR_BAD_STATE;

    receipt_deserialize(state.current_receipt, &receipt);
    if (receipt.sequence != state.receipt_sequence)
        return TEE_ERROR_CORRUPT_OBJECT;
    result = receipt_hash(&receipt, hash);
    if (result != TEE_SUCCESS)
        return result;
    result = crypto_verify(state.customer_xy, hash, signature);
    if (result != TEE_SUCCESS)
        return result;

    memcpy(receipt.client_cosig, signature, MFG_SIG_SIZE);
    result = receipt_hash(&receipt, hash);
    if (result != TEE_SUCCESS)
        return result;
    if (state.receipt_sequence == UINT32_MAX)
        return TEE_ERROR_OVERFLOW;

    memcpy(state.previous_receipt_hash, hash, MFG_HASH_SIZE);
    receipt_serialize(&receipt, state.current_receipt);
    if (state.lease_phase == PRC_LEASE_RECEIPT0_PENDING) {
        memcpy(state.receipt0_hash, hash, MFG_HASH_SIZE);
        state.lease_phase = PRC_LEASE_ACTIVE;
    } else {
        state.next++;
        state.status = (state.scenario == 1 && state.next == 1) ?
            PRC_STATE_ACTIVE : PRC_STATE_DONE;
    }
    state.receipt_sequence++;
    result = prc_state_store(&state);
    if (result != TEE_SUCCESS)
        return result;
    p[1].value.a = 0;
    return TEE_SUCCESS;
}

TEE_Result prc_lease_get(uint32_t pt, TEE_Param p[4])
{
    struct prc_state state;
    TEE_Result result;

    if (pt != PARAMS(TEE_PARAM_TYPE_MEMREF_OUTPUT, 0, 0, 0) || !p[0].memref.buffer)
        return TEE_ERROR_BAD_PARAMETERS;
    if (p[0].memref.size < MFG_RECEIPT_SIZE) {
        p[0].memref.size = MFG_RECEIPT_SIZE;
        return TEE_ERROR_SHORT_BUFFER;
    }
    result = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE | TEE_MEMORY_ACCESS_ANY_OWNER,
                                         p[0].memref.buffer, MFG_RECEIPT_SIZE);
    if (result != TEE_SUCCESS)
        return result;
    result = prc_state_load(&state);
    if (result != TEE_SUCCESS)
        return result;
    if (state.lease_phase == PRC_LEASE_NONE)
        return TEE_ERROR_BAD_STATE;
    TEE_MemMove(p[0].memref.buffer, state.current_receipt, MFG_RECEIPT_SIZE);
    p[0].memref.size = MFG_RECEIPT_SIZE;
    return TEE_SUCCESS;
}

TEE_Result prc_lease_require_idle(void)
{
    struct prc_state state;
    TEE_Result result = prc_state_load(&state);

    if (result != TEE_SUCCESS)
        return result;
    if (state.lease_phase != PRC_LEASE_NONE || state.status != PRC_STATE_IDLE)
        return TEE_ERROR_BAD_STATE;
    return TEE_SUCCESS;
}

TEE_Result prc_lease_require_statement_ready(void)
{
    struct prc_state state;
    TEE_Result result=prc_state_load(&state);
    if(result!=TEE_SUCCESS) return result;
    if(state.status!=PRC_STATE_IDLE ||
       (state.lease_phase!=PRC_LEASE_NONE && state.lease_phase!=PRC_LEASE_CLOSED))
        return TEE_ERROR_BAD_STATE;
    return TEE_SUCCESS;
}

/* The historical pending-abort wire format is retained. Unknown or incomplete
 * PRC evidence has no pending receipt: its receipt hash is zero. An unknown
 * report also has a zero report digest. No host claim creates a receipt. */
/* Original Q9 pending-abort V1 offsets, with PRC digests in the receipt
 * command/evidence slots. All multibyte integers are little-endian. */
enum {
    AUTH_JOB=16, AUTH_ORIGIN=48, AUTH_SEQUENCE=80, AUTH_VERDICT=84,
    AUTH_RESERVED=85, AUTH_PREV=88, AUTH_COMMAND=120, AUTH_REPORT=152,
    AUTH_PENDING=184, AUTH_DIAG=248, AUTH_DEADLINE=312, AUTH_REASON=320,
    AUTH_CUSTOMER_KEY=324, AUTH_SIGNATURE=356,
    ACK_JOB=16, ACK_ORIGIN=48, ACK_SEQUENCE=80, ACK_REASON=84,
    ACK_PENDING=88, ACK_TERMINAL=120, ACK_PREV=152, ACK_AUTH=184,
    ACK_DIAG=216, ACK_SIGNATURE=256
};
static uint32_t get_le32(const uint8_t *p)
{ return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); }
static void put_le32(uint8_t *p, uint32_t v)
{ p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24); }
static int all_zero(const uint8_t *p, size_t n)
{ size_t i; for(i=0;i<n;i++) if(p[i]) return 0; return 1; }
TEE_Result prc_lease_pending_info(uint32_t pt, TEE_Param p[4])
{
    struct prc_state s;
    mfg_receipt_t receipt;
    uint8_t out[200] = {0};
    TEE_Result r;

    if (pt != PARAMS(TEE_PARAM_TYPE_MEMREF_OUTPUT, 0, 0, 0) || !p[0].memref.buffer)
        return TEE_ERROR_BAD_PARAMETERS;
    if (p[0].memref.size < sizeof(out)) {
        p[0].memref.size = sizeof(out);
        return TEE_ERROR_SHORT_BUFFER;
    }
    r = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE | TEE_MEMORY_ACCESS_ANY_OWNER,
                                    p[0].memref.buffer, sizeof(out));
    if (r) return r;
    r = prc_state_load(&s);
    if (r) return r;
    if (s.lease_phase != PRC_LEASE_ACTIVE ||
        (s.status != PRC_STATE_PENDING && s.status != PRC_STATE_AWAITING_CUSTOMER &&
         s.status != PRC_STATE_AWAITING_ABORT))
        return TEE_ERROR_BAD_STATE;
    put_le32(out, s.status);
    put_le32(out + 4, s.receipt_sequence);
    memcpy(out + 8, s.job, 32);
    memcpy(out + 40, s.receipt0_hash, 32);
    memcpy(out + 72, s.previous_receipt_hash, 32);
    memcpy(out + 104, s.command_digest, 32);
    if (s.status == PRC_STATE_AWAITING_CUSTOMER || s.status == PRC_STATE_AWAITING_ABORT)
        memcpy(out + 136, s.report_result + 56, 32);
    if (s.status == PRC_STATE_AWAITING_CUSTOMER) {
        receipt_deserialize(s.current_receipt, &receipt);
        r = receipt_hash(&receipt, out + 168);
        if (r) return r;
    }
    TEE_MemMove(p[0].memref.buffer, out, sizeof(out));
    p[0].memref.size = sizeof(out);
    return TEE_SUCCESS;
}
static TEE_Result domain_hash(const char *domain,const uint8_t *body,size_t len,uint8_t hash[32])
{
    uint8_t buf[400]; size_t n=strlen(domain);
    if(n+len>sizeof(buf)) return TEE_ERROR_BAD_PARAMETERS;
    memcpy(buf,domain,n); memcpy(buf+n,body,len);
    return crypto_sha256(buf,n+len,hash);
}
static TEE_Result terminal(struct prc_state *s,uint64_t elapsed)
{
    mfg_receipt_t receipt; TEE_Result r;
    memset(&receipt,0,sizeof(receipt)); memcpy(receipt.job_id,s->job,32);
    receipt.sequence=s->receipt_sequence;
    receipt.timestamp_ms=elapsed;
    memcpy(receipt.prev_hash,s->previous_receipt_hash,32);
    receipt.policy_verdict=MFG_VERDICT_ACCEPT;
    r=prc_lease_sign_receipt(&receipt,s); if(r) return r;
    receipt_serialize(&receipt,s->current_receipt);
    s->lease_phase=PRC_LEASE_CLOSED;
    s->status=PRC_STATE_IDLE; s->scenario=0; s->next=0; s->expected_count=0;
    return TEE_SUCCESS;
}
TEE_Result prc_lease_close(uint32_t pt,TEE_Param p[4])
{
    struct prc_state s; TEE_Result r;
    if(pt!=PARAMS(TEE_PARAM_TYPE_MEMREF_OUTPUT,0,0,0) || !p[0].memref.buffer) return TEE_ERROR_BAD_PARAMETERS;
    if(p[0].memref.size<MFG_RECEIPT_SIZE) {p[0].memref.size=MFG_RECEIPT_SIZE; return TEE_ERROR_SHORT_BUFFER;}
    r=TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE|TEE_MEMORY_ACCESS_ANY_OWNER,p[0].memref.buffer,MFG_RECEIPT_SIZE); if(r) return r;
    r=prc_state_load(&s); if(r) return r;
    if(s.lease_phase==PRC_LEASE_ACTIVE) {
        if(s.status!=PRC_STATE_IDLE && s.status!=PRC_STATE_ACTIVE && s.status!=PRC_STATE_DONE) return TEE_ERROR_BAD_STATE;
        memset(s.abort_auth_hash,0,32); memset(s.abort_ack,0,sizeof(s.abort_ack));
        r=terminal(&s,0); if(r) return r;
        r=prc_state_store(&s); if(r) return r;
    } else if(s.lease_phase!=PRC_LEASE_CLOSED || !all_zero(s.abort_auth_hash,32)) return TEE_ERROR_BAD_STATE;
    TEE_MemMove(p[0].memref.buffer,s.current_receipt,MFG_RECEIPT_SIZE); p[0].memref.size=MFG_RECEIPT_SIZE;
    return TEE_SUCCESS;
}
TEE_Result prc_lease_provider_end(uint32_t pt,TEE_Param p[4])
{
    struct prc_state s; mfg_receipt_t receipt; uint8_t hash[MFG_HASH_SIZE]; TEE_Result r;
    if(pt!=PARAMS(TEE_PARAM_TYPE_MEMREF_OUTPUT,0,0,0) || !p[0].memref.buffer) return TEE_ERROR_BAD_PARAMETERS;
    if(p[0].memref.size<MFG_RECEIPT_SIZE) {p[0].memref.size=MFG_RECEIPT_SIZE; return TEE_ERROR_SHORT_BUFFER;}
    r=TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE|TEE_MEMORY_ACCESS_ANY_OWNER,p[0].memref.buffer,MFG_RECEIPT_SIZE); if(r) return r;
    r=prc_state_load(&s); if(r) return r;
    if(s.lease_phase==PRC_LEASE_RECEIPT0_PENDING) {
        receipt_deserialize(s.current_receipt,&receipt);
        r=receipt_hash(&receipt,hash); if(r) return r;
        memcpy(s.receipt0_hash,hash,MFG_HASH_SIZE);
        memcpy(s.previous_receipt_hash,hash,MFG_HASH_SIZE);
        s.receipt_sequence=1;
    } else if(s.lease_phase==PRC_LEASE_ACTIVE &&
              (s.status==PRC_STATE_PENDING || s.status==PRC_STATE_AWAITING_CUSTOMER ||
               s.status==PRC_STATE_AWAITING_ABORT)) {
        s.must_new_boot=1;
    } else return TEE_ERROR_BAD_STATE;
    memset(s.abort_auth_hash,0,sizeof(s.abort_auth_hash));
    memset(s.abort_ack,0,sizeof(s.abort_ack));
    r=terminal(&s,0); if(r) return r;
    r=prc_state_store(&s); if(r) return r;
    TEE_MemMove(p[0].memref.buffer,s.current_receipt,MFG_RECEIPT_SIZE); p[0].memref.size=MFG_RECEIPT_SIZE;
    return TEE_SUCCESS;
}
TEE_Result prc_lease_abort(uint32_t pt,TEE_Param p[4])
{
    static const char client_domain[]="DOMAIN_Q9_PENDING_ABORT_V1_CLIENT_SIG";
    static const char ack_domain[]="DOMAIN_Q9_PENDING_ABORT_ACK_V1_TA_SIG";
    uint8_t auth[420], hash[32], pending_hash[32]={0}, key_hash[32], report_hash[32]={0};
    uint8_t prehash[32], terminal_hash[32], ack[320];
    struct prc_state s; mfg_receipt_t receipt; TEE_Result r; uint32_t reason;
    uint64_t deadline,elapsed=0; int time_valid;
    if (pt != PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT,
                     TEE_PARAM_TYPE_MEMREF_OUTPUT, 0) ||
        !p[0].memref.buffer || !p[1].memref.buffer || !p[2].memref.buffer ||
        p[0].memref.size != sizeof(auth))
        return TEE_ERROR_BAD_PARAMETERS;
    if(p[1].memref.size<MFG_RECEIPT_SIZE || p[2].memref.size<sizeof(ack)) {
        p[1].memref.size=MFG_RECEIPT_SIZE; p[2].memref.size=sizeof(ack); return TEE_ERROR_SHORT_BUFFER;
    }
    r=TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_READ|TEE_MEMORY_ACCESS_ANY_OWNER,p[0].memref.buffer,sizeof(auth)); if(r)return r;
    r=TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE|TEE_MEMORY_ACCESS_ANY_OWNER,p[1].memref.buffer,MFG_RECEIPT_SIZE); if(r)return r;
    r=TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE|TEE_MEMORY_ACCESS_ANY_OWNER,p[2].memref.buffer,sizeof(ack)); if(r)return r;
    TEE_MemMove(auth,p[0].memref.buffer,sizeof(auth));
    r=crypto_sha256(auth,sizeof(auth),hash); if(r)return r;
    r=prc_state_load(&s); if(r)return r;
    if(s.lease_phase==PRC_LEASE_CLOSED) {
        if(all_zero(s.abort_auth_hash,32) || memcmp(hash,s.abort_auth_hash,32)) return TEE_ERROR_SECURITY;
        goto output;
    }
    if (s.lease_phase != PRC_LEASE_ACTIVE ||
        (s.status != PRC_STATE_PENDING && s.status != PRC_STATE_AWAITING_CUSTOMER &&
         s.status != PRC_STATE_AWAITING_ABORT))
        return TEE_ERROR_BAD_STATE;
    if (memcmp(auth, "MFGQ9AB1", 8) || auth[8] != 1 || auth[9] ||
        auth[10] || auth[11] || get_le32(auth + 12) != 356 ||
        !all_zero(auth + AUTH_RESERVED, 3))
        return TEE_ERROR_BAD_PARAMETERS;
    reason=get_le32(auth+AUTH_REASON);
    if(reason!=1 && reason!=2) return TEE_ERROR_BAD_PARAMETERS;
    deadline=(uint64_t)get_le32(auth+AUTH_DEADLINE) | ((uint64_t)get_le32(auth+AUTH_DEADLINE+4)<<32);
    time_valid=elapsed_for(&s,&elapsed);
    if(deadline && (!time_valid || elapsed>deadline)) return TEE_ERROR_SECURITY;
    if(s.status==PRC_STATE_AWAITING_CUSTOMER) {
        receipt_deserialize(s.current_receipt,&receipt);
        r=receipt_hash(&receipt,pending_hash); if(r)return r;
        memcpy(report_hash,receipt.sensor_digest,32);
    } else if(s.status==PRC_STATE_AWAITING_ABORT) memcpy(report_hash,s.report_result+56,32);
    r=crypto_sha256(s.customer_xy,64,key_hash); if(r)return r;
    if (get_le32(auth + AUTH_SEQUENCE) != s.receipt_sequence ||
        auth[AUTH_VERDICT] != MFG_VERDICT_ACCEPT ||
        memcmp(auth + AUTH_JOB, s.job, 32) ||
        memcmp(auth + AUTH_ORIGIN, s.receipt0_hash, 32) ||
        memcmp(auth + AUTH_PREV, s.previous_receipt_hash, 32) ||
        memcmp(auth + AUTH_COMMAND, s.command_digest, 32) ||
        memcmp(auth + AUTH_REPORT, report_hash, 32) ||
        memcmp(auth + AUTH_PENDING, pending_hash, 32) ||
        memcmp(auth + AUTH_CUSTOMER_KEY, key_hash, 32))
        return TEE_ERROR_SECURITY;
    r=domain_hash(client_domain,auth,356,prehash); if(r)return r;
    r=crypto_verify(s.customer_xy,prehash,auth+AUTH_SIGNATURE); if(r)return r;
    r=terminal(&s,elapsed); if(r)return r;
    receipt_deserialize(s.current_receipt,&receipt); r=receipt_hash(&receipt,terminal_hash); if(r)return r;
    memset(ack, 0, sizeof(ack));
    memcpy(ack, "MFGQ9AK1", 8);
    ack[8] = 1;
    put_le32(ack + 12, 256);
    memcpy(ack + ACK_JOB, s.job, 32);
    memcpy(ack + ACK_ORIGIN, s.receipt0_hash, 32);
    put_le32(ack + ACK_SEQUENCE, s.receipt_sequence);
    put_le32(ack + ACK_REASON, reason);
    memcpy(ack + ACK_PENDING, pending_hash, 32);
    memcpy(ack + ACK_TERMINAL, terminal_hash, 32);
    memcpy(ack + ACK_PREV, s.previous_receipt_hash, 32);
    memcpy(ack + ACK_AUTH, hash, 32);
    memcpy(ack + ACK_DIAG, auth + AUTH_DIAG, 32);
    put_le32(ack + 248, (uint32_t)elapsed);
    put_le32(ack + 252, (uint32_t)(elapsed>>32));
    r=domain_hash(ack_domain,ack,256,prehash); if(r)return r;
    r=crypto_sign(prehash,ack+ACK_SIGNATURE); if(r)return r;
    memcpy(s.abort_auth_hash,hash,32); memcpy(s.abort_ack,ack,sizeof(ack));
    /* An unknown controller execution must not be silently reused on its boot. */
    s.must_new_boot=1;
    r=prc_state_store(&s); if(r)return r;
 output:
    TEE_MemMove(p[1].memref.buffer,s.current_receipt,MFG_RECEIPT_SIZE); p[1].memref.size=MFG_RECEIPT_SIZE;
    TEE_MemMove(p[2].memref.buffer,s.abort_ack,sizeof(s.abort_ack)); p[2].memref.size=sizeof(s.abort_ack);
    return TEE_SUCCESS;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* PRC command authorization and report verification inside the Lease
 * Execution TA; no host signing oracle. */
#include <tee_internal_api.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <prc_ta.h>
#include <prc_cbor.h>
#include <prc_crypto.h>
#include <prc_state.h>
#include <prc_policy.h>
#include <prc_lease_auth.h>
#include <prc_lease_binding.h>
#include <prc_lease_session.h>
#if !defined(PRC_POLICY_PROVISIONED) || PRC_POLICY_PROVISIONED != 1
#ifndef PRC_TEST_ONLY_POLICY
#error Trusted generated PRC policy required; never compile production with placeholder pins
#endif
#endif

_Static_assert(PRC_COMMAND_MAX == PRC_POLICY_COMMAND_MAX, "PRC command policy bound mismatch");
_Static_assert(PRC_REPORT_MAX == PRC_POLICY_REPORT_MAX, "PRC report policy bound mismatch");
_Static_assert(PRC_CONTEXT_MAX == PRC_POLICY_CONTEXT_MAX, "PRC context policy bound mismatch");

#define PAIRS 32u
#define PARAMS(a,b,c,d) TEE_PARAM_TYPES(a,b,c,d)
static TEE_Result output_access(const TEE_Param *p,size_t needed)
{
    if(!p->memref.buffer)return TEE_ERROR_BAD_PARAMETERS;
    return TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE|TEE_MEMORY_ACCESS_ANY_OWNER,
                                       p->memref.buffer,needed);
}
struct parsed { struct prc_item root; struct prc_pair pair[PAIRS]; size_t n; };
static const char *const context_fields[]={"profile","robot_id","controller_id","boot_id","challenge","execution_id","sequence","config_digest","authorization_context_digest","outputs","units","physics_dt","sample_every_steps","hold_steps"};
static const char *const dynamic_fields[]={"boot_id","challenge","execution_id","sequence","expires_ns","authorization_context_digest"};
static const char *const scenarios[]={"normal","missed_grasp","obstructed","incomplete"};
static const char *const reasons[]={"NONE","SENSOR","TIMING","OUTPUT_LIMIT","INITIAL_STATE","INITIAL_SLEW","START_EXPIRED","CLOCK","OVERRUN","BACKEND","STOP_FAILED","STOP_OVERRUN"};
static int parse_map(const uint8_t *p,size_t n,struct parsed *out)
{ return prc_cbor_item(p,n,&out->root) && prc_cbor_map(&out->root,out->pair,PAIRS,&out->n); }
static const struct prc_item *get(const struct parsed *p,const char *key)
{ return prc_map_get(p->pair,p->n,key); }
static int same(const struct prc_item *a,const struct prc_item *b)
{ return a && b && a->raw_len==b->raw_len && !memcmp(a->raw,b->raw,a->raw_len); }
static int bytes_n(const struct prc_item *v,size_t n)
{ return v && v->major==2 && v->len==n; }
static int uint_val(const struct prc_item *v,uint64_t *out)
{ if(!v || v->major!=0)return 0;*out=v->value;return 1; }
static int has_name(const struct prc_item *key,const char *const *names,size_t n)
{ size_t i;for(i=0;i<n;i++)if(prc_text_eq(key,names[i]))return 1;return 0; }
/* Hash canonical map with only selected keys, or with named keys removed. */
static TEE_Result map_hash(const struct parsed *p,const char *const *names,size_t n,int include,uint8_t out[32])
{
    size_t i,c=0,z=32,h;uint8_t head[9];TEE_OperationHandle op=TEE_HANDLE_NULL;TEE_Result r;
    for(i=0;i<p->n;i++)if(has_name(&p->pair[i].key,names,n)==include)c++;
    if(include && c!=n)return TEE_ERROR_BAD_FORMAT;
    h=prc_cbor_head(head,5,c);r=TEE_AllocateOperation(&op,TEE_ALG_SHA256,TEE_MODE_DIGEST,0);if(r)return r;
    TEE_DigestUpdate(op,head,h);
    for(i=0;i<p->n;i++)if(has_name(&p->pair[i].key,names,n)==include){
        TEE_DigestUpdate(op,p->pair[i].key.raw,p->pair[i].key.raw_len);
        TEE_DigestUpdate(op,p->pair[i].value.raw,p->pair[i].value.raw_len);
    }
    r=TEE_DigestDoFinal(op,NULL,0,out,&z);TEE_FreeOperation(op);return (!r && z!=32)?TEE_ERROR_BAD_FORMAT:r;
}
static TEE_Result sig_hash(const uint8_t *protected,size_t plen,const uint8_t *payload,size_t n,uint8_t out[32])
{
    static const uint8_t prefix[]={0x84,0x6a,'S','i','g','n','a','t','u','r','e','1'};
    uint8_t head[9],empty=0x40;size_t h,z=32;TEE_OperationHandle op=TEE_HANDLE_NULL;TEE_Result r;
    r=TEE_AllocateOperation(&op,TEE_ALG_SHA256,TEE_MODE_DIGEST,0);if(r)return r;
    TEE_DigestUpdate(op,prefix,sizeof(prefix));h=prc_cbor_head(head,2,plen);TEE_DigestUpdate(op,head,h);
    TEE_DigestUpdate(op,protected,plen);TEE_DigestUpdate(op,&empty,1);
    h=prc_cbor_head(head,2,n);TEE_DigestUpdate(op,head,h);r=TEE_DigestDoFinal(op,payload,n,out,&z);
    TEE_FreeOperation(op);return (!r && z!=32)?TEE_ERROR_BAD_FORMAT:r;
}
static void protected_header(uint8_t out[38],const uint8_t kid[32])
{ static const uint8_t p[]={0xa2,0x01,0x26,0x04,0x58,0x20};memcpy(out,p,6);memcpy(out+6,kid,32); }
static TEE_Result keyid(TEE_ObjectHandle key,uint8_t xy[64],uint8_t id[32])
{
    static const uint8_t prefix[]={0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00,0x04};
    uint8_t der[sizeof(prefix)+64];TEE_Result r=prc_key_public(key,xy);if(r)return r;
    memcpy(der,prefix,sizeof(prefix));memcpy(der+sizeof(prefix),xy,64);return prc_hash(der,sizeof(der),id);
}
static TEE_Result copy_input(const TEE_Param *param,size_t cap,uint8_t **out)
{
    TEE_Result r;
    if(!param->memref.buffer || !param->memref.size || param->memref.size>cap)return TEE_ERROR_BAD_PARAMETERS;
    r=TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_READ|TEE_MEMORY_ACCESS_ANY_OWNER,
                                  param->memref.buffer,param->memref.size);
    if(r)return r;
    *out=TEE_Malloc(param->memref.size,0);if(!*out)return TEE_ERROR_OUT_OF_MEMORY;
    TEE_MemMove(*out,param->memref.buffer,param->memref.size);return TEE_SUCCESS;
}
static int run_id(const struct prc_item *v,const struct prc_state *s)
{
    static const char hex[]="0123456789abcdef";char expected[64];size_t i,n;
    if(s->scenario<1 || s->scenario>4)return 0;
    n=strlen(scenarios[s->scenario-1]);
    memcpy(expected,scenarios[s->scenario-1],n);expected[n++]='-';
    for(i=0;i<16;i++){expected[n++]=hex[s->run_nonce[i]>>4];expected[n++]=hex[s->run_nonce[i]&15];}
    return v && v->major==3 && v->len==n && !memcmp(v->data,expected,n);
}
static TEE_Result begin(uint32_t pt,TEE_Param p[4])
{
    struct prc_state s;TEE_ObjectHandle key=TEE_HANDLE_NULL;TEE_Result r;uint32_t scenario=p[0].value.a;
    if(pt!=PARAMS(TEE_PARAM_TYPE_VALUE_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT,TEE_PARAM_TYPE_NONE,TEE_PARAM_TYPE_NONE) || p[0].value.b || scenario<1 || scenario>4)return TEE_ERROR_BAD_PARAMETERS;
    if(p[1].memref.size<16){p[1].memref.size=16;return TEE_ERROR_SHORT_BUFFER;}
    r=output_access(&p[1],16);if(r)return r;
    r=prc_state_load(&s);if(r)return r;if(s.status!=PRC_STATE_IDLE && s.status!=PRC_STATE_DONE)return TEE_ERROR_BAD_STATE;
    if(s.lease_phase!=PRC_LEASE_ACTIVE)return TEE_ERROR_BAD_STATE;
    r=prc_key_open(&key);if(r)return r;TEE_CloseObject(key);
    s.scenario=scenario;s.next=0;s.status=PRC_STATE_ACTIVE;s.expected_count=0;
    memset(s.command_digest,0,sizeof(s.command_digest));
    memset(s.context_digest,0,sizeof(s.context_digest));memset(s.report_binding,0,sizeof(s.report_binding));
    TEE_GenerateRandom(s.run_nonce,16);r=prc_state_store(&s);if(r)return r;
    TEE_MemMove(p[1].memref.buffer,s.run_nonce,16);p[1].memref.size=16;return TEE_SUCCESS;
}
static int matching_hello(const struct parsed *hello,const struct parsed *cmd,const uint8_t kid[32])
{
    static const char *const names[]={"profile","robot_id","controller_id","boot_id","challenge","config_digest"};
    size_t i;uint64_t floor,seq,expiry,requested;
    if(hello->n!=11 || !prc_text_eq(get(hello,"type"),"HELLO") || !uint_val(get(hello,"version"),&seq) || seq!=1)return 0;
    for(i=0;i<sizeof(names)/sizeof(names[0]);i++)if(!same(get(hello,names[i]),get(cmd,names[i])))return 0;
    if(!bytes_n(get(hello,"evidence_key_id"),32) || memcmp(get(hello,"evidence_key_id")->data,kid,32))return 0;
    if(!uint_val(get(hello,"sequence_floor"),&floor) || floor>=INT64_MAX || !uint_val(get(cmd,"sequence"),&seq) || seq!=floor+1)return 0;
    if(!uint_val(get(hello,"expires_ns"),&expiry) || !uint_val(get(cmd,"expires_ns"),&requested) || !requested || requested>expiry)return 0;
    return 1;
}
static TEE_Result authorize(uint32_t pt,TEE_Param p[4],const struct prc_lease_intent_bounds *bounds)
{
    uint8_t *hello=NULL,*binding=NULL,*payload=NULL,*wire=NULL, h[32],ctx[32],xy[64],kid[32],ph[38],sig[64],head[9];
    size_t hn,bn,pn,n=0,z;uint64_t seq,hold;struct parsed *a=NULL,*b=NULL,*c=NULL;struct prc_state s;
    const struct prc_item *v,*boot,*execution;TEE_ObjectHandle key=TEE_HANDLE_NULL;TEE_Result r=TEE_ERROR_BAD_PARAMETERS;
    if(pt!=PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT))return r;
    if(p[3].memref.size<PRC_COMMAND_MAX){p[3].memref.size=PRC_COMMAND_MAX;return TEE_ERROR_SHORT_BUFFER;}
    r=output_access(&p[3],PRC_COMMAND_MAX);if(r)return r;
    hn=p[0].memref.size;bn=p[1].memref.size;pn=p[2].memref.size;
    r=prc_state_load(&s);if(r)return r;if(s.status!=PRC_STATE_ACTIVE || s.scenario<1 || s.scenario>4 || s.next>1 || (s.scenario!=1 && s.next))return TEE_ERROR_BAD_STATE;
    r=copy_input(&p[0],PRC_CONTEXT_MAX,&hello);if(r)goto done;
    r=copy_input(&p[1],PRC_CONTEXT_MAX,&binding);if(r)goto done;
    r=copy_input(&p[2],PRC_COMMAND_MAX,&payload);if(r)goto done;
    a=TEE_Malloc(sizeof(*a),0);b=TEE_Malloc(sizeof(*b),0);c=TEE_Malloc(sizeof(*c),0);wire=TEE_Malloc(PRC_COMMAND_MAX,0);
    if(!a||!b||!c||!wire){r=TEE_ERROR_OUT_OF_MEMORY;goto done;}
    r=TEE_ERROR_BAD_FORMAT;
    if(!parse_map(hello,hn,a)||!parse_map(binding,bn,b)||!parse_map(payload,pn,c)||c->n!=24 || !run_id(get(b,"run_id"),&s))goto done;
    r=map_hash(b,(const char *const[]){"run_id"},1,0,h);if(r)goto done;
    r=map_hash(c,dynamic_fields,6,0,h);if(r)goto done;
    if(memcmp(h,PRC_POLICY_COMMAND_STATIC_SHA256[s.next],32)){r=TEE_ERROR_SECURITY;goto done;}
    r=prc_hash(binding,bn,ctx);if(r)goto done;
    v=get(c,"authorization_context_digest");boot=get(c,"boot_id");execution=get(c,"execution_id");
    if(!bytes_n(v,32)||memcmp(v->data,ctx,32)||!bytes_n(boot,32)||!bytes_n(get(c,"challenge"),32)||!bytes_n(execution,16)||!matching_hello(a,c,PRC_POLICY_CONTROLLER_KID)||!uint_val(get(c,"sequence"),&seq)) {r=TEE_ERROR_SECURITY;goto done;}
    { uint64_t expiry;
      if(!bounds || memcmp(execution->data,bounds->execution_id,16) ||
         seq<bounds->controller_sequence_min || seq>bounds->controller_sequence_max ||
         !uint_val(get(c,"expires_ns"),&expiry) || expiry>bounds->max_expiry_ns ||
         (s.last_sequence && !memcmp(s.boot,boot->data,32) && seq<=s.last_sequence) ||
         (s.last_sequence && !memcmp(s.last_execution,execution->data,16)) ||
         (s.must_new_boot && !memcmp(s.boot,boot->data,32))) {r=TEE_ERROR_SECURITY;goto done;}
    }
    v=get(c,"trajectory");if(!v||v->major!=4||!uint_val(get(c,"hold_steps"),&hold)||v->value>3600 || hold>3600-v->value){r=TEE_ERROR_BAD_FORMAT;goto done;}
    s.expected_count=(uint32_t)(1+v->value+hold);
    r=map_hash(c,context_fields,sizeof(context_fields)/sizeof(context_fields[0]),1,s.report_binding);if(r)goto done;
    r=prc_key_open(&key);if(r)goto done;r=keyid(key,xy,kid);if(r)goto done;
    if(!memcmp(kid,PRC_POLICY_CONTROLLER_KID,32)){r=TEE_ERROR_SECURITY;goto done;}
    protected_header(ph,kid);r=sig_hash(ph,sizeof(ph),payload,pn,h);if(r)goto done;
    r=prc_sign(key,h,sig);if(r)goto done;
    wire[n++]=0xd2;wire[n++]=0x84;z=prc_cbor_head(head,2,sizeof(ph));memcpy(wire+n,head,z);n+=z;memcpy(wire+n,ph,sizeof(ph));n+=sizeof(ph);wire[n++]=0xa0;
    z=prc_cbor_head(head,2,pn);if(n+z+pn+66>PRC_COMMAND_MAX){r=TEE_ERROR_EXCESS_DATA;goto done;}
    memcpy(wire+n,head,z);n+=z;memcpy(wire+n,payload,pn);n+=pn;wire[n++]=0x58;wire[n++]=0x40;memcpy(wire+n,sig,64);n+=64;
    r=prc_hash(wire,n,s.command_digest);if(r)goto done;
    /* Receipt-only settlement reserves the all-zero command digest for a
     * terminal receipt. Never issue a work command with that sentinel. */
    { static const uint8_t zero_digest[32]={0};
      if(!memcmp(s.command_digest,zero_digest,32)){r=TEE_ERROR_SECURITY;goto done;}
    }
    memcpy(s.boot,boot->data,32);memcpy(s.last_execution,execution->data,16);s.last_sequence=seq;memcpy(s.context_digest,ctx,32);
    s.status=PRC_STATE_PENDING;s.must_new_boot=0;
    memcpy(s.operation_id,bounds->operation_id,16);
    r=prc_state_store(&s);if(r)goto done;
    TEE_MemMove(p[3].memref.buffer,wire,n);p[3].memref.size=n;r=TEE_SUCCESS;
 done:
    if(key!=TEE_HANDLE_NULL)TEE_CloseObject(key);
    TEE_Free(hello);TEE_Free(binding);TEE_Free(payload);TEE_Free(wire);TEE_Free(a);TEE_Free(b);TEE_Free(c);return r;
}

static int valid_row(const struct prc_item *row,uint64_t index,int may_be_invalid)
{
    struct prc_item values[8],positions[8],flags[8];size_t n,i;uint64_t v;
    if(!prc_cbor_array(row,values,8,&n)||n!=7)return 0;
    for(i=0;i<5;i++)if(!uint_val(&values[i],&v) || (i==0 && v!=index))return 0;
    if(!prc_cbor_array(&values[5],positions,8,&n)||n!=8)return 0;
    for(i=0;i<8;i++)if((positions[i].major!=0 && positions[i].major!=1)||positions[i].value>INT32_MAX)return 0;
    if(!prc_cbor_array(&values[6],flags,8,&n)||n!=8)return 0;
    for(i=0;i<8;i++)if(flags[i].major!=7 || (flags[i].value!=20 && flags[i].value!=21) ||
        (!may_be_invalid && flags[i].value!=21))return 0;
    return 1;
}
static void put32(uint8_t *p,uint32_t v)
{ p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v; }
static TEE_Result verify_report(uint32_t pt,TEE_Param p[4])
{
    uint8_t *raw=NULL,protected[38],h[32],digest[32],out[PRC_RESULT_SIZE];size_t rn,i,n,pos=0;uint64_t count,expected,version;
    const struct prc_item *v,*samples,*partial;struct prc_item envelope,parts[4],row;
    struct parsed *report=NULL;struct prc_state s;TEE_ObjectHandle key=TEE_HANDLE_NULL;uint32_t terminal,why=0;TEE_Result r=TEE_ERROR_BAD_PARAMETERS;
    if(pt!=PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT,TEE_PARAM_TYPE_NONE,TEE_PARAM_TYPE_NONE))return r;
    if(p[1].memref.size<PRC_RESULT_SIZE+MFG_RECEIPT_SIZE){p[1].memref.size=PRC_RESULT_SIZE+MFG_RECEIPT_SIZE;return TEE_ERROR_SHORT_BUFFER;}
    r=output_access(&p[1],PRC_RESULT_SIZE+MFG_RECEIPT_SIZE);if(r)return r;
    r=prc_state_load(&s);if(r)return r;
    /* Recovery after the result was committed but its response was lost. */
    if(s.status==PRC_STATE_AWAITING_CUSTOMER || s.status==PRC_STATE_AWAITING_ABORT) {
        rn=p[0].memref.size;r=copy_input(&p[0],PRC_REPORT_MAX,&raw);if(r)return r;
        r=prc_hash(raw,rn,digest);TEE_Free(raw);raw=NULL;if(r)return r;
        if(memcmp(digest,s.report_result+56,32))return TEE_ERROR_SECURITY;
        TEE_MemMove(p[1].memref.buffer,s.report_result,PRC_RESULT_SIZE);
        p[1].memref.size=PRC_RESULT_SIZE;
        if(s.status==PRC_STATE_AWAITING_CUSTOMER) {
            TEE_MemMove((uint8_t *)p[1].memref.buffer+PRC_RESULT_SIZE,s.current_receipt,MFG_RECEIPT_SIZE);
            p[1].memref.size+=MFG_RECEIPT_SIZE;
        }
        return TEE_SUCCESS;
    }
    if(s.status!=PRC_STATE_PENDING)return TEE_ERROR_BAD_STATE;
    r=prc_key_open(&key);if(r)return r;TEE_CloseObject(key);key=TEE_HANDLE_NULL;
    rn=p[0].memref.size;r=copy_input(&p[0],PRC_REPORT_MAX,&raw);if(r)goto done;
    report=TEE_Malloc(sizeof(*report),0);if(!report){r=TEE_ERROR_OUT_OF_MEMORY;goto done;}
    r=TEE_ERROR_BAD_FORMAT;
    if(rn<2 || raw[0]!=0xd2 || !prc_cbor_item(raw+1,rn-1,&envelope) || !prc_cbor_array(&envelope,parts,4,&n) || n!=4)goto done;
    protected_header(protected,PRC_POLICY_CONTROLLER_KID);
    if(!bytes_n(&parts[0],38) || memcmp(parts[0].data,protected,38) || parts[1].major!=5 || parts[1].value!=0 || parts[2].major!=2 || !bytes_n(&parts[3],64))goto done;
    r=sig_hash(parts[0].data,parts[0].len,parts[2].data,parts[2].len,h);if(r)goto done;
    r=prc_verify(PRC_POLICY_CONTROLLER_XY,h,parts[3].data);if(r)goto done;
    r=TEE_ERROR_BAD_FORMAT;
    if(!parse_map(parts[2].data,parts[2].len,report) || report->n!=24 ||
       !uint_val(get(report,"version"),&version) || version!=1 || !prc_text_eq(get(report,"type"),"EVIDENCE"))goto done;
    v=get(report,"evidence_key_id");if(!bytes_n(v,32)||memcmp(v->data,PRC_POLICY_CONTROLLER_KID,32))goto done;
    v=get(report,"command_digest");if(!bytes_n(v,32)||memcmp(v->data,s.command_digest,32)){r=TEE_ERROR_SECURITY;goto done;}
    r=map_hash(report,context_fields,sizeof(context_fields)/sizeof(context_fields[0]),1,h);if(r)goto done;
    if(memcmp(h,s.report_binding,32)){r=TEE_ERROR_SECURITY;goto done;}
    r=TEE_ERROR_BAD_FORMAT;samples=get(report,"samples");partial=get(report,"partial");
    if(!samples || samples->major!=4 || !partial || partial->major!=7 ||
       !uint_val(get(report,"sample_count"),&count)||count!=samples->value || count>s.expected_count ||
       !uint_val(get(report,"expected_sample_count"),&expected)||expected!=s.expected_count)goto done;
    if(prc_text_eq(get(report,"terminal_state"),"COMPLETE"))terminal=PRC_TERMINAL_COMPLETE;
    else if(prc_text_eq(get(report,"terminal_state"),"ABORTED"))terminal=PRC_TERMINAL_ABORTED;
    else goto done;
    for(i=0;i<sizeof(reasons)/sizeof(reasons[0]);i++)if(prc_text_eq(get(report,"reason"),reasons[i]))break;
    if(i==sizeof(reasons)/sizeof(reasons[0]))goto done;
    why=(uint32_t)i;
    if((terminal==PRC_TERMINAL_COMPLETE && (partial->value!=20 || why || count!=expected)) ||
       (terminal==PRC_TERMINAL_ABORTED && (partial->value!=21 || !why)))goto done;
    for(i=0;i<count;i++)if(!prc_cbor_next(samples,&pos,&row)||
       !valid_row(&row,i,terminal==PRC_TERMINAL_ABORTED && i+1==count))goto done;
    if(pos!=samples->len)goto done;
    r=prc_hash(raw,rn,digest);if(r)goto done;
    memset(out,0,sizeof(out));put32(out,1);put32(out+4,terminal);put32(out+8,terminal==PRC_TERMINAL_ABORTED);
    put32(out+12,why);put32(out+16,(uint32_t)count);put32(out+20,(uint32_t)expected);
    memcpy(out+24,s.command_digest,32);memcpy(out+56,digest,32);
    {
        mfg_receipt_t receipt;
        if(terminal==PRC_TERMINAL_ABORTED) {s.status=PRC_STATE_AWAITING_ABORT;s.must_new_boot=1;goto store_report;}
        if(s.lease_phase!=PRC_LEASE_ACTIVE || !s.receipt_sequence || s.receipt_sequence==UINT32_MAX){r=TEE_ERROR_BAD_STATE;goto done;}
        memset(&receipt,0,sizeof(receipt));memcpy(receipt.job_id,s.job,32);
        receipt.sequence=s.receipt_sequence;memcpy(receipt.prev_hash,s.previous_receipt_hash,32);
        memcpy(receipt.command_digest,s.command_digest,32);memcpy(receipt.sensor_digest,digest,32);
        receipt.policy_verdict=MFG_VERDICT_ACCEPT;
        r=prc_lease_sign_receipt(&receipt,&s);if(r)goto done;
        receipt_serialize(&receipt,s.current_receipt);s.status=PRC_STATE_AWAITING_CUSTOMER;
        if(terminal==PRC_TERMINAL_ABORTED)s.must_new_boot=1;
    }
 store_report:
    memcpy(s.report_result,out,PRC_RESULT_SIZE);
    r=prc_state_store(&s);if(r)goto done;
    TEE_MemMove(p[1].memref.buffer,out,sizeof(out));p[1].memref.size=sizeof(out);
    if(terminal==PRC_TERMINAL_COMPLETE){TEE_MemMove((uint8_t *)p[1].memref.buffer+sizeof(out),s.current_receipt,MFG_RECEIPT_SIZE);p[1].memref.size+=MFG_RECEIPT_SIZE;}
    r=TEE_SUCCESS;
 done:
    TEE_Free(raw);TEE_Free(report);return r;
}
static uint32_t lease_u32(const uint8_t *p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static int lease_hash(const uint8_t *p,size_t n,uint8_t out[32])
{ return prc_hash(p,n,out)==TEE_SUCCESS; }
TEE_Result prc_lease_authorize(uint32_t pt,TEE_Param p[4])
{
    uint8_t *bundle=NULL,*field[5],h[32],binding_hash[32];size_t length[5],i,offset=20,n;
    struct prc_state state;struct parsed *command=NULL;struct prc_lease_intent_expected expected;
    struct prc_lease_intent_bounds bounds;TEE_Param q[4];TEE_Result r=TEE_ERROR_BAD_PARAMETERS;
    if(pt!=PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT,0,0))return r;
    n=p[0].memref.size;if(n<20 || n>PRC_COMMAND_MAX+2*PRC_CONTEXT_MAX+65536+422)return r;
    r=copy_input(&p[0],PRC_COMMAND_MAX+2*PRC_CONTEXT_MAX+65536+422,&bundle);if(r)return r;
    r=TEE_ERROR_BAD_FORMAT;
    for(i=0;i<5;i++) {length[i]=lease_u32(bundle+4*i);if(!length[i]||length[i]>n-offset)goto done;field[i]=bundle+offset;offset+=length[i];}
    if(offset!=n||length[0]!=PRC_LEASE_INTENT_SIZE+PRC_LEASE_SIGNATURE_SIZE||
       length[1]>PRC_CONTEXT_MAX||length[2]>PRC_CONTEXT_MAX||length[3]>PRC_COMMAND_MAX||length[4]>65536)goto done;
    r=prc_state_load(&state);if(r)goto done;
    if(state.lease_phase!=PRC_LEASE_ACTIVE||state.status!=PRC_STATE_ACTIVE||state.scenario<1||state.scenario>4||state.next>1){r=TEE_ERROR_BAD_STATE;goto done;}
    command=TEE_Malloc(sizeof(*command),0);if(!command){r=TEE_ERROR_OUT_OF_MEMORY;goto done;}
    if(!parse_map(field[3],length[3],command)){r=TEE_ERROR_BAD_FORMAT;goto done;}
    r=map_hash(command,dynamic_fields,6,0,h);if(r)goto done;
    r=prc_hash(field[2],length[2],binding_hash);if(r)goto done;
    memset(&expected,0,sizeof(expected));memcpy(expected.job,state.job,32);memcpy(expected.origin,state.receipt0_hash,32);
    memcpy(expected.customer_xy,state.customer_xy,64);memcpy(expected.policy,PRC_POLICY_FINGERPRINT,32);
    memcpy(expected.agreement_hash,state.agreement_hash,32);memcpy(expected.run_nonce,state.run_nonce,16);
    memcpy(expected.static_command_hash,h,32);memcpy(expected.binding_hash,binding_hash,32);
    expected.receipt_sequence=state.receipt_sequence;expected.scope_mask=state.scope_mask;
    expected.scenario=(uint8_t)(state.scenario-1);expected.operation=(uint8_t)state.next;
    r=prc_lease_check_intent(field[0],PRC_LEASE_INTENT_SIZE,field[0]+PRC_LEASE_INTENT_SIZE,PRC_LEASE_SIGNATURE_SIZE,&expected,&bounds);if(r)goto done;
    if(!prc_lease_validate_binding(field[2],length[2],field[4],length[4],
       PRC_POLICY_BINDING_STATIC_SHA256[state.scenario-1][state.next],binding_hash,
       expected.scenario,expected.operation,state.run_nonce,lease_hash)){r=TEE_ERROR_SECURITY;goto done;}
    memset(q,0,sizeof(q));for(i=0;i<3;i++){q[i].memref.buffer=field[i+1];q[i].memref.size=length[i+1];}
    q[3]=p[1];r=authorize(PARAMS(TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT),q,&bounds);
    p[1].memref.size=q[3].memref.size;
 done:TEE_Free(command);TEE_Free(bundle);return r;
}
TEE_Result prc_lease_begin_run(uint32_t pt,TEE_Param p[4]){return begin(pt,p);}
TEE_Result prc_lease_verify(uint32_t pt,TEE_Param p[4]){return verify_report(pt,p);}

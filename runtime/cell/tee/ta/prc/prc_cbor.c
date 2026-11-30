/* SPDX-License-Identifier: BSD-2-Clause */
/* Allocation-free strict PRC CBOR scanner. No tags, floats or indefinite forms. */
#include <prc_cbor.h>
#include <string.h>
#include <limits.h>
#define MAX_VISITS 100000u
#define MAX_DEPTH 8u

size_t prc_cbor_head(uint8_t out[9], unsigned major, uint64_t v)
{
    unsigned n = v < 24 ? 0 : v <= 0xff ? 1 : v <= 0xffff ? 2 : v <= 0xffffffffu ? 4 : 8;
    unsigned i;
    out[0] = (uint8_t)((major << 5) | (n == 0 ? v : n == 1 ? 24 : n == 2 ? 25 : n == 4 ? 26 : 27));
    for (i = 0; i < n; i++) out[1+i] = (uint8_t)(v >> (8*(n-1-i)));
    return 1+n;
}

static int utf8(const uint8_t *p, size_t n)
{
    size_t i=0; uint32_t cp; unsigned k,j; uint8_t c;
    while(i<n) {
        c=p[i++]; if(c<0x80) continue;
        if(c>=0xc2 && c<=0xdf) {cp=c&31;k=1;}
        else if(c>=0xe0 && c<=0xef) {cp=c&15;k=2;}
        else if(c>=0xf0 && c<=0xf4) {cp=c&7;k=3;}
        else return 0;
        if(n-i<k) return 0;
        for(j=0;j<k;j++) {c=p[i++];if((c&0xc0)!=0x80)return 0;cp=(cp<<6)|(c&63);}
        if((k==2 && cp<0x800)||(k==3 && cp<0x10000)||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff))return 0;
    }
    return 1;
}

static int scan(const uint8_t *raw, size_t len, size_t *pos, unsigned depth, unsigned *visits, struct prc_item *out)
{
    size_t start=*pos, data, end, prev_start=0, prev_len=0; uint64_t v=0, count; unsigned major, ai, width=0, i; struct prc_item child;
    uint8_t first;
    if(depth>MAX_DEPTH || !*visits || *pos>=len) return 0;
    --*visits; first=raw[(*pos)++]; major=first>>5; ai=first&31;
    if(ai<24) v=ai;
    else {
        if(ai<24 || ai>27) return 0;
        width=1u<<(ai-24); if(width>len-*pos) return 0;
        for(i=0;i<width;i++) v=(v<<8)|raw[(*pos)++];
        if((width==1 && v<24)||(width==2 && v<=0xff)||(width==4 && v<=0xffff)||(width==8 && v<=0xffffffffu)) return 0;
    }
    data=*pos;
    if(major==0 || major==1) { if(v>INT64_MAX) return 0; }
    else if(major==2 || major==3) {
        if(v>len-*pos) return 0;
        *pos+=(size_t)v;
        if(major==3 && !utf8(raw+data,(size_t)v)) return 0;
    } else if(major==4 || major==5) {
        if(v > *visits || (major==5 && v > *visits/2)) return 0;
        count=v;
        while(count--) {
            if(major==5) {
                size_t kstart=*pos, klen;
                if(!scan(raw,len,pos,depth+1,visits,&child)||child.major!=3) return 0;
                klen=*pos-kstart;
                if(prev_len && (klen<prev_len || (klen==prev_len && memcmp(raw+prev_start,raw+kstart,klen)>=0))) return 0;
                prev_start=kstart; prev_len=klen;
            }
            if(!scan(raw,len,pos,depth+1,visits,&child))return 0;
        }
    } else if(major==7) { if(ai!=20 && ai!=21) return 0; }
    else return 0;
    end=*pos;
    if(out) {out->raw=raw+start; out->raw_len=end-start;out->data=raw+data;out->len=(major==2||major==3)?(size_t)v:end-data;out->value=v;out->major=major;}
    return 1;
}
int prc_cbor_item(const uint8_t *raw,size_t len,struct prc_item *item)
{ size_t pos=0; unsigned visits=MAX_VISITS; return raw && len && scan(raw,len,&pos,0,&visits,item) && pos==len; }
static int children(const struct prc_item *parent,struct prc_item *items,size_t cap,size_t *count,unsigned major)
{
    size_t pos=0, n, i; unsigned visits=MAX_VISITS;
    if(parent->major!=major || parent->value>SIZE_MAX) return 0;
    n=(size_t)parent->value; if(major==5 && n>SIZE_MAX/2)return 0; if(major==5)n*=2;
    if(n>cap)return 0;
    for(i=0;i<n;i++)if(!scan(parent->data,parent->len,&pos,1,&visits,&items[i]))return 0;
    if(pos!=parent->len)return 0;
    *count=n;return 1;
}
int prc_cbor_map(const struct prc_item *map,struct prc_pair *pairs,size_t capacity,size_t *count)
{
    size_t pos=0, i, n; unsigned visits=MAX_VISITS;
    if(map->major!=5 || map->value>capacity)return 0;
    n=(size_t)map->value;
    for(i=0;i<n;i++) {
        if(!scan(map->data,map->len,&pos,1,&visits,&pairs[i].key) ||
           !scan(map->data,map->len,&pos,1,&visits,&pairs[i].value))return 0;
    }
    if(pos!=map->len)return 0;
    *count=n;return 1;
}
int prc_cbor_array(const struct prc_item *array,struct prc_item *items,size_t capacity,size_t *count)
{ return children(array,items,capacity,count,4); }
int prc_cbor_next(const struct prc_item *array,size_t *offset,struct prc_item *item)
{
    unsigned visits=MAX_VISITS;
    if(array->major!=4 || *offset>=array->len)return 0;
    return scan(array->data,array->len,offset,1,&visits,item);
}
int prc_text_eq(const struct prc_item *v,const char *text)
{ size_t n=strlen(text);return v && v->major==3 && v->len==n && !memcmp(v->data,text,n); }
const struct prc_item *prc_map_get(const struct prc_pair *p,size_t n,const char *key)
{ size_t i;for(i=0;i<n;i++)if(prc_text_eq(&p[i].key,key))return &p[i].value;return NULL; }

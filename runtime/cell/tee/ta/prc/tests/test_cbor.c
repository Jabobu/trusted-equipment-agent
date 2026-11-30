/* SPDX-License-Identifier: BSD-2-Clause */
#include <prc_cbor.h>
#include <assert.h>
#include <string.h>

static void check(const unsigned char *p, size_t n, int valid) {
    struct prc_item v; assert(prc_cbor_item(p,n,&v)==valid);
}
int main(void) {
    static const unsigned char good[]={0xa2,0x61,'a',0x01,0x62,'a','b',0x82,0xf4,0x20};
    static const unsigned char unordered[]={0xa2,0x62,'a','b',0x01,0x61,'a',0x02};
    static const unsigned char duplicate[]={0xa2,0x61,'a',0x01,0x61,'a',0x02};
    static const unsigned char nonminimal[]={0x18,0x01};
    static const unsigned char indefinite[]={0x9f,0x01,0xff};
    static const unsigned char invalid_utf8[]={0x62,0xc0,0x80};
    static const unsigned char trailing[]={0x01,0x01};
    static const unsigned char tags[]={0xc1,0x01};
    static const unsigned char integer_key[]={0xa1,0x01,0x01};
    static const unsigned char float_value[]={0xf9,0x00,0x00};
    struct prc_item root; struct prc_pair p[2]; size_t n;
    check(good,sizeof(good),1);check(unordered,sizeof(unordered),0);check(duplicate,sizeof(duplicate),0);
    check(nonminimal,sizeof(nonminimal),0);check(indefinite,sizeof(indefinite),0);
    check(invalid_utf8,sizeof(invalid_utf8),0);check(trailing,sizeof(trailing),0);
    check(tags,sizeof(tags),0);check(integer_key,sizeof(integer_key),0);check(float_value,sizeof(float_value),0);
    assert(prc_cbor_item(good,sizeof(good),&root) && prc_cbor_map(&root,p,2,&n) && n==2);
    assert(prc_map_get(p,n,"a")->value==1 && prc_map_get(p,n,"ab")->major==4);
    assert(!prc_map_get(p,n,"missing"));
    return 0;
}

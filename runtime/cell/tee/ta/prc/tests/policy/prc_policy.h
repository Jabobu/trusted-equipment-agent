/* Test-only placeholders: an PRC TA built with this file must refuse startup. */
#ifndef PRC_TEST_ONLY_POLICY
#error This policy is for host tests only
#endif
#include <stdint.h>
#define PRC_POLICY_PROVISIONED 0
#define PRC_POLICY_COMMAND_MAX 65536u
#define PRC_POLICY_REPORT_MAX 262144u
#define PRC_POLICY_CONTEXT_MAX 4096u
static const uint8_t PRC_POLICY_FINGERPRINT[32]={1};
static const uint8_t PRC_POLICY_CONTROLLER_XY[64]={1};
static const uint8_t PRC_POLICY_CONTROLLER_KID[32]={1};
static const uint8_t PRC_POLICY_COMMAND_STATIC_SHA256[2][32]={{1},{2}};
static const uint8_t PRC_POLICY_BINDING_STATIC_SHA256[4][2][32]={{{1},{2}},{{3},{0}},{{4},{0}},{{5},{0}}};

#!/usr/bin/env python3
"""Host-only ABI and no-repeat checks; requires OPTEE_CLIENT_EXPORT headers."""
import os, pathlib, subprocess, tempfile
root=pathlib.Path(__file__).resolve().parents[6]
header=str(pathlib.Path(os.environ['OPTEE_CLIENT_EXPORT'])/'include')
work=pathlib.Path(tempfile.mkdtemp(prefix='commission-helper-test-'))
(work/'stub.c').write_text(r'''
#include <tee_client_api.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
TEEC_Result TEEC_InitializeContext(const char *n, TEEC_Context *c){(void)n;(void)c;return 0;}
void TEEC_FinalizeContext(TEEC_Context*c){(void)c;}
TEEC_Result TEEC_OpenSession(TEEC_Context*c,TEEC_Session*s,const TEEC_UUID*u,uint32_t m,const void*d,TEEC_Operation*o,uint32_t*r){(void)c;(void)s;(void)u;(void)m;(void)d;(void)o;*r=4;return 0;}
void TEEC_CloseSession(TEEC_Session*s){(void)s;}
TEEC_Result TEEC_InvokeCommand(TEEC_Session*s,uint32_t cmd,TEEC_Operation*o,uint32_t*r){
 (void)s;*r=4; FILE*f=fopen(getenv("TRACE"),"a");fprintf(f,"%u\n",cmd);fclose(f);
 if(cmd==25){char b[64]={0};f=fopen(getenv("OUTPUT"),"r");if(!f)return 0xffff0000;fread(b,1,63,f);fclose(f);if(strcmp(b,"CREATE_REQUESTED_DO_NOT_RETRY\n"))return 0xffff0000;}
 if(getenv("FAIL"))return 0xffff0003;
 if(cmd==27)return 0xffff3024;
 if(cmd==21){if(o->params[0].tmpref.size!=128)return 0xffff0010;
  memset(o->params[0].tmpref.buffer,1,64);memset((char*)o->params[0].tmpref.buffer+64,2,64);
  o->params[0].tmpref.size=getenv("SHORT")?127:getenv("COMMAND_ONLY")?64:128;}
 return 0;
}
''')
subprocess.run(['cc','-std=c11','-D_GNU_SOURCE','-Wall','-Wextra','-Werror','-I'+header,'-I'+str(root/'runtime/cell/tee/ta/include'),str(root/'runtime/cell/tee/host/prc_commission_helper.c'),str(work/'stub.c'),'-o',str(work/'helper')],check=True)
count=0
for action,flag,expected in [('create',None,0),('create','FAIL',1),('identity',None,0),('identity','SHORT',1),('identity','COMMAND_ONLY',1),('identity','FAIL',1),('self-test',None,0),('extract-negative',None,1)]:
 out=work/f'out-{count}';trace=work/f'trace-{count}';env=dict(os.environ,OUTPUT=str(out),TRACE=str(trace))
 if flag:env[flag]='1'
 p=subprocess.run([str(work/'helper'),action,str(out)],env=env,capture_output=True)
 assert p.returncode==expected,(action,flag,p.stderr)
 assert trace.read_text()=={'create':'25\n','identity':'21\n','self-test':'26\n','extract-negative':'27\n'}[action]
 # IDENTITY output is the command public key then the receipt public key.
 if action=='identity' and not flag:assert out.read_bytes()==b'\x01'*64+b'\x02'*64
 if action=='identity' and flag:assert out.read_bytes()==b''
 if action=='extract-negative':assert out.read_text()=='result=0xffff3024 origin=4\n'
 if action=='create':assert out.read_bytes().startswith(b'CREATE_REQUESTED_DO_NOT_RETRY\nresult=')
 before=trace.read_bytes();p=subprocess.run([str(work/'helper'),action,str(out)],env=env,capture_output=True);assert p.returncode==1 and trace.read_bytes()==before
 count+=1
print('PASS 8 mocked helper outcomes; existing output prevents every repeat; CREATE sees intent before invocation. Mock verifies host framing only, not OP-TEE behavior.')

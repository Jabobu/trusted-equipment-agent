// Disposable guarded persistence: do not use with an existing legacy generation.
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { LocalBlobClient } from '/usr/src/yarn-project/node_modules/@aztec-labs/blob-client/dest/client/local.js';
import { DurableBlobStore } from './local_network_v6_blob_store.mjs';
import { checkpointFromBlock } from './local_network_v6_checkpoint.mjs';

const hash = raw => createHash('sha256').update(raw).digest('hex');
function syncDir(path) { const fd=openSync(path,constants.O_RDONLY|constants.O_DIRECTORY);try{fsyncSync(fd)}finally{closeSync(fd)} }
function save(path, value) {
  const dir=path.slice(0,path.lastIndexOf('/')); const tmp=path+'.'+randomBytes(12).toString('hex')+'.tmp';
  const fd=openSync(tmp,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);
  try { writeFileSync(fd,JSON.stringify(value)+'\n'); fsyncSync(fd); } finally {closeSync(fd)}
  renameSync(tmp,path); syncDir(dir);
}
function safeDir(path) { const s=lstatSync(path);if (!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o077)||s.uid!==process.getuid()) throw Error('unsafe persistence directory'); }
export function openPersistence({mode, generation, l1Url, genesisSha, sourceSha}) {
  if (!['fresh','resume'].includes(mode) || !/^[a-zA-Z0-9_-]{8,100}$/.test(generation)) throw Error('explicit persistent mode and generation required');
  const dir='/data/guarded-generation', nodeDir='/data/node', journal=join(dir,'journal.json');
  if (mode==='fresh') {
    if (existsSync(dir)||existsSync(nodeDir)) throw Error('fresh generation requires absent journal and node directory');
    mkdirSync(dir,{mode:0o700});syncDir('/data');
    save(journal,{schema:'stage-e-persistent-node/v1',generation,genesisSha,sourceSha,state:'deploy-intent'});
  } else {
    safeDir(dir);
  }
  const lock=join(dir,'owner.lock');
  const lockFd=openSync(lock,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);
  try { writeFileSync(lockFd,JSON.stringify({generation,pid:process.pid})+'\n');fsyncSync(lockFd); } finally {closeSync(lockFd)}
  syncDir(dir);
  const journalStat=lstatSync(journal);
  if(!journalStat.isFile()||journalStat.isSymbolicLink()||(journalStat.mode&0o077)||journalStat.uid!==process.getuid())throw Error('unsafe generation journal');
  let record=JSON.parse(readFileSync(journal,'utf8'));
  if (record.schema!=='stage-e-persistent-node/v1'||record.generation!==generation||record.genesisSha!==genesisSha||record.sourceSha!==sourceSha) throw Error('generation identity mismatch');
  if (mode==='resume'&&record.state!=='clean') throw Error('generation is not clean; manual recovery required');
  const blobStore=new DurableBlobStore(join(dir,'blobs'),generation,mode==='fresh');
  const blobClient=new LocalBlobClient(blobStore);
  let requestId=0;
  async function rpc(method,params=[]) {
    const response=await fetch(l1Url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:++requestId,method,params})});
    if(!response.ok)throw Error('L1 HTTP error');const json=await response.json();if(json.error||!('result' in json))throw Error('L1 RPC error '+method);return json.result;
  }
  async function chain() { const [chainId,genesis]=await Promise.all([rpc('eth_chainId'),rpc('eth_getBlockByNumber',['0x0',false])]);if(!genesis?.hash)throw Error('missing L1 genesis');return {chainId,genesisHash:genesis.hash}; }
  async function checkpoint() {const number=await rpc('eth_blockNumber');const block=await rpc('eth_getBlockByNumber',[number,false]);if(!block?.hash||block.number!==number)throw Error('missing L1 checkpoint');return {number,hash:block.hash};}
  async function verifyCheckpoint(saved) {const block=await rpc('eth_getBlockByNumber',[saved.number,false]);if(!block||block.hash!==saved.hash)throw Error('L1 checkpoint mismatch');}
  async function codes(addresses) {
    const result={};for(const [name,address] of Object.entries(addresses)) {
      if(!/^0x[0-9a-fA-F]{40}$/.test(address))throw Error('invalid L1 contract address '+name);
      const code=await rpc('eth_getCode',[address,'latest']);if(!/^0x[0-9a-fA-F]+$/.test(code)||code==='0x')throw Error('missing L1 code '+name);
      result[name]=hash(Buffer.from(code.slice(2),'hex'));
    }return result;
  }
  function dbVersions() {
    const result={};
    function visit(path,relative) {
      for(const ent of readdirSync(path,{withFileTypes:true})) {
        const p=join(path,ent.name), r=relative ? relative+'/'+ent.name : ent.name;
        if(ent.isSymbolicLink())throw Error('symlink in node database');
        if(ent.isDirectory())visit(p,r);
        else if(ent.isFile() && ent.name==='db_version')result[r]=readFileSync(p,'utf8');
      }
    }
    visit(nodeDir,'');
    if(!result['world_state/db_version']||!result['archiver/db_version'])throw Error('missing node database identity');
    return Object.fromEntries(Object.entries(result).sort(([a],[b])=>a.localeCompare(b)));
  }
  async function nodeCheckpoint(node) {
    const n=Number(await node.getBlockNumber());
    return checkpointFromBlock(n,n ? await node.getBlock(n) : null);
  }
  return {blobClient, async deployOrResume(config,deploy) {
    const current=await chain();
    if(mode==='fresh') {
      const addresses=await deploy();
      const encoded=Object.fromEntries(Object.entries(addresses).map(([name,address])=>[name,address.toString()]));
      const codeHashes=await codes(encoded);const l1Checkpoint=await checkpoint();
      record={...record,chain:current,addresses:encoded,codeHashes,rollupVersion:config.rollupVersion,l1Checkpoint,state:'running'};
      save(journal,record);
    } else {
      if(JSON.stringify(current)!==JSON.stringify(record.chain))throw Error('L1 chain identity mismatch');
      await verifyCheckpoint(record.l1Checkpoint);
      const actual=await codes(record.addresses);
      if(JSON.stringify(actual)!==JSON.stringify(record.codeHashes))throw Error('L1 deployed code mismatch');
      if(JSON.stringify(dbVersions())!==JSON.stringify(record.dbVersions))throw Error('database version identity mismatch');
      Object.assign(config,Object.fromEntries(Object.entries(record.addresses).map(([name,address])=>[name,EthAddress.fromString(address)])));
      config.rollupVersion=record.rollupVersion;
      record={...record,state:'running'};save(journal,record);
    }
  }, nodeCheckpoint, async verifyStartedNode(node) {
    if(mode!=='resume')return;
    const deadline=Date.now()+120000;
    while(Date.now()<deadline) {
      const current=await nodeCheckpoint(node);
      if(current.number>=record.l2Checkpoint.number) {
        if(record.l2Checkpoint.number>0) {
          const old=await node.getBlock(record.l2Checkpoint.number);
          if(checkpointFromBlock(record.l2Checkpoint.number,old).hash!==record.l2Checkpoint.hash)throw Error('L2 checkpoint hash mismatch');
        }
        return;
      }
      await new Promise(resolve=>setTimeout(resolve,1000));
    }
    throw Error('L2 checkpoint did not recover');
  }, async cleanStop(l2Checkpoint) {
    if(record.state!=='running')throw Error('generation not running');
    record={...record,state:'clean',l1Checkpoint:await checkpoint(),l2Checkpoint,dbVersions:dbVersions()};save(journal,record);
    unlinkSync(lock);syncDir(dir);
  }};
}

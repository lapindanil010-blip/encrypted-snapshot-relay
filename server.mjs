import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const HASH=/^[a-f0-9]{64}$/;
const TOKEN=/^[A-Za-z0-9_-]{43}$/;
const BASE64=/^[A-Za-z0-9_-]+$/;
const LIMIT=96*1024;
const sha=x=>createHash('sha256').update(x).digest('hex');
function auth(req,expected) {
 const m=/^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.authorization||'');
 return Boolean(m && HASH.test(expected) && timingSafeEqual(Buffer.from(sha(m[1]),'hex'),Buffer.from(expected,'hex')));
}
function envelope(v){
 if(!v||v.v!==1||typeof v.iv!=='string'||typeof v.ct!=='string'||typeof v.tag!=='string')return null;
 if(!BASE64.test(v.iv)||!BASE64.test(v.ct)||!BASE64.test(v.tag)||v.iv.length!==16||v.tag.length!==22||v.ct.length<2||v.ct.length>88000)return null;
 const iv=Buffer.from(v.iv,'base64url'),ct=Buffer.from(v.ct,'base64url'),tag=Buffer.from(v.tag,'base64url');
 if(iv.length!==12||tag.length!==16||ct.length<1||iv.toString('base64url')!==v.iv||tag.toString('base64url')!==v.tag||ct.toString('base64url')!==v.ct)return null;
 return {v:1,iv:v.iv,ct:v.ct,tag:v.tag};
}
async function body(req) {
 const n=Number(req.headers['content-length']||0);
 if(n>LIMIT)throw new Error('large');
 const chunks=[];let size=0;
 for await(const x of req){size+=x.length;if(size>LIMIT)throw new Error('large');chunks.push(x);}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
function respond(res,code,data){
 res.writeHead(code,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','x-encrypted-relay-protocol':'1','referrer-policy':'no-referrer','content-security-policy':"default-src 'none'"});
 res.end(JSON.stringify(data));
}
export function createService({readHash,writeHash,storage=null}){
 if(!HASH.test(readHash)||!HASH.test(writeHash)||readHash===writeHash)throw new Error('Configure distinct token hashes');
 let latest=null;
 let serial=Promise.resolve();
 const queue=job=>{const p=serial.then(job,job);serial=p.catch(()=>{});return p;};
 const load=async()=>{if(!latest&&storage){try{latest=envelope(JSON.parse(await fs.readFile(storage,'utf8')));}catch{}}return latest;};
 const save=async v=>{if(storage){await fs.mkdir(path.dirname(storage),{recursive:true});const tmp=storage+'.tmp';await fs.writeFile(tmp,JSON.stringify(v),{mode:0o600});await fs.rename(tmp,storage);}latest=v;};
 const server=http.createServer(async(req,res)=>{
  if(req.url==='/healthz'&&req.method==='GET')return respond(res,200,{ok:true});
  if(req.url!=='/v1/latest'||!['GET','PUT'].includes(req.method))return respond(res,404,{error:'not_found'});
  if(!auth(req,req.method==='GET'?readHash:writeHash))return respond(res,401,{error:'unauthorized'});
  if(req.method==='GET'){const v=await queue(load);return v?respond(res,200,v):respond(res,404,{error:'no_snapshot'});}
  if(!/^application\/json(?:;|$)/i.test(req.headers['content-type']||''))return respond(res,415,{error:'type'});
  try{
   const v=envelope(await body(req));if(!v)return respond(res,400,{error:'invalid_envelope'});
   try{await queue(()=>save(v));}catch{return respond(res,503,{error:'storage_unavailable'});}return respond(res,200,{ok:true});
  }catch{return respond(res,400,{error:'invalid_input'});}
 });
 server.requestTimeout=15000;server.headersTimeout=10000;server.keepAliveTimeout=5000;server.maxHeadersCount=30;
 return server;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const server=createService({readHash:process.env.READ_TOKEN_SHA256||'',writeHash:process.env.WRITE_TOKEN_SHA256||'',storage:process.env.SNAPSHOT_FILE||'/tmp/encrypted-relay-last.json'});
 server.listen(Number(process.env.PORT||8080),'0.0.0.0',()=>console.log('Encrypted relay ready'));
}
